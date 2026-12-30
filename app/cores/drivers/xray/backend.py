"""Adapter boundary between :class:`XrayDriver` and the legacy ``app.xray`` stack.

The driver programs against the :class:`XrayBackend` protocol (Dependency
Inversion). In production the protocol is fulfilled by :class:`LegacyXrayBackend`,
which lazily imports the existing singletons (process wrapper ``XRayCore``,
gRPC client, connected nodes, hosts storage) — so importing/scanning drivers
never requires the xray binary or a live grpc stack. Tests inject a fake.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import os
import re
import subprocess
from typing import Any, Protocol, runtime_checkable

from app.cores.exceptions import CoreError
from app.cores.shadowsocks import (
    ensure_ss2022_multi_user,
    is_ss2022_method,
    ss2022_user_client,
)
from app.cores.types import CoreMetrics


@dataclass(frozen=True, slots=True)
class XrayUsageStat:
    """Per-user counters read from one xray instance (main core or a node)."""

    email: str
    uplink: int
    downlink: int
    node_id: int | None = None          # None => master core


@runtime_checkable
class XrayBackend(Protocol):
    """Everything the driver needs from the underlying xray machinery."""

    # ---- process ---- #
    def start(self) -> None: ...
    def stop(self) -> None: ...
    def restart(self) -> None: ...
    def is_running(self) -> bool: ...
    def version(self) -> str | None: ...
    def metrics(self) -> CoreMetrics: ...
    def logs(self, tail: int = 200) -> Sequence[str]: ...

    # ---- configuration snapshot ---- #
    def inbounds(self) -> Mapping[str, dict[str, Any]]:
        """tag -> inbound info (protocol, network, tls, header_type, port, ...)."""
        ...

    def host_options(self, tag: str) -> Sequence[dict[str, Any]]:
        """Resolved host entries (address/sni/port/alpn/fingerprint/...) per tag."""
        ...

    # ---- user management (fan-out to connected nodes included) ---- #
    def add_user(self, tag: str, protocol: str, email: str, settings: dict[str, Any]) -> None: ...
    def remove_user(self, tag: str, email: str) -> None: ...

    # ---- statistics ---- #
    def usage(self, reset: bool = False) -> list[XrayUsageStat]: ...
    def online_devices(self) -> dict[str, set[str]]:
        """Current source IPs grouped by account email when Xray exposes them."""
        ...
    def online_accounts(self) -> list[str]:
        """Online emails; traffic growth is the legacy fallback."""
        ...

    # ---- config injection (routing/outbounds/chain listeners) ---- #
    def set_routing_rules(self, rules: list[dict[str, Any]]) -> None:
        """Replace panel-managed routing rules; restart the core if running."""
        ...

    def set_outbounds(self, outbounds: list[dict[str, Any]]) -> None:
        """Merge panel-managed outbounds (tags prefixed ``zg-``) into config."""
        ...

    def ensure_listener(self, protocol: str, port: int) -> None:
        """Guarantee a loopback ``protocol`` inbound on ``port`` exists."""
        ...


class LegacyXrayBackend:
    """Production backend: wraps ``app.xray`` (lazy, fault-isolated import).

    The legacy module creates its singletons at import time (process wrapper,
    parsed config, grpc channel). Importing it may fail on hosts without the
    xray binary — that failure must surface as :class:`CoreError` on first
    *use*, never at driver-registration time.
    """

    def __init__(self, settings: dict[str, Any] | None = None):
        self._settings = settings or {}
        self._mod = None                          # the `app.xray` module
        self._counters: dict[str, tuple[int, int]] = {}   # online-delta baseline
        # Admin names do not necessarily use the historical ``zg-`` prefix.
        # Track exactly what this adapter inserted so a repeat deployment
        # replaces, rather than appends, arbitrary custom tags.
        self._managed_outbound_tags: set[str] = set()

    # ------------------------------------------------------------------ #
    # bridge
    # ------------------------------------------------------------------ #
    def _x(self):
        if self._mod is None:
            try:
                from app import xray as mod
            except Exception as exc:  # noqa: BLE001 - report ANY bootstrap failure
                raise CoreError(f"Legacy xray stack unavailable: {exc}") from exc
            self._mod = mod
        return self._mod

    def executable_path(self) -> str:
        """The binary path the wrapped legacy core will actually exec.

        Settings override wins (manager-installed cores); otherwise the
        legacy module's own configured path (Marzban convention
        ``/usr/local/bin/xray``) — read lazily so host config is honored.
        """
        if self._mod is not None:
            return getattr(self._mod.core, "executable_path", "") or ""
        override = self._settings.get("executable_path")
        if override:
            return str(override)
        try:
            from config import XRAY_EXECUTABLE_PATH
            return XRAY_EXECUTABLE_PATH
        except Exception:  # noqa: BLE001 — stand-alone usage without host config
            return "/usr/local/bin/xray"

    # ------------------------------------------------------------------ #
    # process
    # ------------------------------------------------------------------ #
    def start(self) -> None:
        mod = self._x()
        mod.core.start(mod.config.include_db_users())

    def stop(self) -> None:
        self._x().core.stop()

    def restart(self) -> None:
        mod = self._x()
        mod.core.restart(mod.config.include_db_users())

    def is_running(self) -> bool:
        return bool(self._x().core.started)

    def version(self) -> str | None:
        # Running legacy wrapper may already have the parsed value. A stopped
        # core is still versionable from its installed binary.
        try:
            value = self._x().core.version
            if value:
                return str(value)
        except Exception:  # fall through to the binary probe
            pass
        executable = self.executable_path()
        if not executable or not os.path.isfile(executable):
            return None
        try:
            proc = subprocess.run(
                [executable, "version"], capture_output=True, text=True,
                timeout=10)
        except (OSError, subprocess.SubprocessError):
            return None
        output = (proc.stdout or "") + (proc.stderr or "")
        match = re.search(r"^Xray\s+([^\s]+)", output, re.MULTILINE)
        return match.group(1) if match else None

    def metrics(self) -> CoreMetrics:
        metrics = CoreMetrics()
        try:
            import psutil

            proc = self._x().core.process
            if proc is not None and proc.poll() is None:
                ps = psutil.Process(proc.pid)
                metrics.cpu_percent = ps.cpu_percent(interval=None)
                metrics.memory_bytes = ps.memory_info().rss
        except Exception:  # noqa: BLE001 - metrics are best-effort
            pass
        try:
            sys_stats = self._x().api.get_sys_stats(timeout=10)
            metrics.memory_bytes = metrics.memory_bytes or sys_stats.alloc
        except Exception:  # noqa: BLE001
            pass
        return metrics

    def logs(self, tail: int = 200) -> Sequence[str]:
        with self._x().core.get_logs() as buffer:
            lines = list(buffer)
        return lines[-tail:]

    # ------------------------------------------------------------------ #
    # configuration
    # ------------------------------------------------------------------ #
    def inbounds(self) -> Mapping[str, dict[str, Any]]:
        return dict(self._x().config.inbounds_by_tag)

    def host_options(self, tag: str) -> Sequence[dict[str, Any]]:
        return list(self._x().hosts.get(tag, []))

    # ------------------------------------------------------------------ #
    # user management
    # ------------------------------------------------------------------ #
    _ACCOUNT_MODELS = {
        "vmess": "VMessAccount",
        "vless": "VLESSAccount",
        "trojan": "TrojanAccount",
        "shadowsocks": "ShadowsocksAccount",
    }

    def _account_model(self, protocol: str):
        try:
            from xray_api.types import account as account_types
        except Exception as exc:  # noqa: BLE001
            raise CoreError(f"xray_api account types unavailable: {exc}") from exc
        try:
            return getattr(account_types, self._ACCOUNT_MODELS[protocol])
        except KeyError:
            raise CoreError(f"Protocol '{protocol}' has no xray account model.") from None

    def add_user(self, tag: str, protocol: str, email: str, settings: dict[str, Any]) -> None:
        mod = self._x()
        settings = dict(settings)
        inbound = mod.config.inbounds_by_tag.get(tag, {}) or {}
        native = mod.config.get_inbound(tag) if callable(getattr(mod.config, "get_inbound", None)) else None
        native_settings = (native or {}).get("settings") or {}
        listener_method = str(
            inbound.get("method") or native_settings.get("method") or ""
        ).strip().lower()
        server_key = (
            inbound.get("password") or inbound.get("key")
            or native_settings.get("password") or native_settings.get("key")
            or settings.get("ipsk")
        )
        if protocol == "shadowsocks" and is_ss2022_method(listener_method):
            if not server_key:
                raise CoreError(f"SS-2022 inbound '{tag}' has no server iPSK")
            try:
                normalized = ss2022_user_client(settings, listener_method, server_key)
            except ValueError as exc:
                raise CoreError(str(exc)) from exc
            from xray_api.types.account import Shadowsocks2022Account

            account = Shadowsocks2022Account(
                email=email, key=normalized["password"], method=listener_method
            )
        else:
            if protocol == "shadowsocks" and is_ss2022_method(settings.get("method")):
                if not listener_method:
                    raise CoreError(
                        f"SS-2022 user '{email}' needs an SS-2022 listener"
                    )
                settings["method"] = listener_method
            account = self._account_model(protocol)(email=email, **settings)
        try:
            mod.api.add_inbound_user(tag=tag, user=account, timeout=30)
        except (mod.exc.EmailExistsError, mod.exc.ConnectionError):
            pass

    def remove_user(self, tag: str, email: str) -> None:
        mod = self._x()
        try:
            mod.api.remove_inbound_user(tag=tag, email=email, timeout=30)
        except (mod.exc.EmailNotFoundError, mod.exc.ConnectionError):
            pass

    # ------------------------------------------------------------------ #
    # statistics
    # ------------------------------------------------------------------ #
    def usage(self, reset: bool = False) -> list[XrayUsageStat]:
        mod = self._x()
        sources: list[tuple[int | None, Any]] = [(None, mod.api)]

        records: list[XrayUsageStat] = []
        for node_id, api in sources:
            aggregates: dict[str, list[int]] = defaultdict(lambda: [0, 0])
            try:
                stats = api.get_users_stats(reset=reset, timeout=30)
            except Exception:  # noqa: BLE001 - node outage must not kill the sweep
                continue
            for stat in filter(lambda s: s.value, stats):
                # Enabling statsUserOnline adds a third user statistic. It is
                # a device count, never traffic; folding it into downlink would
                # corrupt quotas by a few bytes on every sample.
                if stat.link not in {"uplink", "downlink"}:
                    continue
                slot = 0 if stat.link == "uplink" else 1
                aggregates[stat.name][slot] += stat.value
            records.extend(
                XrayUsageStat(email=email, uplink=up, downlink=down, node_id=node_id)
                for email, (up, down) in aggregates.items()
            )
        return records

    def online_device_details(self) -> dict[str, dict[str, int]]:
        """Exact source-IP map including Xray's native last-seen timestamps."""
        try:
            return self._x().api.get_online_ip_details(timeout=10)
        except Exception:  # noqa: BLE001 — old Xray/stub
            return {}

    def online_devices(self) -> dict[str, set[str]]:
        """Use Xray's native online-IP map (one exact set per email).

        Xray 24.11+ maintains the map from live connection reference counts.
        A deployment behind a same-host proxy may hide the real source as
        loopback; in that case this returns no IPs and ``online_accounts``
        falls back to traffic growth instead of inventing a hardware ID.
        """
        detailed = self.online_device_details()
        if detailed:
            return {email: set(ips) for email, ips in detailed.items()}
        try:
            return self._x().api.get_online_ips(timeout=10)
        except Exception:  # noqa: BLE001 — old Xray/stub: retain legacy probe
            return {}

    def online_accounts(self) -> list[str]:
        native = self.online_devices()
        if native:
            return list(native)

        # Backward compatibility for Xray releases/topologies without an
        # online-IP map: online means counters grew since the previous sample.
        current: dict[str, tuple[int, int]] = {}
        try:
            for stat in self._x().api.get_users_stats(reset=False, timeout=30):
                up, down = current.get(stat.name, (0, 0))
                if stat.link == "uplink":
                    current[stat.name] = (up + stat.value, down)
                elif stat.link == "downlink":
                    current[stat.name] = (up, down + stat.value)
        except Exception:  # noqa: BLE001
            return []
        online = [
            email
            for email, totals in current.items()
            if email in self._counters and sum(totals) > sum(self._counters[email])
        ]
        self._counters = current
        return online

    # ------------------------------------------------------------------ #
    # studio document bridge
    # ------------------------------------------------------------------ #
    def apply_config_document(self, document: dict[str, Any]) -> None:
        """Make the studio document THE xray configuration, in safe order:

        1. validate by constructing an ``XRayConfig`` from it (legacy rules:
           unique tags, fallbacks port, reality shortIds, outbounds present…)
           — nothing is touched when invalid;
        2. persist the CLEAN document to ``XRAY_JSON`` (the boot seed — the
           API inbound/api section the validator injects into its own copy
           never leak into the file);
        3. reload the LIVE ``app.xray.config`` singleton *in place* — object
           identity is load-bearing (every legacy router holds this one
           reference); ``GET /api/inbounds`` (the user-creation catalog) and
           the subscription generator see the new inbound immediately, which
           is the reported 'catalog does not refresh after the wizard' bug;
        4. restart a running core so the listener is actually served.
        """
        import json
        import os
        from copy import deepcopy

        try:
            from config import XRAY_JSON
        except Exception:  # noqa: BLE001 — stand-alone usage without host config
            XRAY_JSON = "xray_config.json"

        from app.xray.config import XRayConfig

        mod = self._x()
        # Normalize the boot-seed document as well as the validator's copy.
        # Otherwise an empty explicit SS-2022 list gets a random bootstrap
        # account only in memory; the next process start would generate a
        # different one from the original file.
        document = deepcopy(document)
        if not isinstance(document, dict):
            raise CoreError("xray studio document must be a JSON object")
        for inbound in document.get("inbounds") or []:
            if not isinstance(inbound, dict) or inbound.get("protocol") != "shadowsocks":
                continue
            try:
                ensure_ss2022_multi_user(inbound)
            except ValueError as exc:
                raise CoreError(
                    f"SS-2022 inbound '{inbound.get('tag')}': {exc}"
                ) from exc
        try:
            candidate = XRayConfig(
                deepcopy(document),
                api_host=getattr(mod.config, "api_host", "127.0.0.1"),
                api_port=getattr(mod.config, "api_port", 8080),
            )
        except (ValueError, KeyError, TypeError) as exc:
            raise CoreError(
                f"xray rejected the studio document (nothing was applied): {exc}"
            ) from exc

        # XRayConfig validates the legacy JSON shape, not the codecs compiled
        # into the installed Xray binary. In particular, ``protocol: ssh``
        # passed that Python check but the 26.x process exited on stdin. Compile
        # the exact candidate before writing XRAY_JSON or replacing the live
        # singleton so a rejected Advanced edit truly touches nothing.
        runtime_validate = getattr(mod.core, "_validate_config", None)
        if callable(runtime_validate):
            try:
                mod.core._ensure_binary()  # noqa: SLF001 - same legacy bridge
                runtime_validate(candidate)
            except Exception as exc:  # noqa: BLE001 - normalize runtime rejection
                raise CoreError(
                    f"xray runtime rejected the studio document (nothing was applied): {exc}"
                ) from exc

        os.makedirs(os.path.dirname(os.path.abspath(XRAY_JSON)), exist_ok=True)
        tmp_path = f"{XRAY_JSON}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(document, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        os.replace(tmp_path, XRAY_JSON)

        mod.config.clear()
        mod.config.update(candidate)
        mod.config.inbounds = candidate.inbounds
        mod.config.inbounds_by_protocol = candidate.inbounds_by_protocol
        mod.config.inbounds_by_tag = candidate.inbounds_by_tag
        mod.config._fallbacks_inbound = candidate._fallbacks_inbound  # noqa: SLF001

        hosts = getattr(mod, "hosts", None)
        if hasattr(hosts, "clear"):
            hosts.clear()  # re-derives per-tag rows lazily on next access

        self._persist_and_maybe_restart()

    def _persist_and_maybe_restart(self) -> None:
        """Apply in-memory config mutations to the live core (restart path)."""
        mod = self._x()
        if mod.core.started:
            mod.core.restart(mod.config.include_db_users())

    def set_routing_rules(self, rules: list[dict[str, Any]]) -> None:
        mod = self._x()
        routing = dict(mod.config.get("routing") or {})
        # XRayConfig injects the API control-plane rule at runtime. Replacing
        # the whole list with admin rules deleted that rule; API_INBOUND then
        # followed the ordinary default outbound back to its own dokodemo
        # address, producing an exponential Xray→Xray self-connection loop and
        # exhausting every ephemeral TCP port. Preserve only the exact
        # control-plane rule and replace the panel-managed data-plane rules.
        control = [
            dict(rule) for rule in (routing.get("rules") or [])
            if ("API_INBOUND" in (rule.get("inboundTag") or [])
                and rule.get("outboundTag") == "API")
        ]
        routing["rules"] = control + rules
        routing.setdefault("domainStrategy", "IPIfNonMatch")
        mod.config["routing"] = routing
        # f-routingfix-3: persist the native rules so every later config
        # rebuild (user edit, suspend, core restart — all rebuild from the
        # DB) merges them back instead of silently dropping routing.
        from app.xray import managed as _managed
        _managed.save(rules=rules)
        self._persist_and_maybe_restart()

    def set_outbounds(self, outbounds: list[dict[str, Any]]) -> None:
        mod = self._x()
        managed = set(self._managed_outbound_tags)
        existing = [
            ob for ob in (mod.config.get("outbounds") or [])
            if (str(ob.get("tag", "")) not in managed
                and not str(ob.get("tag", "")).startswith("zg-"))
        ]
        incoming_tags = [str(ob.get("tag") or "") for ob in outbounds]
        if len(incoming_tags) != len(set(incoming_tags)):
            raise CoreError("xray outbound deployment contains duplicate tags")
        mod.config["outbounds"] = existing + outbounds
        self._managed_outbound_tags = set(incoming_tags)
        # f-routingfix-3: the managed outbound set survives rebuilds too.
        from app.xray import managed as _managed
        _managed.save(outbounds=outbounds)
        self._persist_and_maybe_restart()

    def ensure_listener(self, protocol: str, port: int) -> None:
        mod = self._x()
        tag = f"zg-chain-{protocol}-{port}"
        inbounds = list(mod.config.get("inbounds") or [])
        if any(ib.get("tag") == tag for ib in inbounds):
            return
        settings = {"auth": "noauth", "udp": False} if protocol == "socks" else {}
        inbounds.append({
            "listen": "127.0.0.1",
            "port": port,
            "protocol": protocol,
            "tag": tag,
            "settings": settings,
        })
        mod.config["inbounds"] = inbounds
        self._persist_and_maybe_restart()
