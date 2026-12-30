"""MTProtoProxyDriver — Telegram MTProto proxy as a first-class panel core.

Real capabilities used:
  * **User management** = one USERS entry per account in the rendered
    ``config.py`` (idempotent) + ``SIGUSR2`` hot reload — clients never drop.
  * **Per-user ad tag** = the panel-vendored daemon patch: the promoted
    channel tag rides the per-account entry, so every user has their OWN tag
    on the SAME port (upstream only supports one global tag).
  * **USAGE_ACCOUNTING** = the daemon's Prometheus exporter
    (``user_octets{user=...}`` counters, 127.0.0.1 only) fed through the
    shared DeltaTracker — restart-safe cumulative accounting.
  * **ONLINE_TRACKING** = ``user_connects_curr{user=...}`` gauge.
  * **Limits** = the platform pipeline end-to-end: usage records feed the
    quota manager; an over-limit user's status flips to limited and the
    driver's ``suspend_account`` removes the entry (auth denied instantly),
    ``resume_account`` restores it.

Honestly NOT claimed (documented, no simulation):
  * DEVICE_DETECTION — the MTProto handshake carries no device identity.
  * Per-user distinct-IP list — mtproto clients relay through one
    authenticated stream per app; the daemon does not expose per-IP maps, so
    the panel's IP limit for this core is enforced as a CONNECTION-count
    bound (documented in the inbound UI).
"""
from __future__ import annotations

import asyncio
import copy
import json
import logging
import re
import secrets
from collections.abc import AsyncIterator, Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import urlencode

from app.cores.base import BaseCoreDriver
from app.cores.exceptions import CoreError
from app.cores.stats import DeltaTracker
from app.cores.types import (
    Capability,
    ClientConfig,
    CoreFeatureCapability,
    CoreMetadata,
    CoreState,
    CoreStatus,
    DeviceSession,
    FeatureAvailability,
    HealthStatus,
    ListenerClaim,
    UsageRecord,
    UserAccount,
)
from app.cores.drivers.mtproto.backend import (
    DAEMON_VERSION,
    LocalMtprotoBackend,
    _SECRET_RE,
    _TAG_RE,
)
from app.cores.drivers.mtproto.mtg_backend import (
    MTG_PROXY_VERSION,
    MtgProxyBackend,
    dd_secret,
    is_web_protocol,
    raw_secret_key,
)

logger = logging.getLogger("zagros.cores.drivers.mtproto")

# Seeded at install so the core starts (and is startable) out of the box —
# the operator can edit/delete it like any other inbound afterwards.
DEFAULT_INBOUNDS: list[dict[str, Any]] = [
    {"tag": "mtproto-8585", "protocol": "mtproto", "listen": "0.0.0.0",
     "port": 8585},
]

_METRIC_RE = re.compile(
    r'^mtprotoproxy_(?:user_octets|user_octets_from|user_octets_to|'
    r'user_connects_curr)\{user="([^"]+)"\}\s+(\d+)')


class MTProtoProxyDriver(BaseCoreDriver):
    """Driver for the vendored MTProto proxy daemon."""

    metadata: ClassVar[CoreMetadata] = CoreMetadata(
        id="mtproto",
        name="MTProto Proxy",
        description=(
            "Telegram MTProto and WEB proxy: the existing vendored MTProto "
            "daemon plus mtg-proxy HTTPS-lane WEB inbounds, with independent "
            "per-user accounts and governance."
        ),
        protocols=["mtproto", "webproxy"],
        capabilities={
            Capability.USER_MANAGEMENT,
            Capability.SUSPEND_RESUME,
            Capability.USAGE_ACCOUNTING,
            Capability.ONLINE_TRACKING,
            Capability.HOT_RELOAD,
            Capability.SERVICE_CONTROL,
            Capability.SELF_INSTALL,
            Capability.CLIENT_CONFIG,
            Capability.KEY_ROTATION,
            # WEB accounts carry native mtg-proxy speed-up/speed-down limits.
            # Legacy MTProto continues to use the platform limiter fallback.
            Capability.SPEED_LIMIT,
        },
        feature_capabilities={
            "inbound": CoreFeatureCapability(
                state=FeatureAvailability.SUPPORTED,
                detail="Multi-port MTProto proxy inbounds (TCP)",
            ),
            "outbound": CoreFeatureCapability(
                state=FeatureAvailability.UNSUPPORTED,
                detail="MTProto outbound is not implemented",
            ),
        },
        config_schema={
            "type": "object",
            "properties": {
                "work_dir": {"type": "string"},
                "advertise_host": {"type": "string"},
                "metrics_port": {"type": "integer",
                                 "minimum": 1, "maximum": 65535},
                "inbounds": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["tag", "protocol", "listen", "port"],
                        "properties": {
                            "tag": {"type": "string", "minLength": 1},
                            "protocol": {"type": "string",
                                         "enum": ["mtproto", "webproxy"]},
                            "listen": {"type": "string"},
                            "port": {"type": "integer",
                                     "minimum": 1, "maximum": 65535},
                            "host": {"type": "string"},
                            "frontend": {"type": "string",
                                         "enum": ["direct", "cdn"]},
                            "origin_port": {"type": "integer",
                                            "minimum": 1, "maximum": 65535},
                            "cdn": {"type": "string"},
                            "cover_source": {"type": "string",
                                             "enum": ["directory", "upstream"]},
                            "carrier": {"type": "string", "const": "https-lanes"},
                            "lanes": {"type": "integer", "minimum": 1, "maximum": 8},
                        },
                    },
                },
            },
        },
        default_settings={
            "work_dir": "/var/lib/zagros/cores/mtproto",
            "advertise_host": "",
            "metrics_port": 23456,
            # mtg-proxy is used only by WEB inbounds.  Empty binary/port
            # settings mean auto-discover the binary and allocate loopback
            # management ports; legacy MTProto never needs these settings.
            "mtg_binary": "",
            "mtg_api_port": 0,
            "mtg_internal_port": 0,
            "inbounds": [dict(ib) for ib in DEFAULT_INBOUNDS],
        },
        driver_version="1.0.0",
        homepage="https://github.com/alexbers/mtprotoproxy",
        studio_inbounds_path="/inbounds",
        studio_max_inbounds=8,
        security_class=None,
        stop_when_no_inbounds=True,
    )

    def __init__(self, settings: dict[str, Any] | None = None,
                 backend: Any | None = None,
                 mtg_backend_factory: Any | None = None):
        super().__init__(settings)
        # DI by convention (f-release-fix): tests inject a fake backend so the
        # contract suite runs without the vendored mtprotoproxy daemon.
        self._backend = backend or LocalMtprotoBackend(self.settings)
        self._usage = DeltaTracker()
        # WEB inbounds have their own mtg-proxy processes.  Keeping this
        # factory injectable lets the contract suite exercise account and
        # accounting behavior without starting a Rust binary.
        self._mtg_factory = mtg_backend_factory or MtgProxyBackend
        self._mtg_backends: dict[str, Any] = {}
        self._web_accounts: dict[str, dict[str, Any]] = self._load_web_accounts()
        self._reconcile_mtg_backends()

    # ------------------------------------------------------------------ #
    # studio inbounds
    # ------------------------------------------------------------------ #
    def _all_inbounds(self) -> list[dict[str, Any]]:
        return [ib for ib in (self.settings.get("inbounds") or [])
                if ib.get("port")]

    @staticmethod
    def _is_legacy_inbound(inbound: dict[str, Any]) -> bool:
        # Legacy Studio documents predate the explicit protocol field.  Keep
        # those rows on the vendored MTProto daemon; only an explicitly
        # unknown protocol is unsafe to reinterpret.
        protocol = str(inbound.get("protocol") or "").strip().lower()
        return not protocol or protocol == "mtproto"

    def _inbounds(self) -> list[dict[str, Any]]:
        """Legacy vendored-daemon inbounds (the historical method's meaning)."""
        return [ib for ib in self._all_inbounds() if self._is_legacy_inbound(ib)]

    def _web_inbounds(self) -> list[dict[str, Any]]:
        return [ib for ib in self._all_inbounds() if is_web_protocol(ib.get("protocol"))]

    # ------------------------------------------------------------------ #
    # mtg-proxy account store and per-inbound runtime adapters
    # ------------------------------------------------------------------ #
    @property
    def _web_store_path(self) -> Path:
        return Path(str(self.settings.get("work_dir") or ".")) / "web-accounts.json"

    def _load_web_accounts(self) -> dict[str, dict[str, Any]]:
        try:
            value = json.loads(self._web_store_path.read_text(encoding="utf-8"))
            if isinstance(value, dict):
                return {str(k): dict(v) for k, v in value.items() if isinstance(v, dict)}
        except (OSError, ValueError):
            pass
        return {}

    def _save_web_accounts(self) -> None:
        path = self._web_store_path
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._web_accounts, indent=1, sort_keys=True),
                       encoding="utf-8")
        import os
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)

    def _web_records_for(self, tag: str) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        for account_id, stored in sorted(self._web_accounts.items()):
            tags = [str(item) for item in (stored.get("inbound_tags") or [])]
            # An empty selection has the same meaning as the other Zagros
            # cores: the account is available on every inbound of its protocol.
            if tags and tag not in tags:
                continue
            row = dict(stored)
            row["account_id"] = account_id
            row.setdefault("enabled", True)
            records.append(row)
        return records

    def _reconcile_mtg_backends(self) -> None:
        desired = {str(ib.get("tag")): ib for ib in self._web_inbounds()
                   if ib.get("tag")}
        for tag in list(self._mtg_backends):
            if tag not in desired:
                old = self._mtg_backends.pop(tag)
                try:
                    if old.is_running():
                        old.stop()
                except Exception:  # noqa: BLE001 — teardown is best effort here
                    logger.warning("could not stop removed mtg-proxy inbound %s", tag,
                                   exc_info=True)
        for tag, inbound in desired.items():
            old = self._mtg_backends.get(tag)
            if old is not None:
                old._core_web_inbound_count = len(desired)
            changed = old is None or old.inbound != inbound or old.settings != self.settings
            if changed:
                if old is not None:
                    try:
                        if old.is_running():
                            old.stop()
                    except Exception:  # noqa: BLE001
                        logger.warning("could not stop replaced mtg-proxy inbound %s", tag,
                                       exc_info=True)
                backend = self._mtg_factory(
                    self.settings, copy.deepcopy(inbound), self._web_records_for(tag))
                backend._core_web_inbound_count = len(desired)
                self._mtg_backends[tag] = backend
            else:
                old.accounts = self._web_records_for(tag)

    def _sync_mtg_accounts(self, *, restart: bool = False) -> None:
        """Write desired account state to every affected mtg-proxy process."""
        for tag, backend in self._mtg_backends.items():
            backend.accounts = self._web_records_for(tag)
            if restart:
                backend.restart()
            elif backend.is_running():
                backend.write_config()
                backend.reload()
            else:
                # Keep the on-disk desired state even while the core is stopped.
                backend.write_config()

    @staticmethod
    def _web_frontend(inbound: dict[str, Any]) -> str:
        explicit = str(inbound.get("frontend") or "").strip().lower()
        if explicit:
            return explicit
        security = str(inbound.get("security") or "").strip().lower()
        if security in ("tls", "direct", "https"):
            return "direct"
        return "cdn"

    @staticmethod
    def _web_int_or_default(value: Any, default: Any) -> Any:
        """Apply a default only when a field is absent, not when it is zero.

        Invalid values are returned for the validator to report; silently
        coercing them here would turn a bad operator document into a different
        listener configuration.
        """
        if value in (None, ""):
            return default
        try:
            return int(value)
        except (TypeError, ValueError):
            return value

    def normalize_studio_document(self, document: dict[str, Any]) -> dict:
        for ib in (document or {}).get("inbounds") or []:
            if is_web_protocol(ib.get("protocol")):
                ib["protocol"] = "webproxy"
                ib["port"] = self._web_int_or_default(ib.get("port"), 443)
                ib["listen"] = str(ib.get("listen") or "0.0.0.0")
                ib["host"] = str(ib.get("host") or self.settings.get("advertise_host") or "").strip()
                ib["frontend"] = self._web_frontend(ib)
                if ib["frontend"] == "direct":
                    # Direct integrated HTTPS has one public socket.  A stale
                    # CDN origin_port from an earlier edit must not leak into
                    # the rendered configuration.
                    ib["origin_port"] = ib["port"]
                else:
                    ib["origin_port"] = self._web_int_or_default(
                        ib.get("origin_port"), 8080)
                ib["lanes"] = self._web_int_or_default(ib.get("lanes"), 4)
                ib["carrier"] = "https-lanes"
                ib["cdn"] = str(ib.get("cdn") or "none").lower()
                # The visual wizard selects these two fields explicitly.
                # Keep raw/advanced documents on the same contract so Edit
                # does not turn a CDN listener into the direct-TLS cell.
                ib["transport"] = "https"
                ib["security"] = "tls" if ib["frontend"] == "direct" else "cdn"
            elif self._is_legacy_inbound(ib):
                ib["port"] = int(ib.get("port") or 0)
                ib["listen"] = str(ib.get("listen") or "0.0.0.0")
        return document

    @staticmethod
    def _valid_web_host(value: str) -> bool:
        if not value or not value.isascii() or "://" in value or "/" in value:
            return False
        if value != value.lower() or value.startswith(".") or value.endswith("."):
            return False
        if ":" in value or value == "localhost" or "." not in value:
            return False
        import ipaddress
        try:
            ipaddress.ip_address(value)
            return False
        except ValueError:
            pass
        return bool(re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}", value))

    def _validate_web_certificate(self, ib: dict[str, Any]) -> str | None:
        cert_path = str(ib.get("certificate_path") or "").strip()
        key_path = str(ib.get("certificate_key_path") or "").strip()
        cert_pem, key_pem = ib.get("certificate"), ib.get("certificate_key")
        from app.studio.certs import (
            CertificateError, certificate_covers_hostname,
            validate_pem_pair, validate_pem_pair_paths,
        )

        cert = None
        try:
            if cert_path or key_path:
                if not cert_path or not key_path:
                    return "certificate and private-key paths must be supplied together"
                cert = validate_pem_pair_paths(
                    cert_path, key_path, context=f"WEB inbound '{ib.get('tag')}'")
            elif bool(cert_pem) != bool(key_pem):
                return "upload certificate AND private key together"
            elif cert_pem:
                cert = validate_pem_pair(
                    cert_pem, key_pem, context=f"WEB inbound '{ib.get('tag')}'")
            elif self._web_frontend(ib) == "direct":
                return "direct HTTPS requires a browser-trusted certificate and private key"
            if cert is not None and self._web_frontend(ib) == "direct":
                host = str(ib.get("host") or "").strip()
                if host and not certificate_covers_hostname(cert, host):
                    return f"certificate does not cover WEB hostname '{host}'"
        except CertificateError as exc:
            return str(exc)
        return None

    def validate_studio_document(self, document: dict[str, Any]) -> list[str]:
        errors: list[str] = []
        legacy_ports: set[int] = set()
        listeners: set[tuple[str, int]] = set()
        legacy = [ib for ib in (document or {}).get("inbounds") or []
                  if self._is_legacy_inbound(ib)]
        for ib in legacy:
            try:
                port = int(ib.get("port") or 0)
            except (TypeError, ValueError):
                port = 0
            if not 1 <= port <= 65535:
                errors.append(f"inbound '{ib.get('tag')}' has an invalid port")
            elif port in legacy_ports:
                errors.append(f"port {port} is used by more than one MTProto inbound")
            else:
                legacy_ports.add(port)
            listeners.add((str(ib.get("listen") or "0.0.0.0"), port))
        if legacy:
            modes, _domain = self._backend._client_modes(legacy)
            modes_active = any(modes.values()) if isinstance(modes, dict) else bool(modes)
            if not modes_active:
                errors.append("all client modes are off — the daemon would have no "
                              "handshake to serve; enable at least one of "
                              "classic/secure/fake-TLS")
        for ib in legacy:
            raw = str(ib.get("faketls_domain") or "").strip()
            if raw and not re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}", raw):
                errors.append(
                    f"inbound '{ib.get('tag')}' has an invalid FakeTLS domain "
                    f"'{raw}' (expected a real hostname like www.google.com)")
        for ib in (document or {}).get("inbounds") or []:
            if not is_web_protocol(ib.get("protocol")):
                if not self._is_legacy_inbound(ib):
                    errors.append(
                        f"inbound '{ib.get('tag')}': unsupported protocol "
                        f"'{ib.get('protocol')}' for the MTProto core")
                continue
            tag = str(ib.get("tag") or "")
            host = str(ib.get("host") or "").strip()
            if not self._valid_web_host(host):
                errors.append(f"WEB inbound '{tag}' needs a bare public hostname (for example web.example.com)")
            frontend = self._web_frontend(ib)
            if frontend not in ("direct", "cdn"):
                errors.append(f"WEB inbound '{tag}' has unknown frontend '{frontend}'")
            try:
                port = int(ib.get("port") or 0)
            except (TypeError, ValueError):
                port = 0
            origin_port = port
            if frontend == "cdn":
                try:
                    origin_value = ib.get("origin_port")
                    origin_port = int(8080 if origin_value in (None, "") else origin_value)
                except (TypeError, ValueError):
                    origin_port = 0
            if not 1 <= port <= 65535:
                errors.append(f"WEB inbound '{tag}' has an invalid public port")
            # 443 remains the default for Telegram WEB, but it is an operator
            # choice rather than a driver restriction.  Custom/CDN deployments
            # can use another valid TCP port; the UI explains that Telegram's
            # stock client may still expect HTTPS/443.
            if frontend == "cdn" and not 1 <= origin_port <= 65535:
                errors.append(f"WEB inbound '{tag}' has an invalid origin port")
            # Direct mode binds public_port itself.  CDN mode binds
            # origin_port separately and leaves public TLS termination to the
            # CDN/reverse proxy; a stale direct-mode origin_port is ignored.
            if ib.get("carrier") not in (None, "", "https-lanes"):
                errors.append(f"WEB inbound '{tag}': this integration supports the https-lanes carrier")
            try:
                lanes_value = ib.get("lanes")
                lanes = 4 if lanes_value in (None, "") else int(lanes_value)
                if not 1 <= lanes <= 8:
                    raise ValueError
            except (TypeError, ValueError):
                errors.append(f"WEB inbound '{tag}': lanes must be in 1..8")
            if frontend == "cdn":
                listen = str(ib.get("listen") or "0.0.0.0")
                import ipaddress
                try:
                    loopback = ipaddress.ip_address(listen).is_loopback
                except ValueError:
                    loopback = False
                if loopback:
                    errors.append(f"WEB inbound '{tag}': a CDN origin listener cannot be loopback")
                cdn = str(ib.get("cdn") or "none").lower()
                if cdn not in ("none", "cloudflare", "arvancloud", "custom"):
                    errors.append(f"WEB inbound '{tag}': unknown CDN provider '{cdn}'")
                trusted = ib.get("trusted_proxies") or ib.get("trusted_proxy_urls")
                if cdn not in ("cloudflare", "arvancloud") and not trusted:
                    errors.append(
                        f"WEB inbound '{tag}': CDN mode needs trusted CDN ranges/URLs "
                        "so forwarded client IPs are not spoofable")
                if cdn == "custom" and not trusted:
                    errors.append(f"WEB inbound '{tag}': custom CDN mode needs trusted proxy ranges")
            cover_dir = str(ib.get("cover_dir") or "").strip()
            cover_upstream = str(ib.get("cover_upstream") or "").strip()
            cover_source = str(ib.get("cover_source") or "").strip().lower()
            if cover_source not in ("", "directory", "upstream"):
                errors.append(
                    f"WEB inbound '{tag}': unknown cover source '{cover_source}'")
            elif cover_source == "directory" and cover_upstream:
                errors.append(
                    f"WEB inbound '{tag}': cover source is directory but an upstream was also submitted")
            elif cover_source == "upstream" and cover_dir:
                errors.append(
                    f"WEB inbound '{tag}': cover source is upstream but a directory was also submitted")
            elif cover_source == "directory" and not cover_dir:
                errors.append(
                    f"WEB inbound '{tag}': cover source is directory but no cover directory was submitted")
            elif cover_source == "upstream" and not cover_upstream:
                errors.append(
                    f"WEB inbound '{tag}': cover source is upstream but no cover upstream was submitted")
            if not cover_dir and not cover_upstream:
                errors.append(
                    f"WEB inbound '{tag}': no cover source was submitted; "
                    "configure exactly one cover directory or cover upstream "
                    "(mtg-proxy provides no default cover site)")
            elif cover_dir and cover_upstream:
                errors.append(
                    f"WEB inbound '{tag}': both cover directory and cover upstream "
                    "were submitted; configure exactly one cover source "
                    "(directory or upstream)")
            cert_error = self._validate_web_certificate(ib)
            if cert_error:
                errors.append(f"WEB inbound '{tag}': {cert_error}")
            listeners.add((str(ib.get("listen") or "0.0.0.0"),
                           port if frontend == "direct" else origin_port))
        if len(listeners) != sum(
                1 for ib in (document or {}).get("inbounds") or []
                if ib.get("port")):
            errors.append("two inbounds request the same listen address and port")
        return errors

    def export_config_document(self) -> dict[str, Any]:
        inbounds: list[dict[str, Any]] = []
        for ib in self._inbounds():
            # Preserve the historical MTProto export byte-for-byte.
            inbounds.append({"tag": ib.get("tag") or f"mtproto-{ib['port']}",
                             "protocol": "mtproto", "listen": ib.get("listen") or "0.0.0.0",
                             "port": int(ib["port"]), "transport": "tcp"})
        for ib in self._web_inbounds():
            item = copy.deepcopy(ib)
            item["transport"] = "https"
            item["security"] = "tls" if self._web_frontend(item) == "direct" else "cdn"
            inbounds.append(item)
        return {"inbounds": inbounds}

    async def _any_running(self) -> bool:
        try:
            if await asyncio.to_thread(self._backend.is_running):
                return True
        except Exception:  # noqa: BLE001
            pass
        for backend in self._mtg_backends.values():
            try:
                if await asyncio.to_thread(backend.is_running):
                    return True
            except Exception:  # noqa: BLE001
                pass
        return False

    async def _apply_legacy_studio_document(self, inbounds: list[dict[str, Any]],
                                             old_ports: set[int]) -> None:
        """The original vendored-daemon apply path, unchanged in behavior."""
        new_ports = {int(ib["port"]) for ib in inbounds}
        if not inbounds:
            await asyncio.to_thread(self._backend.stop)
            self._backend.bump_generation()
            return
        accounts = self._persisted_accounts()
        running = await asyncio.to_thread(self._backend.is_running)
        if running and old_ports != new_ports:
            await asyncio.to_thread(self._backend.stop)
            running = False
        self._backend.write_config(inbounds, accounts)
        self._backend.bump_generation()
        if running:
            await asyncio.to_thread(self._backend.reload)

    async def apply_studio_document(self, document: dict[str, Any]) -> None:
        self.normalize_studio_document(document)
        errors = self.validate_studio_document(document)
        if errors:
            raise CoreError("; ".join(errors))
        old_legacy = copy.deepcopy(self._inbounds())
        old_ports = {int(ib["port"]) for ib in old_legacy}
        was_running = await self._any_running()
        all_inbounds = copy.deepcopy((document or {}).get("inbounds") or [])
        legacy = [ib for ib in all_inbounds if self._is_legacy_inbound(ib)]
        # Keep private PEM out of the driver's persisted settings.  The
        # backend materializes it under the core work dir first.
        self.settings["inbounds"] = all_inbounds
        self._reconcile_mtg_backends()
        for ib in self.settings["inbounds"]:
            if not is_web_protocol(ib.get("protocol")):
                continue
            ib.pop("certificate", None)
            ib.pop("certificate_key", None)
            if self._web_frontend(ib) == "direct":
                backend = self._mtg_backends.get(str(ib.get("tag")))
                if backend is not None:
                    cert = await asyncio.to_thread(backend._certificate_paths)
                    if cert:
                        ib["certificate_path"], ib["certificate_key_path"] = cert
        if legacy != old_legacy:
            await self._apply_legacy_studio_document(legacy, old_ports)
        if not all_inbounds:
            for backend in self._mtg_backends.values():
                await asyncio.to_thread(backend.stop)
            return
        if was_running:
            for backend in self._mtg_backends.values():
                if not await asyncio.to_thread(backend.is_running):
                    await asyncio.to_thread(backend.start)

    def _persisted_accounts(self) -> list[dict[str, str]]:
        """The account store (work_dir/accounts.json) — the daemon-facing
        source of truth. The panel DB stays authoritative for ownership; the
        service layer mirrors changes here through the account methods."""
        return [{"account_id": aid, "secret": a["secret"], "tag": a.get("tag", "")}
                for aid, a in sorted(self._backend.accounts_on_disk().items())]

    @staticmethod
    def _is_web_account(account: UserAccount) -> bool:
        return is_web_protocol(account.protocol) or is_web_protocol(
            account.settings.get("protocol") or account.settings.get("type"))

    def _merge_web_account_settings(self, account: UserAccount) -> None:
        if account.settings.get("secret") or account.account_id not in self._web_accounts:
            return
        # The platform's active/disable convergence deliberately sends a
        # minimal DTO.  Merge before `_ensure_secret`, otherwise a missing
        # settings object would mint a new credential before the saved row is
        # consulted.
        saved = dict(self._web_accounts[account.account_id])
        saved.update({k: v for k, v in account.settings.items() if v not in (None, "")})
        account.settings = saved
        if account.expire_at is None and saved.get("expire_at"):
            try:
                account.expire_at = datetime.fromisoformat(
                    str(saved["expire_at"]).replace("Z", "+00:00"))
            except ValueError:
                pass

    def _web_record(self, account: UserAccount) -> dict[str, Any]:
        """Convert the platform account DTO to mtg-proxy's persistent row."""
        self._merge_web_account_settings(account)
        record = {
            "account_id": account.account_id,
            "secret": raw_secret_key(account.settings.get("secret") or ""),
            "enabled": bool(account.enabled),
            "inbound_tags": [str(tag) for tag in (account.settings.get("inbound_tags") or [])],
            "ad_tag": str(account.settings.get("ad_tag") or account.settings.get("tag") or ""),
        }
        # Keep policy fields in the encrypted platform account settings.  They
        # are not credentials and must survive a panel restart.
        for key in (
            "expire_at", "data_limit_bytes", "ip_limit", "device_limit",
            "download_limit_mbps", "upload_limit_mbps", "client_conns",
            "max_connections", "quota_reset", "quota_bytes", "quota",
        ):
            value = account.settings.get(key)
            if key == "expire_at" and value is None:
                value = account.expire_at
            if value not in (None, ""):
                record[key] = value.isoformat() if hasattr(value, "isoformat") else value
        return record

    def _store_upsert(self, account: UserAccount) -> None:
        if self._is_web_account(account):
            self._web_accounts[account.account_id] = self._web_record(account)
            self._save_web_accounts()
            return
        store = self._backend.accounts_on_disk()
        store[account.account_id] = {
            "secret": str(account.settings.get("secret") or ""),
            "tag": str(account.settings.get("ad_tag") or ""),
        }
        self._backend.save_accounts(store)

    def _store_remove(self, account_id: str, *, protocol: str = "") -> None:
        if is_web_protocol(protocol):
            if self._web_accounts.pop(account_id, None) is not None:
                self._save_web_accounts()
            return
        store = self._backend.accounts_on_disk()
        if store.pop(account_id, None) is not None:
            self._backend.save_accounts(store)

    # ------------------------------------------------------------------ #
    # lifecycle
    # ------------------------------------------------------------------ #
    async def install(self) -> None:
        # the daemon is vendored inside the package — nothing to download
        self._backend._ensure_dir()
        if not self._all_inbounds():
            # field-reported bug: a fresh install refused to start with a
            # bare "no inbound" error. Seed the default listener so the
            # very first start succeeds; edit/delete it freely afterwards.
            self.settings["inbounds"] = [dict(ib) for ib in DEFAULT_INBOUNDS]
            logger.info("mtproto: seeded default inbound on port %s",
                        DEFAULT_INBOUNDS[0]["port"])

    async def uninstall(self, purge: bool = False) -> None:
        await self.stop()
        if purge:
            import shutil
            shutil.rmtree(self._backend.work_dir, ignore_errors=True)
            try:
                self._web_store_path.unlink()
            except OSError:
                pass

    async def start(self) -> None:
        all_inbounds = self._all_inbounds()
        if not all_inbounds:
            raise CoreError("MTProto core has no inbound — create one first")
        legacy = self._inbounds()
        if legacy:
            self._backend.write_config(legacy, self._persisted_accounts())
            self._backend.bump_generation()
            await asyncio.to_thread(self._backend.start)
        self._reconcile_mtg_backends()
        for backend in self._mtg_backends.values():
            await asyncio.to_thread(backend.start)

    async def stop(self) -> None:
        await asyncio.to_thread(self._backend.stop)
        for backend in self._mtg_backends.values():
            await asyncio.to_thread(backend.stop)

    async def status(self) -> CoreStatus:
        legacy_running = await asyncio.to_thread(self._backend.is_running)
        web_running: dict[str, bool] = {}
        for tag, backend in self._mtg_backends.items():
            try:
                web_running[tag] = await asyncio.to_thread(backend.is_running)
            except Exception as exc:  # noqa: BLE001
                web_running[tag] = False
                logger.warning("mtg-proxy status failed for %s: %s", tag, exc)
        running = legacy_running or any(web_running.values())
        health = HealthStatus.UNKNOWN
        message = None
        connections = 0
        if running:
            try:
                connections = await asyncio.to_thread(self._live_connections)
                health = HealthStatus.HEALTHY
            except CoreError as exc:
                health = HealthStatus.DEGRADED
                message = str(exc)
            expected = int(bool(self._inbounds())) + len(self._web_inbounds())
            if expected and (int(legacy_running) + sum(web_running.values()) != expected):
                health = HealthStatus.DEGRADED
                message = "one or more configured inbounds are not running"
        elif not self._all_inbounds():
            message = "no inbound configured yet"
        versions = [DAEMON_VERSION] if self._inbounds() else []
        versions += [MTG_PROXY_VERSION for _ in self._web_inbounds()]
        return CoreStatus(
            core_id="mtproto",
            state=CoreState.RUNNING if running else CoreState.STOPPED,
            health=health,
            core_version=" + ".join(dict.fromkeys(versions)) or None,
            version_reason=None if running or self._all_inbounds() else "not configured",
            message=message,
        )

    async def get_logs(self, tail: int = 200) -> AsyncIterator[str]:
        for line in await asyncio.to_thread(self._backend.logs, tail):
            yield line
        for backend in self._mtg_backends.values():
            for line in await asyncio.to_thread(backend.logs, tail):
                yield f"[{backend.tag}] {line}"

    async def listener_claims(self) -> list[ListenerClaim]:
        claims = [ListenerClaim(
            core_id="mtproto", protocol="mtproto", transport="tcp",
            address=ib.get("listen") or "0.0.0.0", port=int(ib["port"]),
            label=ib.get("tag") or f"mtproto-{ib['port']}")
            for ib in self._inbounds()]
        for ib in self._web_inbounds():
            frontend = self._web_frontend(ib)
            port = int(ib["port"] if frontend == "direct" else (ib.get("origin_port") or 8080))
            claims.append(ListenerClaim(
                core_id="mtproto", protocol="webproxy", transport="https",
                address=ib.get("listen") or "0.0.0.0", port=port,
                label=ib.get("tag") or f"webproxy-{port}"))
        return claims

    # ------------------------------------------------------------------ #
    # accounts
    # ------------------------------------------------------------------ #
    @staticmethod
    def _ensure_secret(account: UserAccount) -> str:
        secret = str(account.settings.get("secret") or "")
        if not _SECRET_RE.match(secret):
            secret = secrets.token_hex(16)
            account.settings["secret"] = secret
        return secret

    def _write_current(self) -> None:
        # Do not turn a WEB-only core into an empty legacy daemon config.
        if self._inbounds():
            self._backend.write_config(self._inbounds(), self._persisted_accounts())
            self._backend.bump_generation()

    async def _reload_after_account_change(self, web: bool) -> None:
        if web:
            await asyncio.to_thread(self._sync_mtg_accounts)
        elif self._inbounds() and await asyncio.to_thread(self._backend.is_running):
            await asyncio.to_thread(self._backend.reload)

    async def create_account(self, account: UserAccount) -> None:
        web = self._is_web_account(account)
        if web:
            self._merge_web_account_settings(account)
            if account.settings.get("secret"):
                # Accept a pasted dd/ee/base64 WEB credential without letting
                # the legacy plain-hex generator replace it first.
                account.settings["secret"] = raw_secret_key(account.settings["secret"])
        self._ensure_secret(account)          # minted in place → service persists it
        if web:
            account.settings["secret"] = raw_secret_key(account.settings["secret"])
        self._store_upsert(account)
        self._write_current()
        await self._reload_after_account_change(self._is_web_account(account))

    async def update_account(self, account: UserAccount) -> None:
        # secret/ad_tag edits arrive through settings; keep stored values
        await self.create_account(account)

    async def delete_account(self, account_id: str, protocol: str = "") -> None:
        web = is_web_protocol(protocol) or (
            account_id in self._web_accounts and protocol == "")
        self._store_remove(account_id, protocol=protocol)
        self._write_current()
        await self._reload_after_account_change(web)

    async def suspend_account(self, account_id: str, protocol: str = "") -> None:
        web = is_web_protocol(protocol) or (
            account_id in self._web_accounts and protocol == "")
        if web:
            row = self._web_accounts.get(account_id)
            if row is not None:
                # Keep the credential for resume; disabled is authoritative in
                # mtg-proxy and blocks new WEB handshakes immediately.
                row["enabled"] = False
                self._save_web_accounts()
        else:
            # entry removed → new handshakes with that secret fail instantly
            self._store_remove(account_id)
        self._write_current()
        await self._reload_after_account_change(web)

    async def resume_account(self, account: UserAccount) -> None:
        account.enabled = True
        await self.create_account(account)

    async def rotate_credentials(self, account: UserAccount) -> UserAccount:
        account.settings["secret"] = secrets.token_hex(16)
        await self.create_account(account)
        return account

    async def sync_accounts(
        self, accounts: list[UserAccount], *, prune: Iterable[str] | None = None,
    ) -> None:
        """Converge the two independent account stores without cross-erasure.

        ``prune=None`` is the core manager's full-replay contract: ``accounts``
        is the complete desired set, so a store with no rows of its protocol
        must become empty (not retain revoked credentials).  A scoped caller
        passes the account ids it owns in ``prune``; only those ids absent from
        ``accounts`` are removed, and every unrelated account is retained.
        """
        legacy_before = copy.deepcopy(self._backend.accounts_on_disk())
        web_before = copy.deepcopy(self._web_accounts)
        desired_legacy: dict[str, dict[str, str]] = {}
        desired_web: dict[str, dict[str, Any]] = {}
        for account in accounts:
            is_web = self._is_web_account(account)
            if is_web:
                self._merge_web_account_settings(account)
                if account.settings.get("secret"):
                    account.settings["secret"] = raw_secret_key(account.settings["secret"])
            self._ensure_secret(account)
            if is_web:
                account.settings["secret"] = raw_secret_key(account.settings["secret"])
                desired_web[account.account_id] = self._web_record(account)
            else:
                desired_legacy[account.account_id] = {
                    "secret": str(account.settings.get("secret") or ""),
                    "tag": str(account.settings.get("ad_tag") or ""),
                }

        desired_ids = set(desired_legacy) | set(desired_web)
        if prune is None:
            legacy_after = desired_legacy
            web_after = desired_web
            stale = (set(legacy_before) | set(web_before)) - desired_ids
        else:
            legacy_after = copy.deepcopy(legacy_before)
            web_after = copy.deepcopy(web_before)
            stale = set(prune) - desired_ids
            for account_id in stale:
                legacy_after.pop(account_id, None)
                web_after.pop(account_id, None)
            # An account changing protocol must not remain usable through its
            # old store as well as its new one.
            for account_id, row in desired_legacy.items():
                web_after.pop(account_id, None)
                legacy_after[account_id] = row
            for account_id, row in desired_web.items():
                legacy_after.pop(account_id, None)
                web_after[account_id] = row

        self._backend.save_accounts(legacy_after)
        self._web_accounts = web_after
        self._save_web_accounts()
        for account_id in stale:
            self._usage.forget(account_id)
        self._write_current()
        legacy_changed = legacy_after != legacy_before
        web_changed = web_after != web_before
        if web_changed:
            await self._reload_after_account_change(True)
        if legacy_changed:
            await self._reload_after_account_change(False)

    # ------------------------------------------------------------------ #
    # metrics
    # ------------------------------------------------------------------ #
    def _parse_metrics(self) -> tuple[dict[str, int], dict[str, int]]:
        """(octets_total per user, live connections per user)."""
        text = self._backend.fetch_prometheus_metrics()
        octets: dict[str, int] = {}
        live: dict[str, int] = {}
        for line in text.splitlines():
            m = _METRIC_RE.match(line.strip())
            if not m:
                continue
            user, value = m.group(1), int(m.group(2))
            name = m.group(0).split("{", 1)[0]
            if name.endswith("user_octets"):
                # user_octets already sums both relay directions
                octets[user] = max(octets.get(user, 0), value)
            elif name.endswith(("user_octets_from", "user_octets_to")):
                octets[user] = max(octets.get(user, 0), value)
            else:  # user_connects_curr gauge
                live[user] = value
        return octets, live

    def _live_connections(self) -> int:
        total = 0
        # A WEB-only core (or a core whose legacy listener is stopped) must
        # not scrape the legacy exporter and turn a healthy WEB relay into a
        # degraded status merely because that unused daemon is offline.
        if self._backend.is_running():
            _, live = self._parse_metrics()
            total = sum(live.values())
        for row in self._collect_web_metrics().values():
            total += int(row.get("connections") or 0)
        return total

    def _collect_web_metrics(self, *, include_stats: bool = False) -> dict[str, dict[str, Any]]:
        """Read and aggregate mtg-proxy's process-lifetime counters.

        A Zagros account can be granted to more than one WEB inbound.  Its
        counters must be summed before DeltaTracker sees them, otherwise each
        inbound would look like a separate account and the usage recorder would
        bill the same user once per listener.
        """
        aggregated: dict[str, dict[str, Any]] = {}
        for tag, backend in self._mtg_backends.items():
            accounting: dict[str, Any] = {"accounts": []}
            stats: dict[str, Any] = {}
            try:
                if backend.is_running():
                    try:
                        accounting = backend.accounting()
                    except Exception:
                        # A transient API failure must not turn a live
                        # cumulative counter into a zero/reset generation.
                        offline = getattr(backend, "persisted_accounting", None)
                        accounting = offline() if callable(offline) else accounting
                    if include_stats:
                        try:
                            stats = backend.stats()
                        except Exception as exc:
                            logger.warning("mtg-proxy stats failed for %s: %s", tag, exc)
                else:
                    offline = getattr(backend, "persisted_accounting", None)
                    if callable(offline):
                        accounting = offline()
            except Exception as exc:  # noqa: BLE001 — one broken relay must not hide others
                logger.warning("mtg-proxy metrics failed for %s: %s", tag, exc)
                continue
            for row in accounting.get("accounts") or []:
                account_id = str(row.get("name") or "")
                if not account_id or account_id == "__zagros_empty__":
                    continue
                item = aggregated.setdefault(account_id, {
                    "uplink": 0, "downlink": 0, "connections": 0,
                    "ips": set(), "last_seen": None, "inbounds": set(),
                })
                # mtg-proxy: bytes_in = client -> destination (uplink),
                # bytes_out = destination -> client (downlink).
                item["uplink"] += max(0, int(row.get("bytes_in") or 0))
                item["downlink"] += max(0, int(row.get("bytes_out") or 0))
                item["connections"] += max(0, int(row.get("active_connections") or 0))
                item["inbounds"].add(tag)
                user_stats = (stats.get("users") or {}).get(account_id) or {}
                ips = user_stats.get("connected_ips") or user_stats.get("external_ips") or []
                item["ips"].update(str(ip) for ip in ips if str(ip).strip())
                last_seen = row.get("last_seen") or user_stats.get("last_seen")
                if last_seen and (item["last_seen"] is None or str(last_seen) > str(item["last_seen"])):
                    item["last_seen"] = last_seen
                for ip, seen in (user_stats.get("connected_ips_last_seen") or {}).items():
                    if seen and (item["last_seen"] is None or str(seen) > str(item["last_seen"])):
                        item["last_seen"] = seen
        return aggregated

    @staticmethod
    def _session_datetime(value: Any) -> datetime | None:
        if not value:
            return None
        try:
            if isinstance(value, (int, float)):
                stamp = float(value)
                if stamp > 10_000_000_000:
                    stamp /= 1000
                return datetime.fromtimestamp(stamp, tz=timezone.utc)
            return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except (ValueError, TypeError, OverflowError, OSError):
            return None

    async def get_usage(
        self, account_ids: list[str] | None = None, since: Any | None = None,
    ) -> list[UsageRecord]:
        wanted = set(account_ids) if account_ids is not None else None
        totals: dict[str, tuple[int, int]] = {}
        legacy_running = await asyncio.to_thread(self._backend.is_running)
        if legacy_running:
            try:
                octets, _ = await asyncio.to_thread(self._parse_metrics)
                for account_id, total in octets.items():
                    if wanted is None or account_id in wanted:
                        # The legacy daemon sums both directions.  Preserve its
                        # historical conservative downlink-only accounting.
                        totals[account_id] = (0, int(total))
            except CoreError:
                pass
        web = await asyncio.to_thread(self._collect_web_metrics)
        for account_id, item in web.items():
            if wanted is not None and account_id not in wanted:
                continue
            old_up, old_down = totals.get(account_id, (0, 0))
            totals[account_id] = (old_up + int(item["uplink"]), old_down + int(item["downlink"]))
        # Preserve the legacy daemon's historical zero-row behavior while it
        # is running.  Do not synthesize zero WEB rows: an offline relay (or a
        # temporarily unavailable API) has no live counter row, and writing a
        # zero cursor would make the next persisted counter look like a new
        # generation and double-bill it.  DeltaTracker handles a real reset
        # when the next non-zero cumulative value arrives.
        if wanted is not None and legacy_running:
            for account_id in wanted:
                if account_id not in self._web_accounts:
                    totals.setdefault(account_id, (0, 0))
        records: list[UsageRecord] = []
        for account_id in sorted(totals):
            up, down = totals[account_id]
            delta_up, delta_down = self._usage.observe(account_id, up, down)
            records.append(UsageRecord(
                core_id="mtproto", account_id=account_id,
                uplink_bytes=delta_up, downlink_bytes=delta_down,
            ))
        return records

    async def get_online_devices(
        self, account_ids: list[str] | None = None,
    ) -> list[DeviceSession]:
        wanted = set(account_ids) if account_ids is not None else None
        sessions: list[DeviceSession] = []
        if await asyncio.to_thread(self._backend.is_running):
            try:
                _, live = await asyncio.to_thread(self._parse_metrics)
                for account_id, count in live.items():
                    if count > 0 and (wanted is None or account_id in wanted):
                        sessions.append(DeviceSession(
                            core_id="mtproto", account_id=account_id, ip=None,
                            metadata={"connections": count},
                        ))
            except CoreError:
                pass
        web = await asyncio.to_thread(self._collect_web_metrics, include_stats=True)
        for account_id, item in web.items():
            if wanted is not None and account_id not in wanted:
                continue
            count = int(item.get("connections") or 0)
            ips = sorted(item.get("ips") or [])
            if ips:
                for ip in ips:
                    sessions.append(DeviceSession(
                        core_id="mtproto", account_id=account_id, ip=ip,
                        last_activity=self._session_datetime(item.get("last_seen")),
                        metadata={
                            "connections": count, "identity": "source_ip",
                            "provider": "mtg-proxy", "inbounds": sorted(item["inbounds"]),
                        },
                    ))
            elif count > 0:
                # mtg-proxy can omit client IPs when tracking is disabled or a
                # client does not report them.  Never invent a stable device
                # fingerprint; use the existing connection-count fallback.
                sessions.append(DeviceSession(
                    core_id="mtproto", account_id=account_id, ip=None,
                    last_activity=self._session_datetime(item.get("last_seen")),
                    metadata={
                        "connections": count, "identity": "connection_count",
                        "provider": "mtg-proxy", "inbounds": sorted(item["inbounds"]),
                    },
                ))
        return sessions

    # ------------------------------------------------------------------ #
    # client config
    # ------------------------------------------------------------------ #
    def _web_targets(self, account: UserAccount) -> list[dict[str, Any]]:
        targets = self._web_inbounds()
        tags = {str(tag) for tag in (account.settings.get("inbound_tags") or [])}
        if tags:
            targets = [ib for ib in targets if str(ib.get("tag")) in tags]
        return targets

    @staticmethod
    def _web_tg_url(host: str, secret: str) -> str:
        # This is the exact deep-link shape emitted by mtg-proxy's `access`
        # command.  WEB has no TCP port or ss:// share-link representation.
        return "tg://webproxy?" + urlencode({"secret": secret, "server": host})

    def _web_client_config(self, account: UserAccount, inbound: dict[str, Any],
                           context: Any | None = None) -> ClientConfig:
        from app.cores.delivery import resolve_delivery_host

        # An inbound host is the core's explicit default, while the ambient
        # context is the request/node-specific override.  In particular,
        # force_public_host must win even when the listener has a legacy Host
        # value; otherwise an Application lease can be sealed with the wrong
        # node address.  Without a forced node, preserve the existing explicit
        # host-first behavior and use the context as a fallback.
        configured_host = (str(inbound.get("host") or "").strip()
                           or self.settings.get("advertise_host"))
        host = resolve_delivery_host(
            configured_host, context, inbound.get("listen"))
        if not host:
            raise CoreError("WEB proxy client config requires a public hostname")
        secret = dd_secret(raw_secret_key(account.settings.get("secret") or ""))
        payload = {
            "format": "webproxy",
            "hostname": host,
            "server": host,
            "secret": secret,
            "dd": secret,
            "tg_url": self._web_tg_url(host, secret),
        }
        if inbound.get("base_path"):
            payload["base_path"] = str(inbound["base_path"])
        return ClientConfig(
            core_id="mtproto", protocol="webproxy", engine="telegram-web",
            payload=payload, display_name="Telegram WEB Proxy",
            inbound_tag=str(inbound.get("tag") or ""),
        )

    async def client_config_items(
        self, account: UserAccount, node: Any | None = None,
    ) -> list[ClientConfig]:
        if self._is_web_account(account):
            targets = self._web_targets(account)
            if not targets:
                raise CoreError("No WEB proxy inbound is available for this account")
            return [self._web_client_config(account, ib, node) for ib in targets]
        return [await self.build_client_config(account, node)]

    @staticmethod
    def _mtproto_tg_url(server: str, port: int, secret: str) -> str:
        """The deep-link shape emitted by the vendored MTProto daemon."""
        return "tg://proxy?" + urlencode(
            {"server": server, "port": port, "secret": secret}, safe=":")

    def _legacy_tg_links(self, inbound: dict[str, Any], server: str,
                         secret: str) -> list[dict[str, str]]:
        """Build links for the modes the daemon actually serves.

        The daemon has one global mode set for its legacy listeners.  A link
        must therefore use the raw secret for classic, ``dd`` for secure, and
        ``ee`` + the FakeTLS domain hex for fake-TLS; using the WEB ``dd``
        spelling for every mode would produce a link that cannot connect.
        """
        raw_modes, tls_domain = self._backend._client_modes(self._inbounds())
        if isinstance(raw_modes, dict):
            enabled = {name: bool(raw_modes.get(name))
                       for name in ("classic", "secure", "tls")}
        else:
            # A few test doubles and older backends expose a set of enabled
            # names rather than the daemon's boolean mapping.
            names = raw_modes or ()
            enabled = {name: name in names for name in ("classic", "secure", "tls")}
        domain = str(tls_domain or "www.google.com")
        candidates: list[tuple[str, str]] = []
        if enabled["classic"]:
            candidates.append(("classic", secret))
        if enabled["secure"]:
            candidates.append(("secure", "dd" + secret))
        if enabled["tls"]:
            candidates.append(("fake-TLS", "ee" + secret + domain.encode().hex()))
        return [
            {"mode": mode, "url": self._mtproto_tg_url(server, int(inbound["port"]), value)}
            for mode, value in candidates
        ]

    def _legacy_inbound_for_settings(self, settings: dict[str, Any]) -> dict[str, Any]:
        inbounds = self._inbounds()
        if not inbounds:
            raise CoreError("MTProto core has no inbound to build a config for")
        inbound = inbounds[0]
        tags = settings.get("inbound_tags") or []
        for ib in inbounds:
            if (ib.get("tag") or f"mtproto-{ib['port']}") in tags:
                inbound = ib
                break
        return inbound

    def _legacy_inbound_for_account(self, account: UserAccount) -> dict[str, Any]:
        return self._legacy_inbound_for_settings(account.settings)

    def legacy_telegram_links_for_settings(
        self, settings: dict[str, Any],
    ) -> list[dict[str, str]]:
        """Build links for an already-persisted account without minting secrets.

        The admin credential view is synchronous, while the normal client-config
        builder is async.  Both use this same mode/host implementation; invalid
        or incomplete legacy rows simply have no link rather than a fabricated
        credential.
        """
        from app.cores.delivery import resolve_delivery_host

        try:
            inbound = self._legacy_inbound_for_settings(settings)
            server = resolve_delivery_host(
                self.settings.get("advertise_host"), None, inbound.get("listen"))
            secret = str(settings.get("secret") or "")
            if not server or not _SECRET_RE.fullmatch(secret):
                return []
            return self._legacy_tg_links(inbound, server, secret)
        except (CoreError, KeyError, TypeError, ValueError):
            return []

    async def build_client_config(
        self, account: UserAccount, node: Any | None = None,
    ) -> ClientConfig:
        from app.cores.delivery import resolve_delivery_host

        if self._is_web_account(account):
            items = await self.client_config_items(account, node)
            return items[0]
        inbound = self._legacy_inbound_for_account(account)
        server = resolve_delivery_host(
            self.settings.get("advertise_host"), node, inbound.get("listen"))
        if not server:
            raise CoreError(
                "MTProto client config requires settings.advertise_host")
        secret = self._ensure_secret(account)
        links = self._legacy_tg_links(inbound, server, secret)
        payload: dict[str, Any] = {
            "format": "mtproto",
            "server": server,
            "port": int(inbound["port"]),
            "secret": secret,
            "ad_tag": str(account.settings.get("ad_tag") or ""),
        }
        if links:
            payload["tg_url"] = links[0]["url"]
            payload["tg_links"] = links
        return ClientConfig(
            core_id="mtproto", protocol="mtproto", engine="mtproto",
            payload=payload, display_name="MTProto Proxy",
            inbound_tag=str(inbound.get("tag") or f"mtproto-{inbound['port']}"),
        )

    async def describe_delivery(
        self, account: UserAccount, context: Any | None = None,
    ) -> Any:
        if not self._is_web_account(account):
            return await super().describe_delivery(account, context)
        from app.cores.delivery import (
            ArtifactKind, DeliveryArtifact, DeliveryField, DeliveryProfile,
            DeliverySection,
        )

        sections: list[DeliverySection] = []
        targets = self._web_targets(account)
        if not targets:
            sections.append(DeliverySection(
                protocol="webproxy", title="Telegram WEB Proxy", engine="telegram-web",
                artifacts=[DeliveryArtifact(
                    kind=ArtifactKind.NOTE, label="Unavailable",
                    note="No WEB proxy inbound is available for this account.",
                )],
            ))
            return DeliveryProfile(core_id="mtproto", sections=sections)
        for inbound in targets:
            config = self._web_client_config(account, inbound, context)
            host = str(config.payload["hostname"])
            secret = str(config.payload["secret"])
            section = DeliverySection(
                protocol="webproxy", title="Telegram WEB Proxy",
                engine="telegram-web", inbound_tag=config.inbound_tag,
                artifacts=[
                    DeliveryArtifact(
                        kind=ArtifactKind.FIELDS, label="WEB proxy connection",
                        fields=[
                            DeliveryField(key="hostname", label="Hostname", value=host),
                            DeliveryField(key="secret", label="dd secret", value=secret, secret=True),
                        ],
                    ),
                    DeliveryArtifact(
                        kind=ArtifactKind.LINK, label="Open in Telegram",
                        content=str(config.payload["tg_url"]), qr=True,
                    ),
                    DeliveryArtifact(
                        kind=ArtifactKind.NOTE, label="Client requirement",
                        note=("Use Telegram Desktop 7.1.2 or later. Enter the hostname and dd secret "
                              "in the WEB proxy form; the link opens the same form. HTTPS/CDN fronting "
                              "must be configured by the server operator."),
                    ),
                ],
            )
            sections.append(section)
        return DeliveryProfile(core_id="mtproto", sections=sections)
