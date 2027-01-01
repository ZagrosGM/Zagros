"""XrayDriver — the original Zagros core, adapted to the multi-core contract.

Ownership split (Dependency Inversion):
  * this class holds the *policy*: inbound selection, XTLS-flow sanitization,
    suspend/update semantics, usage-delta computation, sealed payload shaping.
  * :class:`XrayBackend` holds the *mechanics*: process control, gRPC calls,
    node fan-out. Production wires ``LegacyXrayBackend``; tests wire fakes.

Until Phase 3 rewires configuration, process/config details still come from
the legacy singletons (env-based), exactly as Zagros works today.
"""
from __future__ import annotations

import asyncio
import base64
import logging
import os
import random
import secrets
from collections import defaultdict
from collections.abc import AsyncIterator, Mapping
from datetime import datetime, timezone
from typing import Any, ClassVar

from app.cores.base import BaseCoreDriver
from app.cores.exceptions import CoreError
from app.cores.outbounds.stream_render import xray_stream_settings
from app.cores.outbounds.model import Outbound, OutboundKind, TranslatedOutbound, UnsupportedOutbound
from app.cores.shadowsocks import (
    SS2022_AES_METHODS,
    SS2022_PSK_BYTES,
    XRAY_SS_ACCOUNT_METHODS,
    ensure_ss2022_multi_user,
    is_ss2022_method,
    normalize_ss_outbound_method,
    ss2022_inbound_credentials,
    ss2022_key_size,
    ss2022_user_client,
    ss_outbound_methods,
    validate_ss2022_server_key,
)
from app.cores.routing.model import (
    RouteContext,
    RoutingRule,
    RuleAction,
    TranslatedRoute,
    UnsupportedRule,
)
from app.cores.types import (
    Capability,
    ChainEndpoint,
    ClientConfig,
    CoreMetadata,
    CoreState,
    CoreStatus,
    DeviceSession,
    HealthStatus,
    ListenerClaim,
    UsageRecord,
    UserAccount,
)

logger = logging.getLogger("zagros.cores.drivers.xray")

FLOW_NONE = ""  # XTLSFlows.NONE.value — XTLS only supports TCP/mKCP + tls/reality

# Schema defaults for wizard-only RAW/HTTP camouflage fields.  Drivers own
# their translation defaults because native node agents vendor ``app.cores``
# without the panel UI's complete Studio wizard module.
_XRAY_TCP_HTTP_DEFAULTS: dict[str, Any] = {
    "path": "/",
    "host": None,
    "http_method": "GET",
    "request_headers": None,
    "response_status": 200,
    "response_reason": "OK",
    "response_headers": None,
}

_PROTOCOL_SETTINGS_KEYS: dict[str, set[str]] = {
    "vmess": {"id"},
    "vless": {"id", "flow"},
    "trojan": {"password", "flow"},
    "shadowsocks": {"password", "method", "key", "ipsk"},
}
_PROTOCOLS = set(_PROTOCOL_SETTINGS_KEYS)


class XrayDriver(BaseCoreDriver):
    """Driver for Xray-core (VLESS / VMess / Trojan / Shadowsocks)."""

    metadata: ClassVar[CoreMetadata] = CoreMetadata(
        id="xray",
        name="Xray-core",
        description=(
            "Original Zagros engine. Managed over the gRPC Handler/Stats API, "
            "with fan-out to panel-connected nodes (zagros-node)."
        ),
        protocols=sorted(_PROTOCOLS),
        capabilities={
            Capability.USER_MANAGEMENT,
            Capability.SUSPEND_RESUME,
            Capability.USAGE_ACCOUNTING,
            Capability.ONLINE_TRACKING,
            Capability.SERVICE_CONTROL,
            Capability.SELF_INSTALL,
            Capability.CLIENT_CONFIG,
            Capability.MULTI_NODE,
            Capability.ROUTING,
            Capability.GEO_ROUTING,
            Capability.OUTBOUND_MANAGEMENT,
            Capability.CHAIN_ROUTING,
            Capability.UDP_SUPPORT,
        },
        config_schema={
            "type": "object",
            "properties": {
                "executable_path": {"type": "string", "default": "/var/lib/zagros/cores/xray/bin/xray"},
                "assets_path": {"type": "string", "default": "/var/lib/zagros/cores/xray/assets"},
                "config_path": {"type": "string", "default": "/var/lib/zagros/cores/xray/xray_config.json"},
            },
        },
        default_settings={
            "executable_path": "/var/lib/zagros/cores/xray/bin/xray",
            "assets_path": "/var/lib/zagros/cores/xray/assets",
            "config_path": "/var/lib/zagros/cores/xray/xray_config.json",
            # Explicit so a standalone node's root relocation also relocates
            # materialized TLS pairs instead of falling back to a panel path.
            "cert_dir": "/var/lib/zagros/cores/xray/certs",
        },
        homepage="https://github.com/XTLS/Xray-core",
        release_repo="XTLS/Xray-core",
        studio_inbounds_path="/inbounds",
    )

    def __init__(self, settings: dict[str, Any] | None = None, *, backend: "Any | None" = None):
        super().__init__(settings)
        if backend is None:
            if self.settings.get("_runtime_mode") == "node":
                # Native agents must never import the panel's legacy database,
                # singleton Xray process, or Marzban-compatible node fan-out.
                from app.cores.drivers.xray.standalone import StandaloneXrayBackend

                backend = StandaloneXrayBackend(self.settings)
            else:
                from app.cores.drivers.xray.backend import LegacyXrayBackend

                backend = LegacyXrayBackend(self.settings)
        self._backend = backend
        from app.cores.stats import DeltaTracker

        # BaseCoreDriver persists a tracker named ``_usage``.  The old private
        # name ``_deltas`` made Xray the only cumulative provider whose
        # baseline vanished on every panel restart.
        self._usage = DeltaTracker()
        self._deltas = self._usage  # one-release compatibility for extensions
        self._managed_native_outbounds: list[dict[str, Any]] = []

    # ------------------------------------------------------------------ #
    # durable usage baselines
    # ------------------------------------------------------------------ #
    @staticmethod
    def _usage_persistence_key(node_id: int | None, email: str) -> str:
        # The main process is by far the common case and keeps the historical
        # plain provider identity. Native-node counters remain independently
        # restart-safe instead of being collapsed into an ambiguous sum.
        return email if node_id is None else f"{email}::node::{node_id}"

    @staticmethod
    def _usage_tracker_key(value: str) -> tuple[int | None, str]:
        email, marker, raw_node = value.rpartition("::node::")
        if marker:
            try:
                return int(raw_node), email
            except ValueError:
                pass
        return None, value

    def usage_tracker_snapshot(
        self, account_ids: list[str] | None = None,
    ) -> dict[str, tuple[int, int]]:
        wanted = set(account_ids) if account_ids is not None else None
        out: dict[str, tuple[int, int]] = {}
        for key, totals in self._usage.baseline_snapshot().items():
            if not isinstance(key, tuple) or len(key) != 2:
                continue
            node_id, email = key
            if wanted is not None and email not in wanted:
                continue
            out[self._usage_persistence_key(node_id, str(email))] = totals
        return out

    def restore_usage_baselines(self, baselines: dict) -> None:
        self._usage.restore({
            self._usage_tracker_key(str(key)): (int(value[0]), int(value[1]))
            for key, value in (baselines or {}).items()
        })

    # ------------------------------------------------------------------ #
    # helpers / policy
    # ------------------------------------------------------------------ #
    def export_config_document(self) -> dict[str, Any]:
        """Studio seed: the legacy engine's REAL current config document (the
        file xray actually runs — read from disk so the studio edits the true
        document, works while stopped). A never-initialised installation gets
        a complete minimal skeleton (the legacy ``XRayConfig`` cannot start
        from a bare ``{"inbounds": []}`` — it validates outbounds too)."""
        import json

        instance_settings = getattr(self, "settings", {})
        if instance_settings.get("_runtime_mode") == "node":
            XRAY_JSON = str(instance_settings.get("config_path") or "xray_config.json")
        else:
            try:
                from config import XRAY_JSON
            except Exception:  # noqa: BLE001 — stand-alone usage without host config
                XRAY_JSON = "xray_config.json"
        if not os.path.exists(XRAY_JSON):
            return {
                "log": {"loglevel": "warning"},
                "inbounds": [],
                "outbounds": [
                    {"protocol": "freedom", "tag": "DIRECT"},
                    {"protocol": "blackhole", "tag": "BLOCK"},
                ],
                "routing": {"domainStrategy": "IPIfNonMatch", "rules": []},
            }
        try:
            with open(XRAY_JSON, encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError) as exc:
            raise CoreError(f"cannot read the legacy xray document '{XRAY_JSON}': {exc}") from exc

    # ------------------------------------------------------------------ #
    # Config Studio bridge — the old gap: xray exported its
    # document but had NO apply path, so wizard-created inbounds lived only
    # in the studio store and never became real listeners (field report:
    # "inbound created in wizard does not appear / does nothing").
    #
    # Bridge contract: validate+translate STRICTLY in the driver (unknown
    # wizard fields and unmappable combos fail loudly), then hand the full
    # document to the backend which persists it, reloads the live catalog
    # singleton, and restarts a running core.
    # ------------------------------------------------------------------ #
    _STUDIO_PROTOCOLS = {
        "vless", "vmess", "trojan", "shadowsocks", "socks", "http", "dokodemo-door",
    }
    # Classic AEAD uses password/cipher_type protobuf accounts.  The two AES
    # SS-2022 methods use a separate key-only account message; 2022-ChaCha is
    # not accepted in Xray's multi-user user list.  ivCheck is not a cipher.
    _SS_CLASSIC_METHODS = frozenset({
        "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
        "xchacha20-ietf-poly1305",
    })
    _SS_ACCOUNT_METHODS = XRAY_SS_ACCOUNT_METHODS
    _SS2022_PSK_BYTES = SS2022_PSK_BYTES
    # verified live against Xray 26.3.27 (`xray run -test` per cell):
    # REALITY is only constructible on RAW/XHTTP/gRPC transports, and only
    # makes protocol sense for VLESS/Trojan (the AES-auth protocols cannot do
    # the reality handshake); h2/quic/old-mKCP-header transports were removed
    # upstream ("migrated to XHTTP stream-one H2 & H3").
    _STUDIO_TRANSPORTS = {"tcp", "ws", "httpupgrade", "grpc", "xhttp", "mkcp"}
    _REALITY_PROTOCOLS = {"vless", "trojan"}
    _REALITY_TRANSPORTS = {"tcp", "xhttp", "grpc"}
    _STUDIO_KNOWN_FIELDS = {
        "tag", "protocol", "listen", "port", "transport", "security",
        "path", "host", "headers", "service_name", "authority", "mode",
        "sni", "alpn", "certificate", "certificate_key", "fingerprint",
        "public_key", "flow", "method", "key", "ipsk",
        "address", "target_port", "auth", "username", "password",
        "mtu", "tti", "congestion",
        # transport depth, all real xray mappings:
        # ws arbitrary headers; gRPC multiMode; RAW/TCP HTTP camouflage
        # (tcpSettings.header.type = "http" with full request/response).
        "multi_mode",
        "header_type", "http_method", "request_headers",
        "response_status", "response_reason", "response_headers",
        # certificate-by-path wizard mode (validated
        # against the same PEM rules as pasted content).
        "certificate_path", "certificate_key_path",
        # VLESS-native encryption (xray vlessenc / ML-KEM-768): the inbound
        # holds the PRIVATE decryption key; `encryption` is the client-side
        # mirror 3x-ui stores on the inbound row (stripped before xray sees
        # it — the binary refuses a per-client/inbound `encryption`). The
        # inbound-level `flow` is applied as the default for its users.
        "decryption", "encryption", "testseed",
        # XHTTP (SplitHTTP) full knob matrix — streamSettings.xhttpSettings.
        # Client-only knobs are tolerated here (xray's inbound ignores them
        # but ACCEPTS the keys; 3x-ui stores them on the inbound row so the
        # share-link builder can hand them to clients) — validated by
        # `xray run -test` on 26.11.9.
        "scMaxEachPostBytes", "scMaxBufferedPosts", "scMinPostsIntervalMs",
        "scStreamUpServerSecs", "serverMaxHeaderBytes",
        "xPaddingBytes", "xPaddingObfsMode", "xPaddingKey", "xPaddingHeader",
        "xPaddingPlacement", "xPaddingMethod",
        "sessionIDPlacement", "sessionIDKey", "sessionIDTable", "sessionIDLength",
        "seqPlacement", "seqKey",
        "uplinkDataPlacement", "uplinkDataKey", "uplinkChunkSize",
        "uplinkHTTPMethod", "noSSEHeader", "noGRPCHeader",
        "xmux_maxConcurrency", "xmux_maxConnections", "xmux_cMaxReuseTimes",
        "xmux_hMaxRequestTimes", "xmux_hMaxReusableSecs", "xmux_hKeepAlivePeriod",
        # server-side depth (report: "the wizard has no advanced stream settings"):
        # every key below lands in the native streamSettings / sniffing /
        # allocate block and was verified with `xray run -test` on 26.11.9.
        "udp_relay",
        "heartbeatPeriod",
        "idle_timeout", "health_check_timeout", "permit_without_stream",
        "initial_windows_size",
        "uplinkCapacity", "downlinkCapacity", "readBufferSize", "writeBufferSize",
        "cwndMultiplier", "maxSendingWindow",
        "accept_proxy_protocol",
        "sockopt_mark", "sockopt_tcp_fast_open", "sockopt_tcp_fast_open_queue",
        "sockopt_tcp_no_delay", "sockopt_tcp_mptcp", "sockopt_tcp_keep_alive_idle",
        "sockopt_tcp_keep_alive_interval", "sockopt_tcp_user_timeout",
        "sockopt_tcp_congestion", "sockopt_tcp_window_clamp", "sockopt_tcp_max_seg",
        "sockopt_penetrate", "sockopt_v6only", "sockopt_domain_strategy",
        "sockopt_tproxy", "sockopt_interface", "sockopt_bind_address",
        "sockopt_trusted_xff", "sockopt_custom",
        "sniffing_enabled", "dest_override", "sniffing_route_only",
        "sniffing_metadata_only", "sniffing_domains_excluded",
        "allocate_strategy", "allocate_refresh", "allocate_concurrency",
    }

    #: transports where xray actually reads ``sockopt.trustedXForwardedFor``
    _TRUSTED_XFF_TRANSPORTS = {"ws", "httpupgrade", "xhttp"}
    _TRANSPORT_LIKE_NETWORKS = {"tcp", "raw"}

    def _ss_work_dir(self) -> str:
        configured = str(self.settings.get("work_dir") or "").strip()
        if configured:
            return configured
        # cert_dir and config_path have production defaults under the same
        # core directory.  Tests and standalone nodes can relocate both; the
        # iPSK therefore survives panel/container restarts without writing to
        # the checkout when a caller supplies a relocated cert_dir.
        cert_dir = str(self.settings.get("cert_dir") or "").strip()
        if cert_dir:
            return os.path.dirname(os.path.abspath(cert_dir))
        config_path = str(self.settings.get("config_path") or "").strip()
        if config_path:
            return os.path.dirname(os.path.abspath(config_path))
        return os.getcwd()

    def _ss_server_psk(self, method: str) -> str:
        """Load or create the persistent server iPSK for an SS-2022 method."""
        size = ss2022_key_size(method)
        if not size:
            return ""
        work_dir = self._ss_work_dir()
        path = os.path.join(work_dir, f".ss-2022-psk-{size}")
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                stored = fh.read().strip()
            try:
                validate_ss2022_server_key(stored, method)
            except ValueError as exc:
                raise CoreError(f"persistent SS-2022 iPSK '{path}' is invalid: {exc}") from exc
            os.chmod(path, 0o600)
            return stored
        os.makedirs(work_dir, exist_ok=True)
        psk = base64.b64encode(secrets.token_bytes(size)).decode("ascii")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(psk + "\n")
        return psk

    def _materialize_ss2022_inbounds(
        self, inbounds: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """Add durable iPSKs and normalize native SS-2022 user rows.

        This runs only at the apply boundary.  Translation/preview remains a
        pure operation, while the native document and every later restart use
        exactly the same server key.
        """
        import copy as _copy

        result = _copy.deepcopy(inbounds)
        for inbound in result:
            if str(inbound.get("protocol") or "") != "shadowsocks":
                continue
            settings = inbound.setdefault("settings", {})
            method = str(
                settings.get("method") or inbound.get("method") or ""
            ).strip().lower()
            if not is_ss2022_method(method):
                continue
            supplied = (
                settings.get("password") or settings.get("key")
                or inbound.get("password") or inbound.get("key")
            )
            try:
                server_key = (validate_ss2022_server_key(supplied, method)
                              if supplied else self._ss_server_psk(method))
            except ValueError as exc:
                raise CoreError(f"SS-2022 inbound '{inbound.get('tag')}': {exc}") from exc
            settings["method"] = method
            settings["password"] = server_key
            for list_key in ("clients", "users"):
                rows = settings.get(list_key)
                if not isinstance(rows, list):
                    continue
                normalized: list[dict[str, Any]] = []
                for row in rows:
                    if not isinstance(row, dict):
                        raise CoreError(
                            f"SS-2022 inbound '{inbound.get('tag')}' has an invalid user row"
                        )
                    row_method = str(row.get("method") or "").strip().lower()
                    if row_method and row_method != method:
                        raise CoreError(
                            f"SS-2022 inbound '{inbound.get('tag')}' users must have empty "
                            "method (or the same listener method)"
                        )
                    normalized.append(ss2022_user_client(row, method, server_key))
                settings[list_key] = normalized
            try:
                ensure_ss2022_multi_user(inbound)
            except ValueError as exc:
                raise CoreError(
                    f"SS-2022 inbound '{inbound.get('tag')}': {exc}"
                ) from exc
        return result

    async def apply_studio_document(self, document: dict[str, Any]) -> None:
        """Adopt the studio document as THE running xray configuration."""
        inbounds = (document or {}).get("inbounds")
        if not isinstance(inbounds, list) or not inbounds:
            raise CoreError(
                "the xray studio document must carry at least ONE inbound — "
                "xray cannot boot an empty listener set (legacy validation)."
            )
        # Reuse the REALITY material (privateKey/publicKey/shortIds) the running
        # config already has for each tag. Without this every studio apply
        # regenerates keys for ALL reality inbounds and breaks every existing
        # client link (the public key and short id change).
        self._reality_carry = self._current_reality_material()
        try:
            translated = self._materialize_ss2022_inbounds([
                self._studio_entry_to_native(dict(raw)) for raw in inbounds
            ])
        finally:
            self._reality_carry = {}
        tags = [str(ib.get("tag") or "") for ib in translated]
        if any(not t for t in tags) or len(set(tags)) != len(tags):
            raise CoreError("every inbound needs a unique, non-empty tag.")
        import copy as _copy

        doc = _copy.deepcopy(document)
        doc["inbounds"] = translated
        apply = getattr(self._backend, "apply_config_document", None)
        if apply is None:
            raise CoreError(
                "this xray backend cannot apply studio documents — upgrade the "
                "panel; the studio bridge ships in the core backend."
            )
        await asyncio.to_thread(apply, doc)

    def _current_reality_material(self) -> dict[str, dict[str, Any]]:
        """tag -> existing ``realitySettings`` of the config xray currently runs."""
        carry: dict[str, dict[str, Any]] = {}
        try:
            current = self.export_config_document()
        except Exception:  # noqa: BLE001 — no readable config yet: nothing to keep
            return carry
        for ib in (current or {}).get("inbounds") or []:
            if not isinstance(ib, dict):
                continue
            reality = ((ib.get("streamSettings") or {}).get("realitySettings")
                       or {})
            if reality.get("privateKey") and ib.get("tag"):
                carry[str(ib["tag"])] = dict(reality)
        return carry

    def _studio_entry_to_native(self, raw: dict[str, Any]) -> dict[str, Any]:
        """Wizard entry {tag, protocol, port, transport, security, …fields} →
        native xray inbound (``streamSettings`` shape exactly as the legacy
        ``XRayConfig._resolve_inbounds`` parses it back into the user
        catalog). Entries that already look native pass through untouched —
        that is how Advanced Mode edits survive the bridge."""
        if "streamSettings" in raw or "settings" in raw:
            return dict(raw)  # already native (Advanced Mode / seeded file)

        proto = str(raw.get("protocol") or "")
        if proto not in self._STUDIO_PROTOCOLS:
            raise CoreError(
                f"studio inbound '{raw.get('tag')}': protocol '{proto}' is not "
                f"an xray server inbound ({', '.join(sorted(self._STUDIO_PROTOCOLS))}). "
                "WireGuard is an OUTBOUND-only protocol in Xray (use the "
                "WireGuard core, or sing-box >= 1.11, for a WireGuard listener)."
            )
        unknown = sorted(set(raw) - self._STUDIO_KNOWN_FIELDS)
        if unknown:
            raise CoreError(
                f"studio inbound '{raw.get('tag')}': fields not translatable to "
                f"a native xray inbound: {unknown} — edit the raw document in "
                "Advanced Mode instead."
            )
        tag = str(raw.get("tag") or "").strip()
        if not tag:
            raise CoreError("studio inbound needs a non-empty tag.")
        try:
            port = int(raw["port"])
        except (KeyError, TypeError, ValueError) as exc:
            raise CoreError(f"studio inbound '{tag}' needs a numeric port.") from exc
        transport = str(raw.get("transport") or "tcp").lower()
        security = str(raw.get("security") or "none").lower()
        certificate_keys = ("certificate", "certificate_key",
                            "certificate_path", "certificate_key_path")
        if security != "tls" and any(raw.get(key) for key in certificate_keys):
            raise CoreError(
                f"studio inbound '{tag}': certificate material is only valid "
                "when security=tls; clear the certificate fields for "
                f"security={security}."
            )
        if transport not in self._STUDIO_TRANSPORTS:
            raise CoreError(
                f"studio inbound '{tag}': transport '{transport}' is removed/not "
                "available in current Xray — supported: tcp, ws, httpupgrade, "
                "grpc, xhttp, mkcp (h2/quic were removed upstream in favour of "
                "XHTTP stream-one H2 & H3; old mKCP header/seed is gone too)."
            )
        if security == "reality" and (
            proto not in self._REALITY_PROTOCOLS
            or transport not in self._REALITY_TRANSPORTS
        ):
            raise CoreError(
                f"studio inbound '{tag}': REALITY requires VLESS/Trojan over "
                "TCP/XHTTP/gRPC (verified against the real binary: \"REALITY "
                "only supports RAW, XHTTP and gRPC\")."
            )
        if proto == "trojan" and security == "none":
            raise CoreError(
                f"studio inbound '{tag}': Trojan without TLS is not offered — "
                "the protocol's own identity IS the TLS layer; pick TLS or REALITY."
            )

        inbound: dict[str, Any] = {
            "tag": tag,
            "listen": raw.get("listen") or "0.0.0.0",
            "port": port,
            "protocol": proto,
            "settings": self._studio_protocol_settings(proto, raw),
            "streamSettings": self._studio_stream_settings(tag, raw),
            "sniffing": self._studio_sniffing(tag, raw),
        }
        allocate = self._studio_allocate(tag, raw)
        if allocate:
            inbound["allocate"] = allocate
        return inbound

    @staticmethod
    def _studio_testseed(tag: str, raw: dict[str, Any]) -> list[int]:
        """Vision testseed — exactly 4 positive integers (the binary rejects a
        string and anything but a 4-element uint32 array is silently useless:
        `if len(account.Testseed) < 4 { account.Testseed = c.Testseed }`)."""
        value = raw.get("testseed")
        if value in (None, "", []):
            return []
        if isinstance(value, str):
            parts = [p.strip() for p in value.replace(" ", ",").split(",") if p.strip()]
        elif isinstance(value, (list, tuple)):
            parts = list(value)
        else:
            raise CoreError(
                f"studio inbound '{tag}': testseed must be 4 positive integers "
                "(e.g. 900,500,900,256).")
        try:
            numbers = [int(p) for p in parts]
        except (TypeError, ValueError) as exc:
            raise CoreError(
                f"studio inbound '{tag}': testseed must be 4 positive integers, "
                f"got {value!r}.") from exc
        if len(numbers) != 4 or any(n <= 0 or n > 0xFFFFFFFF for n in numbers):
            raise CoreError(
                f"studio inbound '{tag}': testseed needs EXACTLY 4 positive "
                f"integers (xray defaults to 900,500,900,256), got {numbers!r}.")
        return numbers

    @staticmethod
    def _studio_vless_encryption(tag: str, raw: dict[str, Any]) -> tuple[str, str]:
        """(decryption, encryption) for a VLESS wizard inbound.

        The inbound's native ``settings.decryption`` is REQUIRED by the binary
        (`please add/set "decryption":"none"`); the client-side mirror
        ``encryption`` is stored by 3x-ui on the inbound row and STRIPPED
        before xray sees the config — the binary refuses `"encryption"`
        inside inbound settings ("VLESS users: \"encryption\" should not be
        in inbound settings").  The value is derived from the decryption key
        when the operator only filled decryption."""
        from app.studio import vlessenc

        try:
            decryption = vlessenc.validate_inbound(
                raw.get("decryption"), context=f"VLESS inbound '{tag}'")
        except vlessenc.VlessEncryptionError as exc:
            raise CoreError(str(exc)) from exc
        encryption = str(raw.get("encryption") or "").strip()
        expected = ""
        if decryption != "none":
            try:
                expected = vlessenc.client_decryption_to_encryption(decryption)
            except vlessenc.VlessEncryptionError as exc:
                raise CoreError(
                    f"VLESS inbound '{tag}': cannot derive the client "
                    f"encryption key from decryption — {exc}") from exc
        if encryption in ("", "none"):
            # operator filled only the server key: the client mirror is
            # DERIVED from it (the public half) — never typed twice.
            encryption = expected or "none"
        else:
            try:
                vlessenc.validate_client(encryption,
                                         context=f"VLESS inbound '{tag}'")
            except vlessenc.VlessEncryptionError as exc:
                raise CoreError(str(exc)) from exc
            if expected and encryption != expected:
                # a link whose encryption key is not the public half of the
                # decryption key can never complete a handshake — fail loudly
                # at apply time instead of shipping dead links.
                raise CoreError(
                    f"VLESS inbound '{tag}': the encryption key does not "
                    "match the decryption key (it must be the public half "
                    "of the same pair — use the wizard's generate button).")
        return decryption, encryption

    @classmethod
    def _studio_protocol_settings(cls, proto: str, raw: dict[str, Any]) -> dict[str, Any]:
        if proto in ("vless", "vmess", "trojan"):
            settings: dict[str, Any] = {"clients": []}
            if proto == "vless":
                tag = str(raw.get("tag") or "")
                decryption, encryption = cls._studio_vless_encryption(tag, raw)
                settings["decryption"] = decryption
                # the client-side mirror (3x-ui stores exactly this pair on
                # the row: `{"clients":[],"decryption":"…","encryption":"…"}`);
                # xray's inbound config struct has no such field and ignores
                # it (verified rc0 on 26.11.9 + 26.3.27) — the share links
                # read it back from the catalog.
                settings["encryption"] = encryption
                flow = str(raw.get("flow") or "").strip()
                if flow:
                    if flow not in ("xtls-rprx-vision",):
                        raise CoreError(
                            f"VLESS inbound '{tag}': settings.flow only accepts "
                            "\"xtls-rprx-vision\" (the -udp443 variant is a "
                            "per-CLIENT flag, not an inbound setting — xray: "
                            "VLESS \"settings.flow\" doesn't support it).")
                    settings["flow"] = flow
                testseed = cls._studio_testseed(tag, raw)
                if testseed:
                    settings["testseed"] = testseed
            return settings
        udp_relay = (True if raw.get("udp_relay") in (None, "")
                     else cls._studio_bool(raw["udp_relay"]))
        if proto == "shadowsocks":
            from app.models.proxy import canonical_ss_method

            method = canonical_ss_method(raw.get("method")) or "chacha20-ietf-poly1305"
            settings: dict[str, Any] = {
                "clients": [],
                "network": "tcp,udp" if udp_relay else "tcp",
                # The top-level method is needed to select Xray's SS-2022
                # codec and to make the catalog/delivery path listener-aware.
                # Classic per-user methods still live on each client row.
                "method": method,
            }
            if is_ss2022_method(method):
                if method not in SS2022_AES_METHODS:
                    raise CoreError(
                        f"Xray Shadowsocks-2022 multi-user method '{method}' "
                        "supports AES methods only; 2022-ChaCha is not accepted "
                        "in a multi-user users list"
                    )
                supplied_key = raw.get("password") or raw.get("key") or raw.get("ipsk")
                if supplied_key:
                    try:
                        settings["password"] = validate_ss2022_server_key(
                            supplied_key, method
                        )
                    except ValueError as exc:
                        raise CoreError(str(exc)) from exc
                # If omitted, apply_studio_document persists/generates the
                # iPSK before the native document reaches Xray.  Keeping the
                # translation pure here also makes preview side-effect free.
                return settings
            if method not in cls._SS_CLASSIC_METHODS:
                raise CoreError(
                    f"Xray Shadowsocks method '{method}' is not supported by "
                    "the panel's multi-user account bridge; choose one of "
                    f"{sorted(cls._SS_ACCOUNT_METHODS)}"
                )
            # per-user method+password live on each client entry; the panel
            # attaches users at restart/include_db_users time
            return settings
        if proto == "socks":
            auth = str(raw.get("auth") or "noauth")
            settings = {"udp": udp_relay, "auth": auth}
            if auth == "password":
                user, password = raw.get("username"), raw.get("password")
                if not user or not password:
                    raise CoreError(
                        "a socks inbound with password auth needs username AND password."
                    )
                settings["accounts"] = [{"user": str(user), "pass": str(password)}]
            return settings
        if proto == "http":
            settings = {"allowTransparent": False}
            user, password = raw.get("username"), raw.get("password")
            if user or password:
                if not (user and password):
                    raise CoreError(
                        "an authenticated http inbound needs username AND password."
                    )
                settings["accounts"] = [{"user": str(user), "pass": str(password)}]
            return settings
        # dokodemo-door (port-forward; the DNS-relay preset targets resolver:53)
        address = str(raw.get("address") or "").strip()
        if not address:
            raise CoreError("a dokodemo-door inbound needs a target address.")
        try:
            target_port = int(raw.get("target_port") or 0)
        except (TypeError, ValueError) as exc:
            raise CoreError("dokodemo-door target port must be numeric.") from exc
        if not 1 <= target_port <= 65535:
            raise CoreError("dokodemo-door needs a target port between 1 and 65535.")
        return {"address": address, "port": target_port,
                "network": "tcp,udp" if udp_relay else "tcp"}

    def _studio_stream_settings(self, tag: str, raw: dict[str, Any]) -> dict[str, Any]:
        net = str(raw.get("transport") or "tcp").lower()
        stream: dict[str, Any] = {"network": net}
        path = raw.get("path")
        host = raw.get("host")
        if net == "ws":
            from app.studio.headers import parse_http_headers

            settings: dict[str, Any] = {"path": path or "/"}
            # arbitrary ws headers (the explicit Host field
            # wins over a pasted Host line — one source of truth per fact)
            headers = parse_http_headers(raw.get("headers"),
                                         context=f"ws inbound '{tag}'")
            if host:
                headers["Host"] = str(host)
            if headers:
                settings["headers"] = headers
            heartbeat = self._studio_int(tag, raw, "heartbeatPeriod", minimum=0)
            if heartbeat:
                # a REAL server keep-alive (xray pings every N seconds) and the
                # same value is projected into the share links
                settings["heartbeatPeriod"] = heartbeat
            stream["wsSettings"] = settings
        elif net == "httpupgrade":
            settings = {"path": path or "/"}
            if host:
                settings["host"] = str(host)
            stream["httpupgradeSettings"] = settings
        elif net == "grpc":
            service = str(raw.get("service_name") or "")
            if not service:
                raise CoreError(f"gRPC inbound '{tag}' requires a service name.")
            settings = {"serviceName": service}
            if raw.get("authority"):
                settings["authority"] = str(raw["authority"])
            if raw.get("multi_mode"):
                settings["multiMode"] = True
            idle = self._studio_int(tag, raw, "idle_timeout", minimum=0)
            if idle:
                settings["idle_timeout"] = idle
            health = self._studio_int(tag, raw, "health_check_timeout", minimum=0)
            if health:
                settings["health_check_timeout"] = health
            if self._studio_bool(raw.get("permit_without_stream")):
                settings["permit_without_stream"] = True
            window = self._studio_int(tag, raw, "initial_windows_size", minimum=0)
            if window:
                settings["initial_windows_size"] = window
            stream["grpcSettings"] = settings
        elif net == "xhttp":
            stream["xhttpSettings"] = self._studio_xhttp_settings(tag, raw)
        elif net == "mkcp":
            # Xray >= 25 removed the header/seed levers ("migrated to
            # finalmask ... mkcp-original & mkcp-aes128gcm"); what remains is
            # the pure UDP transport with tuning fields.
            stream["network"] = "mkcp"
            settings = {}
            for key, minimum in (("mtu", 576), ("tti", 10),
                                 ("uplinkCapacity", 0), ("downlinkCapacity", 0),
                                 ("readBufferSize", 0), ("writeBufferSize", 0),
                                 ("cwndMultiplier", 0), ("maxSendingWindow", 0)):
                value = self._studio_int(tag, raw, key, minimum=minimum)
                if value is not None:
                    settings[key] = value
            if raw.get("congestion") is not None:
                settings["congestion"] = self._studio_bool(raw["congestion"])
            stream["kcpSettings"] = settings
        elif net == "tcp":
            camouflage = self._studio_tcp_settings(tag, raw)
            if camouflage:
                stream["tcpSettings"] = camouflage
        else:
            raise CoreError(
                f"xray cannot serve transport '{net}' — supported: tcp, ws, "
                "httpupgrade, grpc, xhttp, mkcp."
            )
        sockopt = self._studio_sockopt(tag, raw, net)
        if sockopt:
            stream["sockopt"] = sockopt
        stream.update(self._studio_security(tag, raw))
        return stream

    # ------------------------------------------------------------------ #
    # server-side depth helpers (sockopt / sniffing / allocate)
    # ------------------------------------------------------------------ #
    @staticmethod
    def _studio_bool(value: Any) -> bool:
        if isinstance(value, str):
            return value.strip().lower() in ("1", "true", "yes", "on")
        return bool(value)

    @staticmethod
    def _studio_int(tag: str, raw: dict[str, Any], key: str, *,
                    minimum: int | None = None,
                    allow_hex: bool = False) -> int | None:
        """Strict integer field read; ``None`` when the operator left it blank.

        A blank placeholder in the wizard must not become ``0`` (0 is a real
        xray value for several of these knobs), and a typo must fail here with
        the field name instead of surfacing as an opaque core restart.
        """
        value = raw.get(key)
        if value in (None, ""):
            return None
        if isinstance(value, bool):
            raise CoreError(f"inbound '{tag}': {key} must be an integer, got {value!r}.")
        text = str(value).strip()
        try:
            # fwmark is conventionally written in hex (0x255); everything else
            # is decimal only so a stray "0x" cannot hide a typo.
            number = int(text, 0) if allow_hex and text.lower().startswith("0x") else int(text)
        except (TypeError, ValueError) as exc:
            raise CoreError(
                f"inbound '{tag}': {key} must be an integer, got {value!r}.") from exc
        if minimum is not None and number < minimum:
            raise CoreError(
                f"inbound '{tag}': {key} must be >= {minimum}, got {number}.")
        return number

    _SOCKOPT_STRATEGIES = {"AsIs", "UseIP", "UseIPv4", "UseIPv6", "UseIPv4v6"}
    _SOCKOPT_TPROXY = {"off", "redirect", "tproxy"}

    def _studio_sockopt(self, tag: str, raw: dict[str, Any],
                        net: str) -> dict[str, Any]:
        """Wizard sockopt fields → ``streamSettings.sockopt``.

        Every key produced here was verified with ``xray run -test`` against
        Xray 26.11.9. Two honesty rules:

        * ``trustedXForwardedFor`` is only read by the ws/httpupgrade/xhttp
          transports — asking for it on anything else used to be accepted and
          silently ignored, which is exactly the "looks configured, does
          nothing" failure the operator reported. It now fails with the reason.
        * ``customSockopt`` entries are emitted in xray's real shape
          (``{"type":"int","system":"linux","level":"6","opt":"19","value":"1"}``
          — all three numerics are STRINGS; a JSON number is refused by the
          binary: "cannot unmarshal number into ... .opt of type string").
        """
        sockopt: dict[str, Any] = {}
        for key, target, minimum in (
            ("sockopt_mark", "mark", 0),
            ("sockopt_tcp_fast_open_queue", "tcpFastOpenQueue", 0),
            ("sockopt_tcp_keep_alive_idle", "tcpKeepAliveIdle", 0),
            ("sockopt_tcp_keep_alive_interval", "tcpKeepAliveInterval", 0),
            ("sockopt_tcp_user_timeout", "tcpUserTimeout", 0),
            ("sockopt_tcp_window_clamp", "tcpWindowClamp", 0),
            ("sockopt_tcp_max_seg", "tcpMaxSeg", 0),
        ):
            value = self._studio_int(tag, raw, key, minimum=minimum,
                                     allow_hex=(target == "mark"))
            if value is not None:
                sockopt[target] = value
        for key, target in (
            ("sockopt_tcp_fast_open", "tcpFastOpen"),
            ("sockopt_tcp_no_delay", "tcpNoDelay"),
            ("sockopt_tcp_mptcp", "tcpMptcp"),
            ("sockopt_penetrate", "penetrate"),
            ("sockopt_v6only", "v6only"),
        ):
            if raw.get(key) is not None:
                value = self._studio_bool(raw[key])
                if value:  # xray's own defaults are false: omit the no-op
                    sockopt[target] = True
        if self._studio_bool(raw.get("accept_proxy_protocol")):
            if net not in self._TRANSPORT_LIKE_NETWORKS and net not in (
                    "ws", "httpupgrade", "xhttp", "grpc"):
                raise CoreError(
                    f"inbound '{tag}': the PROXY protocol needs a stream that "
                    f"rides TCP — transport '{net}' cannot carry it.")
            sockopt["acceptProxyProtocol"] = True
        congestion = str(raw.get("sockopt_tcp_congestion") or "").strip()
        if congestion:
            if not congestion.replace("_", "").isalnum():
                raise CoreError(
                    f"inbound '{tag}': tcpCongestion '{congestion}' is not a "
                    "kernel congestion-control name.")
            sockopt["tcpCongestion"] = congestion
        strategy = str(raw.get("sockopt_domain_strategy") or "").strip()
        if strategy:
            if strategy not in self._SOCKOPT_STRATEGIES:
                raise CoreError(
                    f"inbound '{tag}': domainStrategy '{strategy}' is not one "
                    f"of {sorted(self._SOCKOPT_STRATEGIES)}.")
            sockopt["domainStrategy"] = strategy
        tproxy = str(raw.get("sockopt_tproxy") or "").strip()
        if tproxy:
            if tproxy not in self._SOCKOPT_TPROXY:
                raise CoreError(
                    f"inbound '{tag}': tproxy '{tproxy}' is not one of "
                    f"{sorted(self._SOCKOPT_TPROXY)}.")
            sockopt["tproxy"] = tproxy
        for key, target in (("sockopt_interface", "interface"),
                            ("sockopt_bind_address", "bindAddress")):
            value = str(raw.get(key) or "").strip()
            if value:
                if any(ch.isspace() for ch in value):
                    raise CoreError(f"inbound '{tag}': {key} cannot contain spaces.")
                sockopt[target] = value
        trusted = [line.strip() for line in
                   str(raw.get("sockopt_trusted_xff") or "").replace(",", "\n").splitlines()
                   if line.strip()]
        if trusted:
            if net not in self._TRUSTED_XFF_TRANSPORTS:
                raise CoreError(
                    f"inbound '{tag}': trustedXForwardedFor is only honoured by "
                    "xray on WebSocket, HTTPUpgrade and XHTTP — on "
                    f"'{net}' it would be accepted and silently ignored. Pick "
                    "one of those transports, or clear the header list.")
            sockopt["trustedXForwardedFor"] = trusted
        custom = []
        for index, line in enumerate(
                str(raw.get("sockopt_custom") or "").splitlines(), start=1):
            text = line.split("#", 1)[0].strip()
            if not text:
                continue
            parts = [part.strip() for part in text.replace(" ", ":").split(":") if part.strip()]
            if len(parts) != 3 or not all(part.isdigit() for part in parts):
                raise CoreError(
                    f"inbound '{tag}': custom sockopt line {index} ({text!r}) must "
                    "be 'level:opt:value' with three integers, e.g. 6:19:1.")
            level, opt, value = parts
            custom.append({"type": "int", "system": "linux", "level": level,
                           "opt": opt, "value": value})
        if custom:
            sockopt["customSockopt"] = custom
        return sockopt

    _SNIFF_PROTOCOLS = {"http", "tls", "quic", "fakedns"}

    def _studio_sniffing(self, tag: str, raw: dict[str, Any]) -> dict[str, Any]:
        """Wizard sniffing fields → ``inbound.sniffing``.

        The historical hardcoded block (http/tls/quic + routeOnly) stays the
        default; the wizard can now switch it off entirely (a pure port
        forward, or a listener whose traffic must never be inspected) and pick
        the override set.
        """
        if raw.get("sniffing_enabled") in (None, ""):
            enabled = True
        else:
            enabled = self._studio_bool(raw["sniffing_enabled"])
        if not enabled:
            return {"enabled": False}
        override = raw.get("dest_override")
        if isinstance(override, str):
            override = [part.strip() for part in override.split(",") if part.strip()]
        override = [str(item) for item in (override or []) if str(item).strip()]
        if not override:
            override = ["http", "tls", "quic"]
        unknown = sorted(set(override) - self._SNIFF_PROTOCOLS)
        if unknown:
            raise CoreError(
                f"inbound '{tag}': sniffing cannot override {unknown} — xray "
                f"knows {sorted(self._SNIFF_PROTOCOLS)}.")
        excluded = [line.strip() for line in
                    str(raw.get("sniffing_domains_excluded") or "").replace(",", "\n").splitlines()
                    if line.strip()]
        sniffing: dict[str, Any] = {"enabled": True, "destOverride": override}
        if raw.get("sniffing_route_only") is not None:
            sniffing["routeOnly"] = self._studio_bool(raw["sniffing_route_only"])
        else:
            sniffing["routeOnly"] = True
        if self._studio_bool(raw.get("sniffing_metadata_only")):
            sniffing["metadataOnly"] = True
        if excluded:
            sniffing["domainsExcluded"] = excluded
        return sniffing

    def _studio_allocate(self, tag: str, raw: dict[str, Any]) -> dict[str, Any]:
        """Wizard buffering fields → ``inbound.allocate`` (buffer pooling)."""
        strategy = str(raw.get("allocate_strategy") or "").strip()
        refresh = self._studio_int(tag, raw, "allocate_refresh", minimum=1)
        concurrency = self._studio_int(tag, raw, "allocate_concurrency", minimum=1)
        if strategy and strategy not in ("always", "random"):
            raise CoreError(
                f"inbound '{tag}': allocate strategy '{strategy}' is not one of "
                "['always', 'random'].")
        allocate: dict[str, Any] = {}
        if strategy:
            allocate["strategy"] = strategy
        if refresh is not None:
            allocate["refresh"] = refresh
        if concurrency is not None:
            allocate["concurrency"] = concurrency
        return allocate

    @staticmethod
    def _studio_tcp_settings(tag: str, raw: dict[str, Any]) -> dict[str, Any]:
        """RAW/TCP depth: Xray's real HTTP camouflage —
        ``tcpSettings.header.type = "http"`` with full request/response
        objects (method, paths, status line, arbitrary headers on both
        sides). ``header_type`` other than none/http is refused loudly."""
        from app.studio.headers import parse_http_headers

        header_type = str(raw.get("header_type") or "none").lower()
        if header_type in ("", "none"):
            # Plain RAW carries no HTTP layer. The wizard blueprint declares
            # defaults for the camouflage fields (GET / 200 / OK) and older
            # dashboards submitted them even with header_type=none — a value
            # equal to its schema default is "never set", not a request. Only
            # an EXPLICIT non-default http fact is a contradiction we name.
            def _explicit(key: str) -> bool:
                value = raw.get(key)
                if value in (None, "", [], {}):
                    return False
                default = _XRAY_TCP_HTTP_DEFAULTS.get(key)
                if default in (None, ""):
                    return True
                return str(value).strip().lower() != str(default).strip().lower()

            leftover = [k for k in ("http_method", "request_headers",
                                    "response_status", "response_reason",
                                    "response_headers") if _explicit(k)]
            if leftover:
                raise CoreError(
                    f"TCP inbound '{tag}': {leftover} require header_type=http "
                    "(plain RAW carries no HTTP layer).")
            return {}
        if header_type != "http":
            raise CoreError(
                f"TCP inbound '{tag}': header_type '{header_type}' is not an "
                "xray RAW header — supported: none, http (Xray removed the "
                "old udp/mkcp headers upstream).")
        if str(raw.get("security") or "").lower() == "reality":
            raise CoreError(
                f"TCP inbound '{tag}': REALITY already camouflages the stream — "
                "an extra RAW http header breaks the handshake (Xray refuses "
                "realitySettings + tcpSettings.header=http).")
        method = str(raw.get("http_method") or "GET").upper()
        if not method.isalpha():
            raise CoreError(f"TCP inbound '{tag}': http method '{method}' is invalid.")
        paths_raw = raw.get("path") or "/"
        paths = ([p.strip() for p in str(paths_raw).split(",") if p.strip()]
                 if isinstance(paths_raw, str) else list(paths_raw))
        if not paths or any(not p.startswith("/") for p in paths):
            raise CoreError(
                f"TCP inbound '{tag}': http camouflage paths must start with '/' "
                f"(comma separated), got {paths_raw!r}.")
        req_headers = parse_http_headers(raw.get("request_headers"),
                                         context=f"TCP/http inbound '{tag}' request")
        if raw.get("host"):
            req_headers.setdefault("Host", str(raw["host"]))
        resp_headers = parse_http_headers(raw.get("response_headers"),
                                          context=f"TCP/http inbound '{tag}' response")
        try:
            status = str(int(raw.get("response_status") or 200))
        except (TypeError, ValueError) as exc:
            raise CoreError(
                f"TCP inbound '{tag}': response_status must be numeric.") from exc
        reason = str(raw.get("response_reason") or "OK")
        if "\r" in reason or "\n" in reason:
            raise CoreError(f"TCP inbound '{tag}': response_reason cannot span lines.")
        # Xray's HttpHeaderObject keeps every header value as a *list* (one
        # is picked per connection) and the legacy catalogue parser refuses a
        # bare string for Host ("path and host must be list, not str") — so a
        # camouflaged inbound built from the wizard was rejected at apply
        # time. Emit the documented list shape on both sides.
        return {
            "header": {
                "type": "http",
                "request": {
                    "method": method,
                    "path": paths,
                    "version": "1.1",
                    "headers": {name: [value] for name, value in req_headers.items()},
                },
                "response": {
                    "version": "1.1",
                    "status": status,
                    "reason": reason,
                    "headers": {name: [value] for name, value in resp_headers.items()},
                },
            }
        }

    @staticmethod
    def _studio_xhttp_settings(tag: str, raw: dict[str, Any]) -> dict[str, Any]:
        """Full XHTTP (SplitHTTP) wizard field set -> ``xhttpSettings``.

        Mirrors the validation the binary applies in
        ``SplitHTTPConfig.Build()`` (verified against xray 26.11.9 and
        26.3.27 via ``run -test``): an unknown mode/placement, a Host header
        inside ``headers``, non-positive padding bounds, ``maxConnections``
        together with ``maxConcurrency``, an undersized session table and
        ``GET`` / header-cookie uplink outside packet-up ALL fail the config
        build — so they fail HERE with a readable error instead of an opaque
        core restart. Client-only knobs (xray's inbound ignores them but
        ACCEPTS the keys) stay on the inbound row so the share-link builder
        can hand them to clients (3x-ui stores them the same way and strips
        only on the wire)."""
        from app.studio.headers import parse_http_headers

        def _truthy(value: Any) -> bool:
            if isinstance(value, str):
                return value.strip().lower() in ("1", "true", "yes", "on")
            return bool(value)

        def _parse_range(key: str, value: Any, *, positive: bool = False) -> Any:
            if isinstance(value, bool) or value is None:
                raise CoreError(
                    f"XHTTP inbound '{tag}': {key} must be an integer or an "
                    f"'a-b' range, got {value!r}.")
            if isinstance(value, (int, float)):
                numbers = [int(value)]
                wire: Any = int(value)
            else:
                text = str(value).strip()
                parts = text.split("-")
                try:
                    numbers = [int(p) for p in parts] if all(p.strip() for p in parts) else []
                except ValueError:
                    numbers = []
                if not numbers or len(numbers) > 2:
                    raise CoreError(
                        f"XHTTP inbound '{tag}': {key} must be an integer or "
                        f"an 'a-b' range, got {value!r}.")
                wire = text
            if positive and any(n <= 0 for n in numbers):
                raise CoreError(
                    f"XHTTP inbound '{tag}': {key} cannot be disabled — xray "
                    f"requires positive bounds (got {value!r}).")
            return wire

        def _range_value(key: str, *, positive: bool = False) -> Any:
            value = raw.get(key)
            if value in (None, ""):
                return None
            wire = _parse_range(key, value, positive=positive)
            return wire

        def _bounds(value: Any) -> tuple[int, int]:
            if value is None:
                return (0, 0)
            if isinstance(value, int):
                return (value, value)
            parts = [int(p) for p in str(value).split("-")]
            return (parts[0], parts[-1] if len(parts) > 1 else parts[0])

        def _as_int(key: str) -> int:
            value = raw.get(key)
            if isinstance(value, bool):
                raise CoreError(
                    f"XHTTP inbound '{tag}': {key} must be an integer, got {value!r}.")
            try:
                return int(value)
            except (TypeError, ValueError) as exc:
                raise CoreError(
                    f"XHTTP inbound '{tag}': {key} must be an integer, got {value!r}."
                ) from exc

        settings: dict[str, Any] = {"path": raw.get("path") or "/"}
        if raw.get("host"):
            settings["host"] = str(raw["host"])

        mode = str(raw.get("mode") or "").strip()
        if mode:
            if mode not in ("auto", "packet-up", "stream-up", "stream-one"):
                raise CoreError(
                    f"XHTTP inbound '{tag}': unsupported mode '{mode}' — xray "
                    "accepts auto, packet-up, stream-up, stream-one.")
            settings["mode"] = mode
        effective_mode = mode or "auto"

        headers = parse_http_headers(raw.get("headers"),
                                     context=f"XHTTP inbound '{tag}'")
        if any(name.lower() == "host" for name in headers):
            raise CoreError(
                f"XHTTP inbound '{tag}': xray refuses a Host header inside "
                "xhttpSettings.headers (\"headers\" can't contain \"host\") — "
                "use the Host field above, it wins anyway.")
        if headers:
            settings["headers"] = headers

        # --- padding ---
        padding = _range_value("xPaddingBytes", positive=True)
        if padding is not None:
            settings["xPaddingBytes"] = padding
        if raw.get("xPaddingObfsMode") is not None and _truthy(raw["xPaddingObfsMode"]):
            settings["xPaddingObfsMode"] = True
        for key in ("xPaddingKey", "xPaddingHeader"):
            if raw.get(key):
                settings[key] = str(raw[key])
        placement = str(raw.get("xPaddingPlacement") or "").strip()
        if placement:
            if placement not in ("cookie", "header", "query", "queryInHeader"):
                raise CoreError(
                    f"XHTTP inbound '{tag}': unsupported padding placement "
                    f"'{placement}' — xray accepts cookie, header, query, "
                    "queryInHeader.")
            settings["xPaddingPlacement"] = placement
        pad_method = str(raw.get("xPaddingMethod") or "").strip()
        if pad_method:
            if pad_method not in ("repeat-x", "tokenish"):
                raise CoreError(
                    f"XHTTP inbound '{tag}': unsupported padding method "
                    f"'{pad_method}' — xray accepts repeat-x, tokenish.")
            settings["xPaddingMethod"] = pad_method

        # --- session / sequence placement ---
        for prefix in ("sessionID", "seq"):
            key = f"{prefix}Placement"
            value = str(raw.get(key) or "").strip()
            if value:
                if value not in ("path", "cookie", "header", "query"):
                    raise CoreError(
                        f"XHTTP inbound '{tag}': unsupported placement "
                        f"'{value}' for {key} — xray accepts path, cookie, "
                        "header, query.")
                settings[key] = value
            name_key = f"{prefix}Key"
            if raw.get(name_key):
                settings[name_key] = str(raw[name_key])

        table_length = _range_value("sessionIDLength")
        if table_length is not None:
            settings["sessionIDLength"] = table_length
        table = str(raw.get("sessionIDTable") or "").strip()
        if table:
            predefined = {
                "ALPHABET": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                "Alphabet": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                "BASE36": "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                "Base62": "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                "HEX": "0123456789ABCDEF",
                "alphabet": "abcdefghijklmnopqrstuvwxyz",
                "base36": "0123456789abcdefghijklmnopqrstuvwxyz",
                "hex": "0123456789abcdef",
                "number": "0123456789",
            }
            resolved = predefined.get(table, table)
            if any(ord(ch) >= 0x80 for ch in resolved):
                raise CoreError(
                    f"XHTTP inbound '{tag}': sessionIDTable must contain only "
                    "ASCII characters (xray refuses anything above 0x7f).")
            lo, hi = _bounds(table_length)
            room_limit = 2 << 30  # xray: "sessionIDTable or sessionIDLength is too small"
            if hi < lo or lo < 0:
                room = 0
            elif len(resolved) == 1:
                room = hi - lo + 1
            elif lo > 64:
                room = room_limit
            else:
                room = 0
                term = len(resolved) ** lo
                for _ in range(lo, min(hi, 64) + 1):
                    room += term
                    if room >= room_limit:
                        room = room_limit
                        break
                    term *= len(resolved)
                if hi > 64 and room < room_limit:
                    room = room_limit
            if room < room_limit:
                raise CoreError(
                    f"XHTTP inbound '{tag}': sessionIDTable/sessionIDLength is "
                    "too small — xray needs at least 2^31 combinations (e.g. "
                    "Base62 with 8-16, or HEX with 8-16).")
            if lo <= 0:
                raise CoreError(
                    f"XHTTP inbound '{tag}': sessionIDLength must start above "
                    "0 when sessionIDTable is set (xray: \"sessionIDLength.from "
                    "must be greater than 0\").")
            settings["sessionIDTable"] = table

        # --- uplink ---
        uplink_placement = str(raw.get("uplinkDataPlacement") or "").strip()
        if uplink_placement:
            if uplink_placement not in ("auto", "body", "header", "cookie"):
                raise CoreError(
                    f"XHTTP inbound '{tag}': unsupported uplinkDataPlacement "
                    f"'{uplink_placement}' — xray accepts auto, body, header, "
                    "cookie.")
            if uplink_placement in ("header", "cookie") and effective_mode != "packet-up":
                raise CoreError(
                    f"XHTTP inbound '{tag}': uplinkDataPlacement "
                    f"'{uplink_placement}' is only valid in packet-up mode "
                    "(xray: \"UplinkDataPlacement can be ... only in packet-up "
                    "mode\").")
            settings["uplinkDataPlacement"] = uplink_placement
        if raw.get("uplinkDataKey"):
            settings["uplinkDataKey"] = str(raw["uplinkDataKey"])
        chunk = _range_value("uplinkChunkSize")
        if chunk is not None:
            settings["uplinkChunkSize"] = chunk
        verb = str(raw.get("uplinkHTTPMethod") or "").strip().upper()
        if verb:
            if verb == "GET" and effective_mode != "packet-up":
                raise CoreError(
                    f"XHTTP inbound '{tag}': uplinkHTTPMethod GET is only "
                    "valid in packet-up mode (xray: \"uplinkHTTPMethod can be "
                    "GET only in packet-up mode\").")
            settings["uplinkHTTPMethod"] = verb

        # --- misc booleans / numbers ---
        for key in ("noSSEHeader", "noGRPCHeader"):
            if raw.get(key) is not None and _truthy(raw[key]):
                settings[key] = True
        if raw.get("scMaxBufferedPosts") not in (None, ""):
            settings["scMaxBufferedPosts"] = _as_int("scMaxBufferedPosts")
        if raw.get("serverMaxHeaderBytes") not in (None, ""):
            header_bytes = _as_int("serverMaxHeaderBytes")
            if header_bytes < 0:
                raise CoreError(
                    f"XHTTP inbound '{tag}': serverMaxHeaderBytes cannot be "
                    "negative (xray: \"invalid negative value of "
                    "maxHeaderBytes\").")
            settings["serverMaxHeaderBytes"] = header_bytes
        for key in ("scMaxEachPostBytes", "scMinPostsIntervalMs",
                    "scStreamUpServerSecs"):
            value = _range_value(key)
            if value is not None:
                settings[key] = value

        # --- xmux (nested object; wizard exposes it as xmux_* fields) ---
        xmux: dict[str, Any] = {}
        for field, key in (("xmux_maxConcurrency", "maxConcurrency"),
                           ("xmux_maxConnections", "maxConnections"),
                           ("xmux_cMaxReuseTimes", "cMaxReuseTimes"),
                           ("xmux_hMaxRequestTimes", "hMaxRequestTimes"),
                           ("xmux_hMaxReusableSecs", "hMaxReusableSecs")):
            value = _range_value(field)
            if value is not None:
                xmux[key] = value
        if raw.get("xmux_hKeepAlivePeriod") not in (None, ""):
            xmux["hKeepAlivePeriod"] = _as_int("xmux_hKeepAlivePeriod")
        if xmux:
            if (_bounds(xmux.get("maxConnections"))[1] > 0
                    and _bounds(xmux.get("maxConcurrency"))[1] > 0):
                raise CoreError(
                    f"XHTTP inbound '{tag}': xmux maxConnections cannot be "
                    "specified together with maxConcurrency (pick one).")
            settings["xmux"] = xmux

        return settings

    def _studio_security(self, tag: str, raw: dict[str, Any]) -> dict[str, Any]:
        security = str(raw.get("security") or "none").lower()
        alpn = [a for a in (raw.get("alpn") or []) if a]
        if security == "none":
            return {"security": "none"}
        if security == "tls":
            sni = str(raw.get("sni") or "").strip()
            if not sni:
                raise CoreError(f"TLS inbound '{tag}' needs an SNI/certificate name.")
            # Mode B(path): operator-supplied PEM FILES on
            # the panel host — validated with the exact rules pasted content
            # gets, then referenced in place (no copy, no registry entry).
            cert_file = raw.get("certificate_path")
            key_file = raw.get("certificate_key_path")
            if cert_file or key_file:
                from app.studio.certs import CertificateError, validate_pem_pair_paths

                try:
                    validate_pem_pair_paths(str(cert_file or ""), str(key_file or ""),
                                            context=f"TLS inbound '{tag}'")
                except CertificateError as exc:
                    raise CoreError(str(exc)) from exc
                cert_path, key_path = str(cert_file), str(key_file)
                self._set_certificate_trust_marker(tag, cert_path)
            else:
                cert_pem = raw.get("certificate")
                key_pem = raw.get("certificate_key")
                cert_path, key_path = self._materialize_certificate(
                    tag, sni, cert_pem, key_pem)
            tls: dict[str, Any] = {
                "serverName": sni,
                "certificates": [{"certificateFile": cert_path, "keyFile": key_path}],
            }
            if alpn:
                tls["alpn"] = alpn
            return {"security": "tls", "tlsSettings": tls}
        if security == "reality":
            sni = str(raw.get("sni") or "").split(":")[0].strip()
            if not sni:
                raise CoreError(
                    f"Reality inbound '{tag}' needs a camouflage target (SNI) — "
                    "a TLSv1.3+h2 site the server masquerades as."
                )
            import secrets as _secrets

            existing = (getattr(self, "_reality_carry", None) or {}).get(tag)
            if existing and not raw.get("public_key"):
                # Same tag already runs with keys: keep them so client links
                # (pbk / sid) stay valid. Only the camouflage target changes.
                short_ids = list(existing.get("shortIds") or []) or [
                    _secrets.token_hex(8)]
                return {
                    "security": "reality",
                    "realitySettings": {
                        **existing,
                        "show": False,
                        "dest": f"{sni}:443",
                        "xver": 0,
                        "serverNames": [sni],
                        "shortIds": short_ids,
                    },
                }

            private, public = self._xray_x25519_keypair()
            return {
                "security": "reality",
                "realitySettings": {
                    "show": False,
                    "dest": f"{sni}:443",
                    "xver": 0,
                    "serverNames": [sni],
                    "privateKey": private,
                    # the legacy catalog resolver reads publicKey back for
                    # share links; the extra key is documented in the bridge
                    # contract (Xray accepts it in the reality settings).
                    "publicKey": str(raw.get("public_key") or "") or public,
                    "shortIds": [_secrets.token_hex(8)],
                },
            }
        raise CoreError(f"unknown security '{security}' for inbound '{tag}'.")

    def _self_signed_marker(self, tag: str) -> str:
        import re as _re

        safe_tag = _re.sub(r"[^A-Za-z0-9_.-]+", "_", tag)
        cert_dir = self.settings.get("cert_dir") or "/var/lib/zagros/cores/xray/certs"
        return os.path.join(cert_dir, f"{safe_tag}.self-signed")

    def _set_certificate_trust_marker(self, tag: str, cert_path: str) -> None:
        """Persist whether delivery must opt into an untrusted TLS certificate."""
        from cryptography import x509

        marker = self._self_signed_marker(tag)
        try:
            with open(cert_path, "rb") as fh:
                cert = x509.load_pem_x509_certificate(fh.read())
            self_signed = cert.subject == cert.issuer
        except (OSError, ValueError):
            self_signed = False
        os.makedirs(os.path.dirname(marker), exist_ok=True)
        if self_signed:
            with open(marker + ".part", "w", encoding="ascii") as fh:
                fh.write("self-signed\n")
            os.chmod(marker + ".part", 0o600)
            os.replace(marker + ".part", marker)
        else:
            try:
                os.remove(marker)
            except FileNotFoundError:
                pass

    def _materialize_certificate(
        self, tag: str, sni: str,
        cert_pem: Any, key_pem: Any,
    ) -> tuple[str, str]:
        """Wizard certificate handling: uploads (PEM contents) are written to
        the panel-owned cert dir; when nothing is provided a self-signed
        certificate is generated there (honest default — the wizard help text
        tells the operator production TLS should upload a real cert pair)."""
        if bool(cert_pem) != bool(key_pem):
            raise CoreError(
                f"TLS inbound '{tag}': upload certificate AND private key together."
            )
        if cert_pem:
            # uploaded content now faces the SAME real
            # validation sing-box had (parse + match + expiry) — xray used
            # to write anything to disk and let the core die on it.
            from app.studio.certs import CertificateError, validate_pem_pair

            try:
                validate_pem_pair(str(cert_pem), str(key_pem),
                                  context=f"TLS inbound '{tag}'")
            except CertificateError as exc:
                raise CoreError(str(exc)) from exc
        import re as _re

        safe_tag = _re.sub(r"[^A-Za-z0-9_.-]+", "_", tag)
        cert_dir = self.settings.get("cert_dir") or "/var/lib/zagros/cores/xray/certs"
        cert_path = os.path.join(cert_dir, f"{safe_tag}.crt")
        key_path = os.path.join(cert_dir, f"{safe_tag}.key")
        if cert_pem:
            cert_text, key_text = str(cert_pem), str(key_pem)
        elif os.path.exists(cert_path) and os.path.exists(key_path):
            # self-signed default already materialized for this tag: REUSE it.
            # minting a fresh pair on every apply would rotate the server
            # identity under connected clients (and needlessly restart-ripple).
            self._set_certificate_trust_marker(tag, cert_path)
            return cert_path, key_path
        else:
            from app.utils.crypto import generate_certificate

            pair = generate_certificate()
            cert_text, key_text = pair["cert"], pair["key"]
        os.makedirs(cert_dir, exist_ok=True)
        for path, text, mode in (
            (cert_path, cert_text, 0o644),
            (key_path, key_text, 0o600),
        ):
            if os.path.exists(path):
                with open(path, encoding="utf-8") as fh:
                    if fh.read() == text:
                        continue  # idempotent — no needless restart ripple
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            os.chmod(path, mode)
        self._set_certificate_trust_marker(tag, cert_path)
        return cert_path, key_path


    @staticmethod
    def _xray_x25519_keypair() -> tuple[str, str]:
        """(private, public) raw-base64url x25519 keys — same encoding the
        sing-box driver and ``xray x25519`` CLI use (shared project crypto)."""
        import base64

        from app.crypto import x25519

        private_key, public_key = x25519.generate_keypair()

        def enc(raw: bytes) -> str:
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

        return enc(private_key), enc(public_key)

    @staticmethod
    def _ensure_supported(protocol: str) -> str:
        if protocol not in _PROTOCOLS:
            raise CoreError(
                f"Protocol '{protocol}' is not supported by the xray core "
                f"({', '.join(sorted(_PROTOCOLS))})."
            )
        return protocol

    @staticmethod
    def _provision_credentials(account: UserAccount) -> None:
        """Mint protocol credentials when a device lease starts empty."""
        import uuid

        if account.protocol in {"vless", "vmess"}:
            account.settings.setdefault("id", str(uuid.uuid4()))
        elif account.protocol in {"trojan", "shadowsocks"}:
            account.settings.setdefault("password", secrets.token_urlsafe(24))
        if account.protocol == "shadowsocks":
            account.settings.setdefault("method", "chacha20-ietf-poly1305")

    def _clean_settings(self, account: UserAccount) -> dict[str, Any]:
        """Keep only the keys the xray account model understands."""
        keys = _PROTOCOL_SETTINGS_KEYS[account.protocol]
        cleaned = {k: v for k, v in account.settings.items() if k in keys}
        if account.protocol == "shadowsocks" and cleaned.get("method"):
            # Legacy restores stored 'chacha20-poly1305'; the account model
            # only accepts the canonical spelling — map it here so any path
            # replaying stored settings converges instead of erroring.
            from app.models.proxy import canonical_ss_method

            cleaned["method"] = (canonical_ss_method(cleaned["method"])
                                 or "chacha20-ietf-poly1305")
            if cleaned["method"].startswith("2022-") and cleaned["method"] not in SS2022_AES_METHODS:
                raise CoreError(
                    f"Xray Shadowsocks-2022 multi-user method '{cleaned['method']}' "
                    "supports AES methods only"
                )
            if cleaned["method"] not in self._SS_ACCOUNT_METHODS:
                raise CoreError(
                    f"Xray Shadowsocks method '{cleaned['method']}' is not supported "
                    "by the panel account bridge"
                )
        if account.protocol in ("vless", "trojan"):
            cleaned.setdefault("flow", FLOW_NONE)
        return cleaned

    @staticmethod
    def _apply_flow_policy(settings: dict[str, Any], inbound: Mapping[str, Any]) -> dict[str, Any]:
        """XTLS Vision flow policy (mirrors app/xray/operations.py + the
        runtime rules of the xray binary):

        * raw TCP/mKCP + TLS/REALITY carries Vision;
        * the VLESS-native encryption layer (inbound `decryption` != none)
          carries Vision on ANY transport but xdrive — the encryption
          handshake wraps the connection in CommonConn, which the flow
          branch accepts on every transport;
        * Trojan flow is a REMOVED feature in 26.x ("Flow for Trojan") —
          always stripped for trojan inbounds."""
        adjusted = dict(settings)
        flow = adjusted.get("flow")
        if not flow:
            return adjusted
        if str(inbound.get("protocol") or "") == "trojan":
            adjusted["flow"] = FLOW_NONE
            return adjusted
        network = inbound.get("network", "tcp")
        if network == "xdrive":
            adjusted["flow"] = FLOW_NONE
            return adjusted
        tls_level = inbound.get("tls", "none")
        if (network in ("tcp", "kcp", "raw")
                and tls_level in ("tls", "reality")
                and inbound.get("header_type", "") != "http"):
            return adjusted
        if str(inbound.get("decryption") or "none") not in ("", "none"):
            return adjusted
        adjusted["flow"] = FLOW_NONE
        return adjusted

    async def _inbounds(self) -> Mapping[str, dict[str, Any]]:
        return await asyncio.to_thread(self._backend.inbounds)

    async def _target_inbounds(self, account: UserAccount) -> dict[str, dict[str, Any]]:
        excluded = set(account.settings.get("excluded_inbounds", []))
        inbounds = await self._inbounds()
        return {
            tag: info
            for tag, info in inbounds.items()
            if info.get("protocol") == account.protocol and tag not in excluded
        }

    async def listener_claims(self) -> list[ListenerClaim]:
        claims: list[ListenerClaim] = []
        for tag, inbound in (await self._inbounds()).items():
            port = int(inbound.get("port") or 0)
            if not port:
                continue
            network = str(inbound.get("network") or "tcp").lower()
            transports = ("tcp", "udp") if inbound.get("protocol") in {"shadowsocks", "socks"} else (
                ("udp",) if network in {"quic", "kcp", "mkcp"} else ("tcp",))
            for transport in transports:
                claims.append(ListenerClaim(
                    core_id=self.metadata.id,
                    protocol=str(inbound.get("protocol") or "xray"),
                    transport=transport,
                    address=str(inbound.get("listen") or "0.0.0.0"),
                    port=port, label=str(tag),
                ))
        return claims

    # ------------------------------------------------------------------ #
    # lifecycle: install / update / uninstall (real SELF_INSTALL)
    # ------------------------------------------------------------------ #

    async def install(self) -> None:
        await asyncio.to_thread(_install_xray, self.settings)

    async def update(self, version: str | None = None) -> str:
        # ``version`` is the one argument that arrives at call time (the
        # panel's version picker hands the chosen release to the node). The
        # installer reads its pin from settings, so a version that is quietly
        # dropped here is a version picker that does nothing.
        settings = self.settings
        if version:
            settings = dict(self.settings)
            settings["release_version"] = str(version)
        return await asyncio.to_thread(_install_xray, settings)

    async def uninstall(self, purge: bool = False) -> None:
        await asyncio.to_thread(_uninstall_xray, self.settings, purge)

    async def start(self) -> None:
        await self._ensure_binary_before_start()
        await asyncio.to_thread(self._backend.start)

    async def stop(self) -> None:
        await asyncio.to_thread(self._backend.stop)

    async def restart(self) -> None:
        await self._ensure_binary_before_start()
        await asyncio.to_thread(self._backend.restart)

    async def _ensure_binary_before_start(self) -> None:
        """Self-heal the classic 'Start fails with ENOENT /usr/local/bin/xray':
        the image ships no baked-in core binaries, so start triggers the
        driver's own installer once (pinned version honored) targeting the
        exact path the backend will exec, then proceeds with the real start."""
        getter = getattr(self._backend, "executable_path", None)
        if getter is None:
            return
        exe = getter()
        if exe and not os.path.exists(exe):
            logger.warning(
                "xray binary missing at %s — self-installing before start "
                "(release pin: %s)", exe, self.settings.get("release_version") or "latest")
            settings = dict(self.settings)
            settings["executable_path"] = exe
            await asyncio.to_thread(_install_xray, settings)

    async def status(self) -> CoreStatus:
        running = await asyncio.to_thread(self._backend.is_running)
        version = await self.version()
        metrics = None
        if running:
            try:
                metrics = await asyncio.to_thread(self._backend.metrics)
            except CoreError:
                metrics = None
        return CoreStatus(
            core_id=self.metadata.id,
            state=CoreState.RUNNING if running else CoreState.STOPPED,
            health=HealthStatus.HEALTHY if running else HealthStatus.UNKNOWN,
            core_version=version.version,
            version_reason=version.reason,
            metrics=metrics,
        )

    async def get_logs(self, tail: int = 200) -> AsyncIterator[str]:
        lines = await asyncio.to_thread(self._backend.logs, tail)
        for line in lines:
            yield line

    # ------------------------------------------------------------------ #
    # user management
    # ------------------------------------------------------------------ #
    @staticmethod
    def _ss_listener_method(inbound: Mapping[str, Any]) -> str:
        nested = inbound.get("settings")
        nested_method = nested.get("method") if isinstance(nested, dict) else None
        return str(inbound.get("method") or nested_method or "").strip().lower()

    def _settings_for_inbound(
        self, settings: dict[str, Any], inbound: Mapping[str, Any]
    ) -> dict[str, Any]:
        """Normalize one account for the cipher of its selected listener."""
        if "method" not in settings and "password" not in settings:
            return settings
        listener_method = self._ss_listener_method(inbound)
        account_method = str(settings.get("method") or "").strip().lower()
        method = listener_method or account_method
        if not is_ss2022_method(method):
            if is_ss2022_method(account_method) and listener_method:
                # A 2022-defaulted account may also be granted a classic
                # listener; use the listener's classic cipher and original
                # password instead of emitting an invalid classic user row.
                result = dict(settings)
                result["method"] = listener_method
                result.pop("key", None)
                result.pop("ipsk", None)
                return result
            return settings
        nested = inbound.get("settings")
        server_key = (
            inbound.get("password") or inbound.get("key") or inbound.get("ipsk")
            or (nested.get("password") if isinstance(nested, dict) else None)
            or (nested.get("key") if isinstance(nested, dict) else None)
        )
        if not server_key:
            raise CoreError(
                f"SS-2022 inbound '{inbound.get('tag')}' has no server iPSK"
            )
        try:
            normalized = ss2022_user_client(
                {"password": settings.get("password") or settings.get("key")},
                method, server_key,
            )
        except ValueError as exc:
            raise CoreError(str(exc)) from exc
        result = {k: v for k, v in settings.items() if k not in ("key", "ipsk")}
        result["method"] = ""  # Xray multi-user users must have empty method
        result["password"] = normalized["password"]
        return result

    async def create_account(self, account: UserAccount) -> None:
        protocol = self._ensure_supported(account.protocol)
        self._provision_credentials(account)
        if not account.enabled:
            return  # suspended users must not exist on the core

        settings = self._clean_settings(account)
        targets = await self._target_inbounds(account)
        if not targets:
            raise CoreError(
                f"No active xray inbound matches protocol '{protocol}' "
                f"for account '{account.account_id}'."
            )
        for tag, info in targets.items():
            per_inbound = self._settings_for_inbound(settings, info)
            per_inbound = self._apply_flow_policy(per_inbound, info)
            await asyncio.to_thread(
                self._backend.add_user, tag, protocol, account.account_id, per_inbound
            )

    async def update_account(self, account: UserAccount) -> None:
        # Legacy "alter" semantics: wipe from *every* inbound, then re-add to
        # the currently-desired ones (also handles protocol/inbound changes).
        await self.delete_account(account.account_id)
        await self.create_account(account)

    async def delete_account(self, account_id: str) -> None:
        inbounds = await self._inbounds()
        for tag in inbounds:
            await asyncio.to_thread(self._backend.remove_user, tag, account_id)

    async def suspend_account(self, account_id: str) -> None:
        # xray has no "disabled user" concept — removal *is* suspension.
        await self.delete_account(account_id)

    async def resume_account(self, account: UserAccount) -> None:
        await self.create_account(account)

    async def sync_accounts(self, accounts: list[UserAccount]) -> None:
        """Converge the core to the desired set after downtime."""
        for account in accounts:
            await self.delete_account(account.account_id)
        for account in accounts:
            await self.create_account(account)

    # ------------------------------------------------------------------ #
    # statistics
    # ------------------------------------------------------------------ #
    async def get_usage(
        self,
        account_ids: list[str] | None = None,
        since: Any | None = None,
    ) -> list[UsageRecord]:
        """Delta report since the previous call (xray counters are cumulative
        since core start; the recorder job in Phase 4 will own baselining)."""
        stats = await asyncio.to_thread(self._backend.usage, False)
        records: list[UsageRecord] = []
        for stat in stats:
            if account_ids is not None and stat.email not in account_ids:
                continue
            delta_up, delta_down = self._deltas.observe(
                (stat.node_id, stat.email), stat.uplink, stat.downlink
            )
            records.append(
                UsageRecord(
                    core_id=self.metadata.id,
                    account_id=stat.email,
                    node_id=stat.node_id,
                    uplink_bytes=delta_up,
                    downlink_bytes=delta_down,
                )
            )
        return records

    async def get_online_devices(
        self, account_ids: list[str] | None = None
    ) -> list[DeviceSession]:
        now = datetime.now(timezone.utc)
        detail_getter = getattr(self._backend, "online_device_details", None)
        if callable(detail_getter):
            detailed = await asyncio.to_thread(detail_getter)
            if detailed:
                def seen_at(value: int) -> datetime:
                    stamp = float(value or 0)
                    # Accept milliseconds defensively; current Xray uses seconds.
                    if stamp > 10_000_000_000:
                        stamp /= 1000
                    try:
                        return datetime.fromtimestamp(stamp, tz=timezone.utc)
                    except (OverflowError, OSError, ValueError):
                        return now
                return [
                    DeviceSession(
                        core_id=self.metadata.id,
                        account_id=email,
                        ip=ip,
                        last_activity=seen_at(last_seen),
                        metadata={"identity": "source_ip", "provider": "xray-online"},
                    )
                    for email, ips in detailed.items()
                    if account_ids is None or email in account_ids
                    for ip, last_seen in sorted(ips.items())
                ]
        native_getter = getattr(self._backend, "online_devices", None)
        if callable(native_getter):
            by_email = await asyncio.to_thread(native_getter)
            if by_email:
                return [
                    DeviceSession(
                        core_id=self.metadata.id,
                        account_id=email,
                        ip=ip,
                        last_activity=now,
                        metadata={"identity": "source_ip", "provider": "xray-online"},
                    )
                    for email, ips in by_email.items()
                    if account_ids is None or email in account_ids
                    for ip in sorted(ips)
                ]

        # Old Xray releases and loopback-only reverse-proxy topologies cannot
        # expose source IPs. Preserve honest presence as one lower-bound device
        # per online account; never label that fallback a HWID.
        online = await asyncio.to_thread(self._backend.online_accounts)
        return [
            DeviceSession(
                core_id=self.metadata.id,
                account_id=email,
                ip=None,
                last_activity=now,
                metadata={"identity": "account_presence", "provider": "traffic-delta"},
            )
            for email in online
            if account_ids is None or email in account_ids
        ]

    # ------------------------------------------------------------------ #
    # client config (sealed delivery only)
    # ------------------------------------------------------------------ #
    # ------------------------------------------------------------------ #
    # legacy template variables ({SERVER_IP}/{USERNAME}/... + '*' salting)
    # ------------------------------------------------------------------ #
    @staticmethod
    async def _format_variables(account: UserAccount) -> dict:
        """The legacy share-generator variable set, resolved for THIS user.

        Marzban-parity: host remarks/addresses may embed ``{SERVER_IP}``,
        ``{USERNAME}``, ``{DATA_USAGE}``, ``{DAYS_LEFT}``… — the legacy sub
        link resolves them per user; the platform delivery path must render
        the SAME values or the two links diverge (a literal ``{SERVER_IP}``
        reached clients before this existed). When the legacy stack is not
        importable (bare driver unit tests) we degrade to the minimal set —
        never an exception into delivery rendering.
        """
        username = account.username or ""
        extra: dict[str, Any] = {"username": username, "used_traffic": 0}

        def _load() -> dict | None:
            from app.db import GetDB
            from app.db.crud import get_user as _get_user

            with GetDB() as db:
                row = _get_user(db, username)
            if row is None:
                return None
            return {
                "username": row.username,
                "status": row.status,
                "expire": row.expire,
                "used_traffic": row.used_traffic or 0,
                "data_limit": row.data_limit,
                "on_hold_expire_duration": row.on_hold_expire_duration,
            }

        try:
            loaded = await asyncio.to_thread(_load)
            if loaded is not None:
                extra = loaded
        except Exception:  # noqa: BLE001 — DB-less context: keep the defaults
            pass

        try:
            from app.subscription.share import setup_format_variables

            return setup_format_variables(extra)
        except Exception:  # noqa: BLE001 — legacy stack stubbed/unavailable
            return defaultdict(lambda: "<missing>", {
                "SERVER_IP": "", "SERVER_IPV6": "", "USERNAME": username,
                "DATA_USAGE": "0", "DATA_LIMIT": "∞", "DATA_LEFT": "∞",
                "DAYS_LEFT": "∞", "EXPIRE_DATE": "∞", "JALALI_EXPIRE_DATE": "∞",
                "TIME_LEFT": "∞", "STATUS_EMOJI": "", "STATUS_TEXT": "",
            })

    @staticmethod
    def _render_host_value(value: str | None, variables: Mapping[str, Any],
                           *, wild: bool = False) -> str | None:
        if not value:
            return value
        if wild:
            value = value.replace("*", secrets.token_hex(8))
        return value.format_map(variables)

    @staticmethod
    def _protocol_display(protocol: str) -> str:
        """Legacy remarks use the ENUM name (``Shadowsocks``), we only carry
        the value string — map back so both links are byte-equivalent."""
        try:
            from app.models.proxy import ProxyTypes

            return ProxyTypes(protocol).name
        except Exception:  # noqa: BLE001 — unknown protocol: honest fallback
            return protocol

    @staticmethod
    def _derived_encryption(decryption: Any) -> str:
        """Client-side encryption string derived from an inbound's private
        ``decryption`` (``"none"`` when absent/off; legacy rows without the
        key stay on ``none``)."""
        text = str(decryption or "").strip()
        if text in ("", "none"):
            return "none"
        try:
            from app.studio import vlessenc

            return vlessenc.client_decryption_to_encryption(text)
        except Exception:  # noqa: BLE001 — legacy catalog may lack the key
            return "none"

    def _compose_outbound(
        self,
        protocol: str,
        settings: dict[str, Any],
        tag: str,
        inbound: dict[str, Any],
        host: dict[str, Any],
        variables: Mapping[str, Any] | None = None,
        context: Any | None = None,
    ) -> dict[str, Any]:
        """Build the sing-box-shaped outbound fragment for one (inbound, host).

        Host fields go through the SAME template resolution as the legacy
        share generator: ``random.choice`` per render, ``*`` → random salt,
        ``{VAR}`` → per-user value (remark/address/path get format_map, sni/
        ws-Host get the salt only — exactly what /sub/ produces).
        """
        if variables is None:
            variables = defaultdict(lambda: "<missing>")
        settings = self._apply_flow_policy(settings, inbound)
        addresses = host.get("address") or []
        force_target = bool(getattr(context, "force_public_host", False))
        if addresses and not force_target:
            server = self._render_host_value(
                random.choice(addresses), variables, wild=True)
        else:
            # Fresh Studio inbounds and node-targeted Application leases use
            # the same public-host resolver. A forced node target intentionally
            # overrides legacy Host rows from the master.
            from app.cores.delivery import resolve_delivery_host

            server = resolve_delivery_host(None, context, inbound.get("listen")) or None
        sni_list = host.get("sni") or inbound.get("sni") or []
        sni = (self._render_host_value(random.choice(sni_list), variables, wild=True)
               if sni_list else None)
        tls_level = host.get("tls") or inbound.get("tls", "none")

        outbound: dict[str, Any] = {
            "type": protocol,
            "tag": tag,
            "server": server,
            "server_port": host.get("port") or inbound.get("port"),
        }
        if protocol in ("vless", "vmess"):
            outbound["uuid"] = str(settings["id"])
            if settings.get("flow"):
                outbound["flow"] = settings["flow"]
            if protocol == "vless":
                # VLESS-native encryption: the CLIENT-side value is what the
                # inbound row mirrors (`encryption`), derived from the
                # server `decryption` key at apply time. "none" = off.
                encryption = inbound.get("encryption")
                if not encryption or encryption == "none":
                    encryption = self._derived_encryption(inbound.get("decryption"))
                if encryption and encryption != "none":
                    outbound["encryption"] = str(encryption)
        elif protocol == "trojan":
            outbound["password"] = settings["password"]
            # NOTE: trojan flow is a REMOVED feature in xray 26.x — never
            # emitted (the binary refuses `Flow for Trojan`).
        else:  # shadowsocks
            try:
                method, password = ss2022_inbound_credentials(inbound, settings)
            except ValueError as exc:
                raise CoreError(f"Xray inbound '{tag}': {exc}") from exc
            if not method or password == "":
                raise CoreError(f"Xray inbound '{tag}' lacks Shadowsocks credentials")
            outbound["method"] = method
            outbound["password"] = password
            # Shadowsocks outbounds are the cipher transport itself;
            # unlike VLESS/VMess/Trojan they have no tls or transport fields.
            # Emitting `tls: {enabled:false}` made the sealed Client API config
            # fail `sing-box check` even though the legacy ss:// link worked.
            return outbound

        if tls_level in ("tls", "reality"):
            outbound["tls"] = {
                "enabled": True,
                "server_name": sni,
                "alpn": [a for a in (host.get("alpn") or "").split(",") if a] or None,
                "utls": {
                    "enabled": bool(host.get("fingerprint")),
                    "fingerprint": host.get("fingerprint") or None,
                },
                # Wizard-generated certificates are deliberately self-signed.
                # Persist a sidecar marker so delivery remains connectable even
                # after panel/image restart; a CA-signed replacement removes it.
                "insecure": bool(host.get("allowinsecure")) or
                            os.path.exists(self._self_signed_marker(tag)),
            }
            if tls_level == "reality":
                outbound["tls"]["reality"] = {
                    "enabled": True,
                    "public_key": inbound.get("pbk"),
                    "short_id": (inbound.get("sids") or [None])[0],
                }
        else:
            outbound["tls"] = {"enabled": False}

        network = inbound.get("network", "tcp")
        transport: dict[str, Any] = {"type": network}
        if network in ("tcp", "raw") and inbound.get("header_type") == "http":
            # RAW/TCP HTTP-header camouflage (tcpSettings.header.type=http):
            # the client has to send the same fake request, so path/Host ride
            # on the fragment and become headerType=http&path=&host= on the
            # share link (a plain type=tcp link dialled the camouflaged
            # listener with raw VLESS and was refused).
            hostnames = host.get("host") or inbound.get("host") or []
            req_host = (self._render_host_value(random.choice(hostnames), variables, wild=True)
                        if hostnames else None)
            if host.get("use_sni_as_host") and sni:
                req_host = sni
            if host.get("path") is not None:
                path = (host["path"] or "").format_map(variables)
            else:
                path = (inbound.get("path") or "/").format_map(variables)
            transport.update({"type": "tcp", "header_type": "http", "path": path or "/",
                              **({"host": [req_host]} if req_host else {})})
        elif network == "ws":
            hostnames = host.get("host") or inbound.get("host") or []
            req_host = (self._render_host_value(random.choice(hostnames), variables, wild=True)
                        if hostnames else None)
            if host.get("use_sni_as_host") and sni:
                req_host = sni
            if host.get("path") is not None:
                path = (host["path"] or "").format_map(variables)
            else:
                path = (inbound.get("path") or "/").format_map(variables)
            transport.update(
                {"path": path, "headers": {"Host": req_host} if req_host else {}}
            )
        elif network in ("grpc", "gun"):
            # The legacy catalog stores grpcSettings.serviceName in `path`
            # and authority in the first `host` item. Omitting these from the
            # outbound made generated subscriptions dial TLS successfully but
            # speak raw VLESS to a gRPC listener, ending in immediate EOF.
            service_name = str(inbound.get("path") or "")
            if not service_name:
                raise CoreError(
                    f"Xray gRPC inbound '{tag}' has no service name in the live catalog"
                )
            transport["type"] = "grpc"
            transport["service_name"] = service_name
        elif network in ("xhttp", "splithttp"):
            # XHTTP: host rows may override path/Host exactly like ws; the
            # FULL xhttpSettings knob matrix rides the transport fragment so
            # the share-link builder can emit the 3x-ui `extra` blob.
            hostnames = host.get("host") or inbound.get("host") or []
            req_host = (self._render_host_value(random.choice(hostnames), variables, wild=True)
                        if hostnames else None)
            if host.get("use_sni_as_host") and sni:
                req_host = sni
            if host.get("path") is not None:
                path = (host["path"] or "").format_map(variables)
            else:
                path = (inbound.get("path") or "/").format_map(variables)
            xhttp = dict(inbound.get("xhttp") or {})
            if not xhttp:
                # legacy catalog rows carried only the historical five-key
                # projection — rebuild what they had so old links stay put
                for key in ("mode", "xPaddingBytes", "scMaxEachPostBytes",
                            "scMinPostsIntervalMs", "noGRPCHeader"):
                    value = inbound.get(key)
                    if value not in (None, ""):
                        xhttp[key] = value
                if inbound.get("xmux"):
                    xhttp["xmux"] = inbound.get("xmux")
            xhttp["path"] = path or "/"
            if req_host:
                xhttp["host"] = req_host
            else:
                xhttp.pop("host", None)
            transport = {"type": "xhttp", **xhttp}
        outbound["transport"] = transport
        return outbound

    async def build_client_config(
        self, account: UserAccount, node: Any | None = None
    ) -> ClientConfig:
        items = await self.client_config_items(account, node)
        if not items:
            protocol = self._ensure_supported(account.protocol)
            raise CoreError(
                f"No xray inbound available for protocol '{protocol}'."
            )
        return items[0]

    async def client_config_items(
        self, account: UserAccount, node: Any | None = None
    ) -> list[ClientConfig]:
        """f-appinbounds-2: one sealed item per usable xray inbound."""
        protocol = self._ensure_supported(account.protocol)
        settings = self._clean_settings(account)
        targets = await self._target_inbounds(account)
        variables_base = defaultdict(lambda: "<missing>",
                                     await self._format_variables(account))
        items: list[ClientConfig] = []
        for tag, inbound in targets.items():
            hosts = await asyncio.to_thread(self._backend.host_options, tag)
            host = hosts[0] if hosts else {}
            variables = defaultdict(lambda: "<missing>", variables_base)
            variables["PROTOCOL"] = self._protocol_display(protocol)
            variables["TRANSPORT"] = inbound.get("network", "")
            outbound = self._compose_outbound(protocol, settings, tag,
                                              inbound, host, variables, node)
            remark = self._render_host_value(
                host.get("remark") or f"{protocol} · {tag}", variables)
            items.append(ClientConfig(
                core_id=self.metadata.id,
                protocol=protocol,
                engine="sing-box",
                payload={"outbounds": [outbound]},
                display_name=remark,
                inbound_tag=tag,
            ))
        return items

    async def describe_delivery(
        self,
        account: UserAccount,
        context: "DeliveryContext | None" = None,
    ) -> "DeliveryProfile":
        """One share link per (inbound × host) — the rich view of what
        :meth:`build_client_config` picks a single representative of."""
        from app.cores.delivery import (
            ArtifactKind,
            DeliveryArtifact,
            DeliveryProfile,
            DeliverySection,
            ShareLinkError,
            share_url_for_outbound,
        )

        protocol = self._ensure_supported(account.protocol)
        settings = self._clean_settings(account)
        targets = await self._target_inbounds(account)
        section = DeliverySection(
            protocol=protocol,
            title=f"{self.metadata.name} · {protocol.upper()}",
            engine="sing-box",
        )
        if not targets:
            section.artifacts.append(DeliveryArtifact(
                kind=ArtifactKind.NOTE, label="Unavailable",
                note=(f"No inbound is available for protocol '{protocol}' on this "
                      f"core right now — create a '{protocol}' inbound in "
                      "Inbounds → Add inbound and this account serves it "
                      "automatically."),
            ))
            return DeliveryProfile(core_id=self.metadata.id, sections=[section])

        base_variables = await self._format_variables(account)
        for tag, inbound in targets.items():
            hosts = await asyncio.to_thread(self._backend.host_options, tag) or [{}]
            # per-(protocol, inbound) variables — same two the legacy
            # generator refreshes inside its loop
            variables = defaultdict(lambda: "<missing>", base_variables)
            variables["PROTOCOL"] = self._protocol_display(protocol)
            variables["TRANSPORT"] = inbound.get("network", "")
            for host in hosts:
                remark = self._render_host_value(
                    host.get("remark") or f"{protocol} · {tag}", variables)
                outbound = self._compose_outbound(
                    protocol, dict(settings), tag, inbound, host, variables, context
                )
                try:
                    link = share_url_for_outbound(outbound, remark)
                except ShareLinkError as exc:
                    section.artifacts.append(DeliveryArtifact(
                        kind=ArtifactKind.NOTE, label=remark,
                        note=f"Share link unavailable: {exc}",
                    ))
                    continue
                section.artifacts.append(DeliveryArtifact(
                    kind=ArtifactKind.LINK, label=remark, content=link, qr=True,
                ))
        return DeliveryProfile(core_id=self.metadata.id, sections=[section])

    # ------------------------------------------------------------------ #
    # routing translation (ROUTING + GEO_ROUTING)
    # ------------------------------------------------------------------ #
    #: base outbounds the driver keeps alive for rule actions
    _BASE_OUTBOUNDS = {"direct": "zg-direct", "block": "zg-block", "dns": "zg-dns"}

    def _rule_to_native(
        self, rule: RoutingRule, ctx: RouteContext
    ) -> tuple[dict | None, UnsupportedRule | None]:
        m = rule.matcher
        native: dict[str, Any] = {"type": "field"}
        if m.inbounds:
            native["inboundTag"] = m.inbounds
        domains: list[str] = []
        domains += [f"full:{d}" for d in m.domains]
        domains += [f"domain:{d}" for d in m.domain_suffixes]
        domains += [f"keyword:{d}" for d in m.domain_keywords]
        domains += [f"regexp:{d}" for d in m.domain_regexes]
        domains += [f"geosite:{d}" for d in m.geosites]
        if domains:
            native["domain"] = domains
        ips = [f"geoip:{g}" for g in m.geoips] + m.ip_cidrs
        if ips:
            native["ip"] = ips
        if m.source_ip_cidrs:
            native["sourceIp"] = m.source_ip_cidrs
        port_spec = [str(p) for p in m.ports] + m.port_ranges
        if port_spec:
            native["port"] = ",".join(port_spec)
        if m.protocols:
            native["protocol"] = m.protocols
        if m.networks:
            native["network"] = ",".join(m.networks)
        if m.process_names:
            return None, UnsupportedRule(rule=rule.name, fields=["process_names"],
                                         reason="xray cannot match by process name.")

        action = rule.action
        if action is RuleAction.ALLOW:
            native["outboundTag"] = self._BASE_OUTBOUNDS["direct"]
        elif action is RuleAction.BLOCK:
            native["outboundTag"] = self._BASE_OUTBOUNDS["block"]
        elif action is RuleAction.DNS:
            native["outboundTag"] = self._BASE_OUTBOUNDS["dns"]
        elif action is RuleAction.ROUTE_TO:
            if rule.outbound not in ctx.available_outbounds:
                return None, UnsupportedRule(
                    rule=rule.name, fields=["outbound"],
                    reason=f"Outbound '{rule.outbound}' is not registered in the outbound manager.",
                )
            native["outboundTag"] = rule.outbound
        elif action is RuleAction.REDIRECT:
            return None, UnsupportedRule(rule=rule.name, fields=["action"],
                                         reason="xray rewrites destinations via dokodemo inbounds, not route rules.")
        elif action is RuleAction.FAKE_DNS:
            return None, UnsupportedRule(rule=rule.name, fields=["action"],
                                         reason="xray FakeDNS is an inbound-level feature, not a route action.")
        elif action is RuleAction.DNS_OVERRIDE:
            return None, UnsupportedRule(rule=rule.name, fields=["action"],
                                         reason="xray DNS overrides live in the dns module, not route rules.")
        return native, None

    async def translate_routing_rules(
        self, rules: list[RoutingRule], ctx: RouteContext
    ) -> TranslatedRoute:
        """Dry preview (no backend writes) used by the rule builder."""
        native_rules: list[dict] = []
        applied: list[str] = []
        unsupported: list[UnsupportedRule] = []
        for rule in rules:
            native, gap = self._rule_to_native(rule, ctx)
            if gap is not None:
                unsupported.append(gap)
            else:
                native_rules.append(native)
                applied.append(rule.name)
        return TranslatedRoute(
            core_id=self.metadata.id, applied=applied, unsupported=unsupported,
            payload={"routing": {"rules": native_rules, "domainStrategy": "IPIfNonMatch"}},
        )

    async def deploy_routing_rules(
        self, rules: list[RoutingRule], ctx: RouteContext
    ) -> TranslatedRoute:
        native_rules: list[dict] = []
        applied: list[str] = []
        unsupported: list[UnsupportedRule] = []
        notes: list[str] = []
        for rule in rules:
            native, gap = self._rule_to_native(rule, ctx)
            if gap is not None:
                unsupported.append(gap)
            else:
                native_rules.append(native)
                applied.append(rule.name)

        if not self.settings.get("geo_files_configured", True):
            for rule in rules:
                if (rule.matcher.geosites or rule.matcher.geoips) and rule.name in applied:
                    notes.append(
                        f"Geo databases must exist under assets path for rule '{rule.name}' (geosite.dat/geoip.dat)."
                    )
                    break

        await asyncio.to_thread(self._backend.set_routing_rules, native_rules)
        await self._ensure_base_outbounds()
        payload = {"routing": {"rules": native_rules, "domainStrategy": "IPIfNonMatch"}}
        return TranslatedRoute(core_id=self.metadata.id, applied=applied,
                               unsupported=unsupported, notes=notes, payload=payload)

    # ------------------------------------------------------------------ #
    # outbound translation (OUTBOUND_MANAGEMENT)
    # ------------------------------------------------------------------ #
    def _outbound_to_native(self, ob: Outbound) -> tuple[dict | None, UnsupportedOutbound | None]:
        s = ob.settings
        kind, name = ob.kind, ob.name

        def need(*keys: str) -> UnsupportedOutbound | None:
            missing = [key for key in keys if s.get(key) in (None, "")]
            if not missing:
                return None
            return UnsupportedOutbound(
                name=name,
                reason=f"{kind.value} outbound is missing required setting(s): {', '.join(missing)}",
            )
        # Native cores enter every policy domain through a loopback SOCKS
        # gateway. This avoids VRF socket-demux ambiguity while service-core
        # packets still use fwmark/table directly.
        if s.get("_policy_socks_port"):
            return {
                "protocol": "socks", "tag": name,
                "settings": {"servers": [{
                    "address": "127.0.0.1",
                    "port": int(s["_policy_socks_port"]),
                    "udp": kind is not OutboundKind.SSH,
                }]},
            }, None
        # Compatibility fallback for externally supplied policy managers.
        if s.get("_policy_mark") is not None:
            sockopt: dict[str, Any] = {"mark": int(s["_policy_mark"])}
            if s.get("_policy_vrf"):
                sockopt["interface"] = str(s["_policy_vrf"])
            return {
                "protocol": "freedom", "tag": name,
                "streamSettings": {"sockopt": sockopt},
            }, None
        if kind is OutboundKind.DIRECT:
            return {"protocol": "freedom", "tag": name}, None
        if kind in (OutboundKind.BLOCK, OutboundKind.BLACKHOLE):
            settings = {"response": {"type": "http"}} if kind is OutboundKind.BLOCK else {}
            return {"protocol": "blackhole", "tag": name, "settings": settings}, None
        if kind is OutboundKind.DNS:
            return {"protocol": "dns", "tag": name}, None
        if kind is OutboundKind.SOCKS:
            server: dict[str, Any] = {"address": s["server"], "port": int(s["server_port"])}
            if s.get("username"):
                server["users"] = [{"user": s["username"], "pass": s.get("password", "")}]
            return {"protocol": "socks", "tag": name, "settings": {"servers": [server]}}, None
        if kind is OutboundKind.HTTP:
            server = {"address": s["server"], "port": int(s["server_port"])}
            if s.get("username"):
                server["users"] = [{"user": s["username"], "pass": s.get("password", "")}]
            return {"protocol": "http", "tag": name, "settings": {"servers": [server]}}, None
        if kind is OutboundKind.VLESS:
            user = {"id": str(s["uuid"]),
                    "encryption": str(s.get("encryption") or "none")}
            if s.get("flow"):
                user["flow"] = s["flow"]
            native = {"protocol": "vless", "tag": name,
                      "settings": {"vnext": [{"address": s["server"], "port": int(s["server_port"]), "users": [user]}]}}
            # f-panel-9: TLS/REALITY + transport must reach the deployed
            # config — a bare vless outbound against a TLS upstream dies.
            if (stream := xray_stream_settings(s)) is not None:
                native["streamSettings"] = stream
            return native, None
        if kind is OutboundKind.VMESS:
            native = {"protocol": "vmess", "tag": name,
                      "settings": {"vnext": [{"address": s["server"], "port": int(s["server_port"]),
                                              "users": [{"id": str(s["uuid"]), "alterId": 0, "security": s.get("security", "auto")}]}]}}
            if (stream := xray_stream_settings(s)) is not None:
                native["streamSettings"] = stream
            return native, None
        if kind is OutboundKind.TROJAN:
            native = {"protocol": "trojan", "tag": name,
                      "settings": {"servers": [{"address": s["server"], "port": int(s["server_port"]), "password": s["password"]}]}}
            if (stream := xray_stream_settings(s)) is not None:
                native["streamSettings"] = stream
            return native, None
        if kind is OutboundKind.SHADOWSOCKS:
            if gap := need("server", "server_port", "password"):
                return None, gap
            # Xray 26.x removed the nested servers array for Shadowsocks.
            # The current wire shape is flat settings.address/settings.port;
            # emitting servers makes every cipher fail before it can connect.
            method = normalize_ss_outbound_method(
                "xray", s.get("method") or "chacha20-ietf-poly1305")
            if method not in ss_outbound_methods("xray"):
                return None, UnsupportedOutbound(
                    name=name,
                    reason=(f"Xray does not support Shadowsocks outbound method "
                            f"'{method}'; supported: {sorted(ss_outbound_methods('xray'))}"),
                )
            return {"protocol": "shadowsocks", "tag": name,
                    "settings": {"address": s["server"], "port": int(s["server_port"]),
                                 "method": method, "password": s["password"]}}, None
        if kind is OutboundKind.WIREGUARD:
            allowed = s.get("allowed_ips", ["0.0.0.0/0", "::/0"])
            if isinstance(allowed, str):
                allowed = [value.strip() for value in allowed.split(",") if value.strip()]
            local = s.get("local_address", [])
            if isinstance(local, str):
                local = [value.strip() for value in local.split(",") if value.strip()]
            peer: dict[str, Any] = {
                "publicKey": s["peer_public_key"],
                "endpoint": f"{s['server']}:{int(s['server_port'])}",
                "allowedIPs": allowed,
            }
            if s.get("preshared_key"):
                peer["preSharedKey"] = s["preshared_key"]
            if s.get("keepalive") is not None:
                peer["keepAlive"] = int(s["keepalive"])
            if s.get("reserved"):
                peer["reserved"] = s["reserved"]
            settings: dict[str, Any] = {
                "secretKey": s["private_key"], "peers": [peer],
                "address": local,
            }
            if s.get("mtu"):
                settings["mtu"] = int(s["mtu"])
            return {"protocol": "wireguard", "tag": name,
                    "settings": settings}, None
        if kind is OutboundKind.SSH:
            return None, UnsupportedOutbound(
                name=name,
                reason=(
                    "Xray has no SSH outbound codec; deploy through the managed "
                    "OpenSSH SOCKS application domain"
                ),
            )
        return None, UnsupportedOutbound(
            name=name,
            reason=f"xray has no native '{kind.value}' outbound (use a CORE chain to sing-box instead).",
        )

    async def _ensure_base_outbounds(self) -> None:
        base = [
            {"protocol": "freedom", "tag": self._BASE_OUTBOUNDS["direct"]},
            {"protocol": "blackhole", "tag": self._BASE_OUTBOUNDS["block"]},
            {"protocol": "dns", "tag": self._BASE_OUTBOUNDS["dns"]},
        ]
        # Base action targets and admin outbounds are one managed set. The old
        # second set_outbounds(base) call replaced every just-deployed custom
        # outbound, leaving route rules pointing at absent tags.
        await asyncio.to_thread(
            self._backend.set_outbounds,
            [*base, *self._managed_native_outbounds],
        )

    async def deploy_outbounds(self, outbounds: list[Outbound]) -> TranslatedOutbound:
        native: list[dict] = []
        applied: list[str] = []
        unsupported: list[UnsupportedOutbound] = []
        for ob in outbounds:
            translated, gap = self._outbound_to_native(ob)
            if gap is not None:
                unsupported.append(gap)
            else:
                native.append(translated)
                applied.append(ob.name)
        self._managed_native_outbounds = list(native)
        await self._ensure_base_outbounds()
        return TranslatedOutbound(core_id=self.metadata.id, applied=applied,
                                  unsupported=unsupported, payload=native)

    # ------------------------------------------------------------------ #
    # chain ingress (CHAIN_ROUTING)
    # ------------------------------------------------------------------ #
    async def get_chain_endpoints(self) -> list[ChainEndpoint]:
        inbounds = await self._inbounds()
        endpoints: list[ChainEndpoint] = []
        for tag, info in inbounds.items():
            if tag.startswith("zg-chain-"):
                endpoints.append(ChainEndpoint(
                    core_id=self.metadata.id,
                    protocol=str(info.get("protocol", "socks")),
                    host="127.0.0.1",
                    port=int(info.get("port") or 0),
                ))
        return endpoints

    async def ensure_chain_listener(self, protocol: str, port: int) -> ChainEndpoint:
        if protocol not in ("socks", "http"):
            raise CoreError(
                f"xray chain ingress supports socks/http listeners, not '{protocol}'."
            )
        endpoint = ChainEndpoint(core_id=self.metadata.id, protocol=protocol, port=port)
        await asyncio.to_thread(self._backend.ensure_listener, protocol, port)
        return endpoint


# ---------------------------------------------------------------------- #
# self-install (module level, shared by install/update)
# ---------------------------------------------------------------------- #

_XRAY_ASSETS = {
    ("linux", "amd64"): "Xray-linux-64.zip",
    ("linux", "arm64"): "Xray-linux-arm64-v8a.zip",
    ("darwin", "amd64"): "Xray-macos-64.zip",
    ("darwin", "arm64"): "Xray-macos-arm64-v8a.zip",
    ("windows", "amd64"): "Xray-windows-64.zip",
}
#: marker proving Zagros installed this copy — uninstall refuses otherwise
_MARKER = ".zagros-installed"


def _install_xray(settings: dict[str, Any]) -> str:
    import os

    from app.cores.github_install import host_arch, host_os, install_from_github

    system, arch = host_os(), host_arch()
    asset = _XRAY_ASSETS.get((system, arch))
    if asset is None:
        raise CoreError(f"no prebuilt Xray binary for {system}/{arch}.")
    executable = settings["executable_path"]
    extras: dict[str, str] = {}
    assets_dir = settings.get("assets_path")
    if assets_dir:
        # the official zip bundles both data files (documented upstream)
        extras = {
            "geoip.dat": os.path.join(assets_dir, "geoip.dat"),
            "geosite.dat": os.path.join(assets_dir, "geosite.dat"),
        }
    # Optional exact-version pin (Simple install dialog version picker):
    # skips the REST API entirely and pulls /releases/download/<tag>/<asset>.
    pinned = None
    version = str(settings.get("release_version") or "").strip()
    if version:
        pinned = (version if version.startswith("v") else f"v{version}", asset)
    tag = install_from_github(
        repo="XTLS/Xray-core",
        target_executable=executable,
        asset_match=lambda name: name == asset,
        member_match=lambda m: m.rsplit("/", 1)[-1] in ("xray", "xray.exe"),
        direct_asset=asset,
        pinned=pinned,
        extra_members=extras,
    )
    with open(executable + _MARKER, "w", encoding="utf-8") as fh:
        fh.write(tag + "\n")
    return tag


def _uninstall_xray(settings: dict[str, Any], purge: bool) -> None:
    import os

    executable = settings["executable_path"]
    marker = executable + _MARKER
    if not os.path.exists(marker):
        raise CoreError(
            "refusing to uninstall: this xray binary was not installed by "
            "Zagros (no marker file). Uninstall your system package instead."
        )
    os.remove(executable)
    os.remove(marker)
    if purge and settings.get("assets_path"):
        for name in ("geoip.dat", "geosite.dat"):
            path = os.path.join(settings["assets_path"], name)
            if os.path.exists(path):
                os.remove(path)
