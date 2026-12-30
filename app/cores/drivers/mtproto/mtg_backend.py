"""mtg-proxy runtime adapter for Telegram WEB proxy inbounds.

The vendored ``mtprotoproxy.py`` daemon remains the implementation of the
legacy ``mtproto`` protocol.  This module is deliberately a separate runtime
boundary: it renders mtg-proxy's TOML, owns one integrated WEB-relay process
per WEB inbound, and exposes the management API to the driver.

Only the management API is used for live account changes.  Listener changes
are restart operations; mtg-proxy does not hot-apply every ``[web]`` key.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.cores.exceptions import CoreError
from app.cores.process import ManagedProcess
from app.cores.types import CoreMetrics

MTG_PROXY_VERSION = "2.6.0"
_WEB_PLACEHOLDER = "__zagros_empty__"


def is_web_protocol(protocol: Any) -> bool:
    """Accept the canonical id and the common spellings used in old docs."""
    return str(protocol or "").lower().replace("-", "").replace("_", "") == "webproxy"


def raw_secret_key(value: Any) -> str:
    """Return the 16-byte key as 32 hex characters from any mtg secret form.

    Zagros stores a bare key in its account row.  Accepting dd/ee/base64 here
    makes imports and hand-edited account rows safe without changing that
    canonical storage format.  The decoding rules mirror mtg-proxy's
    ``Secret::parse``: hex first, then URL-safe base64, followed by the
    length/prefix wire format (plain, dd, or ee plus hostname).
    """
    text = str(value or "").strip()
    if not text:
        raise CoreError("WEB proxy account secret must contain a 16-byte key")
    import base64

    raw: bytes | None = None
    if re.fullmatch(r"[0-9a-fA-F]+", text) and len(text) % 2 == 0:
        try:
            raw = bytes.fromhex(text)
        except ValueError:
            raw = None
    if raw is None:
        # Do not let Python's lenient decoder discard arbitrary punctuation.
        # mtg-proxy accepts URL-safe base64, not a string with ignored garbage.
        if not re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", text):
            raise CoreError("WEB proxy account secret must contain a 16-byte key")
        try:
            raw = base64.b64decode(
                text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
        except (ValueError, TypeError, base64.binascii.Error):
            raw = None
    if raw is None:
        raise CoreError("WEB proxy account secret must contain a 16-byte key")

    key: bytes | None = None
    if len(raw) == 16:
        key = raw
    elif len(raw) == 17 and raw[0] == 0xDD:
        key = raw[1:]
    elif len(raw) > 17 and raw[0] == 0xEE:
        try:
            raw[17:].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CoreError("WEB proxy ee secret has an invalid hostname") from exc
        key = raw[1:17]
    if key is None or len(key) != 16 or not any(key):
        raise CoreError("WEB proxy account secret must contain a non-zero 16-byte key")
    return key.hex()


def ee_secret(raw_key: str, host: str) -> str:
    """Encode mtg-proxy's hosted FakeTLS form (the primary listener needs it)."""
    key = raw_secret_key(raw_key)
    if not host or not host.isascii():
        raise CoreError("WEB proxy secret requires an ASCII public hostname")
    return "ee" + key + host.encode("ascii").hex()


def dd_secret(raw_key: str) -> str:
    """Encode the key in the form Telegram's WEB client accepts."""
    return "dd" + raw_secret_key(raw_key)


def _toml(value: Any) -> str:
    # JSON strings are valid TOML basic strings for the values used here.
    return json.dumps(value, ensure_ascii=False)


def _toml_array(values: list[Any]) -> str:
    return "[" + ", ".join(_toml(v) for v in values) + "]"


def _bind(host: str, port: int) -> str:
    host = str(host or "0.0.0.0").strip()
    if host in ("*", ""):
        host = "0.0.0.0"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"{host}:{int(port)}"


def _string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [part.strip() for part in value.splitlines() if part.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(part).strip() for part in value if str(part).strip()]
    return [str(value).strip()] if str(value).strip() else []


def _rfc3339(value: Any) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, (int, float)):
        dt = datetime.fromtimestamp(int(value), tz=timezone.utc)
    else:
        text = str(value).strip()
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError as exc:
            raise CoreError(f"invalid WEB proxy account expiry: {text}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _rate_bytes(mbps: Any) -> str:
    try:
        value = float(mbps or 0)
    except (TypeError, ValueError) as exc:
        raise CoreError(f"invalid WEB proxy speed limit: {mbps}") from exc
    if value <= 0:
        return ""
    # Zagros limits are decimal Mbps; mtg accepts an exact bytes/second rate.
    rate = int(round(value * 1_000_000 / 8))
    if rate < 8000:
        raise CoreError("WEB proxy speed limits below 0.064 Mbps are not supported by mtg-proxy")
    return f"{rate}B/s"


class MtgProxyBackend:
    """One integrated mtg-proxy process serving one WEB inbound.

    ``accounts`` is a list of driver-owned records.  A record contains at
    least ``account_id`` and bare 32-hex ``secret``; governance fields are
    optional.  The backend never treats the placeholder as a real user.
    """

    def __init__(
        self,
        settings: dict[str, Any],
        inbound: dict[str, Any],
        accounts: list[dict[str, Any]] | None = None,
        *,
        work_dir: str | None = None,
    ) -> None:
        self.settings = settings
        self.inbound = copy.deepcopy(inbound)
        self.accounts = copy.deepcopy(accounts or [])
        self.tag = str(self.inbound.get("tag") or f"webproxy-{self.inbound.get('port', 443)}")
        safe_tag = re.sub(r"[^A-Za-z0-9_.-]+", "_", self.tag).strip("._") or "web"
        base = work_dir or str(settings.get("work_dir") or "/var/lib/zagros/cores/mtproto")
        self.work_dir = str(Path(base) / "mtg" / safe_tag)
        self.config_path = str(Path(self.work_dir) / "config.toml")
        self.pid_path = str(Path(self.work_dir) / "mtg-proxy.pid")
        self.log_path = str(Path(self.work_dir) / "proxy.log")
        self._proc: ManagedProcess | None = None
        self._state: dict[str, Any] = {}

    # ------------------------------------------------------------------ #
    # paths and small persistent secrets
    # ------------------------------------------------------------------ #
    def _ensure_dir(self) -> None:
        os.makedirs(self.work_dir, mode=0o750, exist_ok=True)

    def _read_state(self) -> dict[str, Any]:
        if self._state:
            return self._state
        try:
            value = json.loads((Path(self.work_dir) / "runtime.json").read_text(encoding="utf-8"))
            self._state = value if isinstance(value, dict) else {}
        except (OSError, ValueError):
            self._state = {}
        return self._state

    def _write_state(self) -> None:
        self._ensure_dir()
        path = Path(self.work_dir) / "runtime.json"
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._state, indent=1, sort_keys=True), encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)

    @staticmethod
    def _free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            return int(sock.getsockname()[1])

    def _port(self, key: str) -> int:
        # Per-inbound explicit values win.  Core-level mtg_api_port /
        # mtg_internal_port are compatibility defaults for a single WEB
        # inbound; multiple inbounds use independent persisted allocations.
        configured = self.inbound.get(key)
        if configured in (None, "", 0, "0") and getattr(self, "_core_web_inbound_count", 1) == 1:
            configured = self.settings.get("mtg_" + key)
        if configured in (None, "", 0, "0"):
            configured = None
        if configured is not None:
            try:
                port = int(configured)
            except (TypeError, ValueError) as exc:
                raise CoreError(f"mtg-proxy {key} must be a TCP port") from exc
            if not 1 <= port <= 65535:
                raise CoreError(f"mtg-proxy {key} must be in 1..65535")
            return port
        state = self._read_state()
        state_key = f"{key}:{self.tag}"
        try:
            port = int(state.get(state_key) or 0)
        except (TypeError, ValueError):
            port = 0
        if not 1 <= port <= 65535:
            port = self._free_port()
            state[state_key] = port
            self._write_state()
        return port

    def _ensure_secret_file(self, name: str, size: int) -> str:
        self._ensure_dir()
        path = Path(self.work_dir) / name
        if path.exists():
            return str(path)
        # create_new is intentional: a missing key is provisioned once by the
        # panel, never invented independently by a relay after a restart.
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            return str(path)
        with os.fdopen(fd, "wb") as fh:
            fh.write(secrets.token_bytes(size))
            fh.flush()
            os.fsync(fh.fileno())
        return str(path)

    @property
    def token_key_path(self) -> str:
        return self._ensure_secret_file("web.key", 32)

    @property
    def api_token(self) -> str:
        path = Path(self.work_dir) / "api-token"
        if path.exists():
            try:
                value = path.read_text(encoding="utf-8").strip()
                if value:
                    return value
            except OSError:
                pass
        self._ensure_dir()
        value = secrets.token_urlsafe(32)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            return path.read_text(encoding="utf-8").strip()
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(value)
            fh.flush()
            os.fsync(fh.fileno())
        return value

    # ------------------------------------------------------------------ #
    # inbound normalization and certificate/cover material
    # ------------------------------------------------------------------ #
    @property
    def frontend(self) -> str:
        return str(self.inbound.get("frontend") or "cdn").lower()

    @property
    def host(self) -> str:
        return str(self.inbound.get("host") or self.settings.get("advertise_host") or "").strip()

    @staticmethod
    def _listener_port(value: Any, default: int, field: str) -> int:
        if value in (None, ""):
            value = default
        try:
            port = int(value)
        except (TypeError, ValueError) as exc:
            raise CoreError(f"WEB proxy {field} must be a TCP port") from exc
        if not 1 <= port <= 65535:
            raise CoreError(f"WEB proxy {field} must be in 1..65535")
        return port

    @property
    def public_port(self) -> int:
        return self._listener_port(self.inbound.get("port"), 443, "public port")

    @property
    def origin_port(self) -> int:
        if self.frontend == "direct":
            return self.public_port
        # A CDN front end terminates public HTTPS/443 and forwards plain HTTP
        # to the origin.  Do not accidentally bind the origin to public 443
        # when an advanced document omitted origin_port.  Explicit zero is
        # invalid, not a request to select the default.
        return self._listener_port(self.inbound.get("origin_port"), 8080, "origin port")

    @property
    def listen(self) -> str:
        value = str(self.inbound.get("listen") or "0.0.0.0").strip()
        return "0.0.0.0" if value in ("", "*") else value

    def _certificate_paths(self) -> tuple[str, str] | None:
        cert_path = str(self.inbound.get("certificate_path") or "").strip()
        key_path = str(self.inbound.get("certificate_key_path") or "").strip()
        cert_pem = self.inbound.get("certificate")
        key_pem = self.inbound.get("certificate_key")
        if cert_path or key_path:
            if not cert_path or not key_path:
                raise CoreError(f"WEB inbound '{self.tag}': certificate and key paths must be supplied together")
            from app.studio.certs import (
                CertificateError, certificate_covers_hostname, validate_pem_pair_paths,
            )

            try:
                cert = validate_pem_pair_paths(
                    cert_path, key_path, context=f"WEB inbound '{self.tag}'")
                if self.frontend == "direct" and self.host \
                        and not certificate_covers_hostname(cert, self.host):
                    raise CoreError(
                        f"WEB inbound '{self.tag}': certificate does not cover '{self.host}'")
            except CertificateError as exc:
                raise CoreError(str(exc)) from exc
            return cert_path, key_path
        if bool(cert_pem) != bool(key_pem):
            raise CoreError(f"WEB inbound '{self.tag}': upload certificate AND private key together")
        if not cert_pem:
            if self.frontend == "direct":
                raise CoreError(
                    f"WEB inbound '{self.tag}': direct HTTPS requires a browser-trusted "
                    "certificate and private key; CDN mode terminates TLS at the CDN"
                )
            return None
        from app.studio.certs import (
            CertificateError, certificate_covers_hostname, validate_pem_pair,
        )

        try:
            cert = validate_pem_pair(cert_pem, key_pem, context=f"WEB inbound '{self.tag}'")
            if self.frontend == "direct" and self.host \
                    and not certificate_covers_hostname(cert, self.host):
                raise CoreError(
                    f"WEB inbound '{self.tag}': certificate does not cover '{self.host}'")
        except CertificateError as exc:
            raise CoreError(str(exc)) from exc
        cert_dir = Path(self.work_dir) / "tls"
        cert_dir.mkdir(parents=True, exist_ok=True, mode=0o750)
        cert_file, key_file = cert_dir / "fullchain.pem", cert_dir / "key.pem"
        for path, text in ((cert_file, str(cert_pem)), (key_file, str(key_pem))):
            tmp = path.with_suffix(path.suffix + ".tmp")
            tmp.write_text(text, encoding="utf-8")
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        return str(cert_file), str(key_file)

    def _cover(self) -> tuple[str, str]:
        cover_dir = str(self.inbound.get("cover_dir") or "").strip()
        cover_upstream = str(self.inbound.get("cover_upstream") or "").strip()
        cover_source = str(self.inbound.get("cover_source") or "").strip().lower()
        if cover_source not in ("", "directory", "upstream"):
            raise CoreError(
                f"WEB inbound '{self.tag}': unknown cover source '{cover_source}'")
        if cover_source == "directory" and (not cover_dir or cover_upstream):
            raise CoreError(
                f"WEB inbound '{self.tag}': directory cover source requires only cover_dir")
        if cover_source == "upstream" and (not cover_upstream or cover_dir):
            raise CoreError(
                f"WEB inbound '{self.tag}': upstream cover source requires only cover_upstream")
        # mtg-proxy 2.6.0 requires exactly one source and deliberately ships
        # no default cover page.  Fail before rendering instead of silently
        # inventing a starter site that would become a protocol fingerprint.
        if bool(cover_dir) == bool(cover_upstream):
            raise CoreError(
                f"WEB inbound '{self.tag}': configure exactly one cover directory "
                "or cover upstream; mtg-proxy provides no default cover site")
        if cover_upstream:
            return "", cover_upstream
        # StaticCover::new requires an existing directory.  Provision only the
        # operator-selected directory; do not invent a default cover site or
        # an index.html.  The directory may be empty until the operator adds
        # their own content, and upstream mode never touches the filesystem.
        path = Path(cover_dir)
        if path.exists() and not path.is_dir():
            raise CoreError(
                f"WEB inbound '{self.tag}': cover directory '{cover_dir}' is not a directory")
        try:
            path.mkdir(parents=True, exist_ok=True, mode=0o750)
        except OSError as exc:
            raise CoreError(
                f"WEB inbound '{self.tag}': cannot provision cover directory "
                f"'{cover_dir}': {exc}") from exc
        if not path.is_dir():
            raise CoreError(
                f"WEB inbound '{self.tag}': cover directory '{cover_dir}' is not usable")
        return cover_dir, ""

    def _ensure_material(self) -> None:
        self._ensure_dir()
        # Provision these before rendering so a failed config check cannot
        # leave a relay with a newly invented identity on its next boot.
        self.token_key_path
        self.api_token
        self._cover()
        if self.frontend == "direct":
            self._certificate_paths()

    # ------------------------------------------------------------------ #
    # TOML rendering
    # ------------------------------------------------------------------ #
    def _primary_bind(self) -> str:
        if self.frontend == "direct":
            return _bind(self.listen, self.public_port)
        return _bind("127.0.0.1", self._port("internal_port"))

    def _web_bind(self) -> str | None:
        if self.frontend == "direct":
            return None
        return _bind(self.listen, self.origin_port)

    def _account_rows(self) -> list[dict[str, Any]]:
        rows = [dict(row) for row in self.accounts if row.get("account_id") != _WEB_PLACEHOLDER]
        if rows:
            return rows
        # mtg-proxy requires at least one syntactically valid secret.  A
        # disabled, random placeholder keeps a newly-created, not-yet-assigned
        # listener startable without creating a usable credential for anyone.
        return [{
            "account_id": _WEB_PLACEHOLDER,
            # Stable and disabled: rendering an empty listener must not
            # change the config on every account update/reload.
            "secret": hashlib.sha256(
                f"zagros-empty:{self.tag}".encode("utf-8")).hexdigest()[:32],
            "enabled": False,
            "placeholder": True,
        }]

    def render_config(self) -> str:
        self._ensure_material()
        host = self.host
        if not host:
            raise CoreError(f"WEB inbound '{self.tag}' requires a public hostname")
        lanes_value = self.inbound.get("lanes")
        lanes = 4 if lanes_value in (None, "") else lanes_value
        try:
            lanes = int(lanes)
        except (TypeError, ValueError) as exc:
            raise CoreError(f"WEB inbound '{self.tag}': lanes must be in 1..8") from exc
        if not 1 <= lanes <= 8:
            raise CoreError(f"WEB inbound '{self.tag}': lanes must be in 1..8")
        lines: list[str] = [
            "# Rendered by Zagros — do not edit.",
            "debug = false",
            f"bind-to = {_toml(self._primary_bind())}",
            f"api-bind-to = {_toml(_bind('127.0.0.1', self._port('api_port')))}",
            f"api-token = {_toml(self.api_token)}",
            f"usage-state-file = {_toml(str(Path(self.work_dir) / 'usage.json'))}",
            "track-client-ips = true",
            "concurrency = 8192",
            'prefer-ip = "prefer-ipv6"',
            "auto-update = false",
            'tolerate-time-skewness = "120s"',
            "",
            "[web]",
            "enabled = true",
            "integrated = true",
            f"host = {_toml(host)}",
            'carrier = "https-lanes"',
            f"lanes = {lanes}",
            f"token-key = {_toml(self.token_key_path)}",
        ]
        base_path = str(self.inbound.get("base_path") or "").strip()
        if base_path:
            lines.append(f"base-path = {_toml(base_path)}")
        cover_dir, cover_upstream = self._cover()
        if cover_dir:
            lines.append(f"cover-dir = {_toml(cover_dir)}")
        else:
            lines.append(f"cover-upstream = {_toml(cover_upstream)}")
        if self.frontend == "direct":
            cert = self._certificate_paths()
            if not cert:
                raise CoreError(f"WEB inbound '{self.tag}': direct mode requires TLS material")
            lines.extend([
                f"tls-cert = {_toml(cert[0])}",
                f"tls-key = {_toml(cert[1])}",
            ])
        else:
            lines.extend([
                f"bind-to = {_toml(self._web_bind() or '')}",
                'client-ip = "x-forwarded-for"',
            ])
            cdn = str(self.inbound.get("cdn") or "none").lower()
            if cdn in ("cloudflare", "arvancloud"):
                lines.append(f"cdn = {_toml(cdn)}")
            trusted = _string_list(self.inbound.get("trusted_proxies"))
            trusted_urls = _string_list(self.inbound.get("trusted_proxy_urls"))
            if trusted:
                lines.append(f"trusted-proxies = {_toml_array(trusted)}")
            if trusted_urls:
                lines.append(f"trusted-proxy-urls = {_toml_array(trusted_urls)}")
            client_header = str(self.inbound.get("client_ip_header") or "").strip()
            if client_header:
                lines.append(f"client-ip-header = {_toml(client_header)}")
        for key, toml_key in (("max_sessions", "max-sessions"), ("max_streams", "max-streams")):
            value = self.inbound.get(key)
            if value not in (None, ""):
                lines.append(f"{toml_key} = {int(value)}")

        rows = self._account_rows()
        tagged = [row for row in rows if str(row.get("ad_tag") or "").strip()]
        if tagged:
            lines.extend(["", "[secret-ad-tags]"])
            for row in tagged:
                lines.append(f"{_toml(str(row['account_id']))} = {_toml(str(row['ad_tag']).lower())}")
        for row in rows:
            account_id = str(row["account_id"])
            lines.extend(["", f"[secret-limits.{_toml(account_id)}]"])
            disabled = bool(row.get("placeholder") or not row.get("enabled", True))
            lines.append(f"disabled = {_toml(disabled)}")
            expires = _rfc3339(row.get("expire_at") or row.get("expires"))
            if expires:
                lines.append(f"expires = {_toml(expires)}")
            upload = _rate_bytes(row.get("upload_limit_mbps"))
            download = _rate_bytes(row.get("download_limit_mbps"))
            if upload:
                lines.append(f"speed-up = {_toml(upload)}")
            if download:
                lines.append(f"speed-down = {_toml(download)}")
            ip_limit = int(row.get("ip_limit") or 0)
            if ip_limit > 0:
                lines.append(f"ip-limit = {ip_limit}")
            # Native connection limits are a fallback for WEB clients that do
            # not expose a stable device id.  They are deliberately labelled
            # as connection limits in the driver/device metadata, not as a
            # device fingerprint.
            max_connections = int(row.get("max_connections") or row.get("device_limit") or 0)
            if max_connections > 0:
                lines.append(f"max-connections = {max_connections}")
            client_conns = int(row.get("client_conns") or 0)
            if client_conns > 0:
                lines.append(f"client-conns = {client_conns}")
            # An explicitly supplied native quota is supported for advanced
            # users.  The normal Zagros data_limit_bytes remains in the shared
            # SQL quota store: a second independent mtg quota would disagree
            # after a reset or when the user has several cores.
            quota = row.get("quota_bytes", row.get("quota"))
            if quota not in (None, "", 0, "0"):
                lines.append(f"quota = {_toml(str(int(quota)))}")
            quota_reset = str(row.get("quota_reset") or "").lower()
            if quota_reset in ("daily", "weekly", "monthly"):
                lines.append(f"quota-reset = {_toml(quota_reset)}")
        lines.extend(["", "[secrets]"])
        for row in rows:
            raw = raw_secret_key(row.get("secret"))
            lines.append(f"{_toml(str(row['account_id']))} = {_toml(ee_secret(raw, host))}")
        return "\n".join(lines) + "\n"

    def write_config(self) -> str:
        self._ensure_dir()
        text = self.render_config()
        path = Path(self.config_path)
        tmp = path.with_suffix(".toml.tmp")
        tmp.write_text(text, encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        return self.config_path

    # ------------------------------------------------------------------ #
    # validation and process lifecycle
    # ------------------------------------------------------------------ #
    def binary(self) -> str:
        configured = str(
            self.settings.get("mtg_binary")
            or self.settings.get("executable_path")
            or ""
        ).strip()
        if configured:
            if not os.path.isfile(configured) or not os.access(configured, os.X_OK):
                raise CoreError(f"mtg-proxy executable is not available: {configured}")
            return configured

        candidates = []
        if getattr(sys, "frozen", False):
            # PyInstaller's onedir bundle keeps the panel at BIN_DIR/zagros.
            # The release workflow places mtg-proxy beside it, so native
            # install and transactional updates need no PATH or /usr/local
            # mutation (and rollback restores the same bundle atomically).
            candidates.append(str(
                Path(sys.executable).resolve().parent / "mtg-proxy"))
        discovered = shutil.which("mtg-proxy")
        if discovered:
            candidates.append(discovered)
        candidates.append("/usr/local/bin/mtg-proxy")
        for candidate in dict.fromkeys(candidates):
            if not os.path.isfile(candidate):
                continue
            if not os.access(candidate, os.X_OK):
                raise CoreError(f"mtg-proxy executable is not available: {candidate}")
            return candidate
        raise CoreError(
            "mtg-proxy 2.6.0 is not installed; set mtg_binary or install the core binary"
        )

    @staticmethod
    def _process_env() -> dict[str, str]:
        """Keep PyInstaller's private libraries out of external processes."""
        env = os.environ.copy()
        if getattr(sys, "frozen", False):
            # PyInstaller prepends its _internal directory to LD_LIBRARY_PATH
            # and preserves the caller's value in LD_LIBRARY_PATH_ORIG.  mtg-proxy
            # is a separate ELF binary and must use the host's libc/libgcc/libm,
            # not whichever shared objects happen to be in the Python bundle.
            original = env.pop("LD_LIBRARY_PATH_ORIG", None)
            if original is None:
                env.pop("LD_LIBRARY_PATH", None)
            else:
                env["LD_LIBRARY_PATH"] = original
        return env

    def check(self) -> None:
        self.write_config()
        binary = self.binary()
        try:
            proc = subprocess.run(
                # run --check does not construct the integrated WEB Origin.
                # web-relay --check additionally validates StaticCover,
                # UpstreamCover, the signing key, and optional TLS material.
                [binary, "web-relay", self.config_path, "--check"],
                capture_output=True, text=True, timeout=45,
                env=self._process_env(),
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise CoreError(f"mtg-proxy configuration check failed: {exc}") from exc
        if proc.returncode:
            detail = (proc.stderr or proc.stdout or "unknown validation error").strip()
            raise CoreError(f"mtg-proxy configuration check failed: {detail[-4000:]}")

    def _read_pid(self) -> int | None:
        try:
            return int(Path(self.pid_path).read_text(encoding="ascii").strip())
        except (OSError, ValueError):
            return None

    def _pid_matches(self, pid: int) -> bool:
        try:
            cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().decode(errors="replace")
        except OSError:
            return False
        return self.config_path in cmdline and "mtg-proxy" in cmdline

    def is_running(self) -> bool:
        if self._proc is not None and self._proc.is_running:
            return True
        pid = self._read_pid()
        return bool(pid and self._pid_matches(pid))

    def start(self) -> None:
        if self.is_running():
            if self._proc is not None:
                return
            # A new panel process can adopt a relay left by the previous
            # process.  Do not return early with stale accounts/config.  Run
            # the startup validator before asking the live process to reload:
            # mtg's hot-reload path can otherwise acknowledge a config that
            # its startup validator would reject.  A validation failure is
            # deliberately outside the reload fallback, so the known-good
            # adopted process is left running and the error is surfaced.
            self.check()
            try:
                self.reload()
                return
            except CoreError:
                # The document passed startup validation but the live reload
                # failed (for example a structural listener change).  Replace
                # the adopted process rather than leaving stale desired state.
                self.stop()
        self.check()
        try:
            binary = self.binary()
            self._proc = ManagedProcess(
                [binary, "run", self.config_path],
                cwd=self.work_dir,
                env=self._process_env(),
            )
            self._proc.start()
        except CoreError:
            raise
        except Exception as exc:
            raise CoreError(f"could not start mtg-proxy for '{self.tag}': {exc}") from exc
        Path(self.pid_path).write_text(str(self._proc.pid), encoding="ascii")
        deadline = time.monotonic() + 12
        last_error = "management API did not become ready"
        while time.monotonic() < deadline:
            if not self._proc.is_running:
                detail = "; ".join(self._proc.logs(20))
                raise CoreError(f"mtg-proxy exited during startup for '{self.tag}': {detail}")
            try:
                self.api_get("/healthz")
                return
            except CoreError as exc:
                last_error = str(exc)
                time.sleep(0.2)
        self.stop()
        raise CoreError(f"mtg-proxy did not become ready for '{self.tag}': {last_error}")

    def stop(self) -> None:
        if self._proc is not None:
            self._proc.stop()
            self._proc = None
        else:
            pid = self._read_pid()
            if pid and self._pid_matches(pid):
                try:
                    os.kill(pid, signal.SIGTERM)
                    for _ in range(50):
                        if not Path(f"/proc/{pid}").exists():
                            break
                        time.sleep(0.1)
                    else:
                        os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
        try:
            Path(self.pid_path).unlink()
        except OSError:
            pass

    def restart(self) -> None:
        self.stop()
        self.start()

    def _api_request(self, method: str, path: str, payload: dict | None = None) -> dict[str, Any]:
        url = f"http://127.0.0.1:{self._port('api_port')}{path}"
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            url, data=data, method=method,
            headers={
                "Authorization": f"Bearer {self.api_token}",
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=8) as response:
                raw = response.read()
                return json.loads(raw.decode("utf-8")) if raw else {}
        except (OSError, ValueError, urllib.error.URLError) as exc:
            raise CoreError(f"mtg-proxy API {method} {path} failed: {exc}") from exc

    def api_get(self, path: str) -> dict[str, Any]:
        return self._api_request("GET", path)

    def api_post(self, path: str, payload: dict | None = None) -> dict[str, Any]:
        return self._api_request("POST", path, payload or {})

    def reload(self) -> None:
        if not self.is_running():
            raise CoreError(f"mtg-proxy for '{self.tag}' is not running")
        self.api_post("/reload")

    def accounting(self) -> dict[str, Any]:
        return self.api_get("/accounting")

    def persisted_accounting(self) -> dict[str, Any]:
        """Read the directional counters persisted by mtg-proxy.

        ``/accounting`` is available only while the process is alive.  The
        usage-state file contains the same cumulative byte counters (and is
        flushed on shutdown), so an offline listener can still contribute a
        stable cursor to Zagros's aggregate instead of looking like zero
        traffic.  Connection gauges and IPs are intentionally not reconstructed
        from this file.
        """
        try:
            value = json.loads((Path(self.work_dir) / "usage.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {"accounts": []}
        if not isinstance(value, dict):
            return {"accounts": []}
        def counter(record: dict[str, Any], key: str) -> int:
            try:
                return max(0, int(record.get(key) or 0))
            except (TypeError, ValueError, OverflowError):
                return 0

        rows: list[dict[str, Any]] = []
        for name, record in value.items():
            if name == "__global__" or not isinstance(record, dict):
                continue
            row: dict[str, Any] = {
                "name": str(name),
                "bytes_in": counter(record, "bytes_in"),
                "bytes_out": counter(record, "bytes_out"),
                # This is deliberately not a live gauge: an offline process
                # cannot reconstruct current connections or client IPs.
                "active_connections": 0,
            }
            last_seen = record.get("last_seen_unix")
            if last_seen:
                try:
                    row["last_seen"] = datetime.fromtimestamp(
                        int(last_seen), tz=timezone.utc).isoformat()
                except (TypeError, ValueError, OverflowError, OSError):
                    pass
            rows.append(row)
        return {"accounts": rows}

    def stats(self) -> dict[str, Any]:
        return self.api_get("/stats")

    def logs(self, tail: int = 200) -> list[str]:
        lines = self._proc.logs(tail) if self._proc is not None else []
        try:
            file_lines = Path(self.log_path).read_text(encoding="utf-8", errors="replace").splitlines()
            lines = file_lines[-tail:] + lines
        except OSError:
            pass
        return lines[-tail:]

    def version(self) -> str | None:
        try:
            proc = subprocess.run(
                [self.binary(), "--version"], capture_output=True, text=True, timeout=10,
                env=self._process_env(),
            )
            return (proc.stdout or proc.stderr).strip().splitlines()[0] if (proc.stdout or proc.stderr).strip() else None
        except (OSError, subprocess.TimeoutExpired, IndexError):
            return None

    def metrics(self) -> CoreMetrics:
        return self._proc.metrics() if self._proc is not None else CoreMetrics()
