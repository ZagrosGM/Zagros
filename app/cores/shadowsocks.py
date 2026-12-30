"""Shadowsocks capability matrices, kept separate by engine and direction.

A cipher accepted by one Shadowsocks construct is not necessarily accepted by
another.  In particular, sing-box has distinct single-user/native, multi-user
account, and outbound implementations, while Xray's panel account bridge is
narrower than its outbound implementation.  These are configuration-level
contracts; the real binaries remain the final validation gate.

The lists below were checked against the bundled Xray and sing-box binaries.
Do not use an outbound list to authorize an inbound/account method.
"""
from __future__ import annotations

import base64
import hashlib
import secrets
from typing import Any


# SIP022 key sizes.  These are bytes after base64 decoding, not the length of
# the encoded string.  Keep the two AES methods separate from 2022-ChaCha:
# Xray and sing-box both reject 2022-ChaCha in their multi-user user lists.
SS2022_PSK_BYTES = {
    "2022-blake3-aes-128-gcm": 16,
    "2022-blake3-aes-256-gcm": 32,
    "2022-blake3-chacha20-poly1305": 32,
}
SS2022_AES_METHODS = frozenset({
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
})

# Xray chooses its single-user SS-2022 handler whenever the JSON user list is
# empty.  That handler does not implement proxy.UserManager, so a panel-created
# multi-user listener needs one internal, random account to keep gRPC user
# management available before the first real user is added.  The account is
# never delivered to a subscriber and remains in the native document across
# restarts.  It is deliberately random, not derived from the iPSK: every
# subscriber knows the iPSK and must not be able to impersonate this account.
SS2022_BOOTSTRAP_EMAIL = "__zagros_ss2022_bootstrap__"


def is_ss2022_method(method: Any) -> bool:
    return str(method or "").strip().lower() in SS2022_PSK_BYTES


def ss2022_key_size(method: Any) -> int | None:
    return SS2022_PSK_BYTES.get(str(method or "").strip().lower())


def _decoded_base64(value: str) -> bytes | None:
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        return None


def normalize_ss2022_user_key(secret: Any, method: Any) -> str:
    """Return the per-user uPSK for *method* without changing the stored secret.

    A correctly sized base64 key is already a uPSK and is retained.  Legacy
    panel passwords are free-form strings, so deterministically expand them
    with SHA-256 (the same rule used by the sing-box delivery path).  This is
    deliberately a pure function: restart, gRPC add/update, subscriptions and
    sealed client configs must all derive the same key.
    """
    size = ss2022_key_size(method)
    text = str(secret or "")
    if not size:
        return text
    if not text:
        raise ValueError("Shadowsocks-2022 user key material is empty")
    decoded = _decoded_base64(text)
    if decoded is not None and len(decoded) == size:
        return base64.b64encode(decoded).decode("ascii")
    digest = hashlib.sha256(text.encode("utf-8")).digest()
    return base64.b64encode(digest[:size]).decode("ascii")


def validate_ss2022_server_key(value: Any, method: Any) -> str:
    """Validate an iPSK using Xray's base64-or-raw, exact-length rule."""
    size = ss2022_key_size(method)
    text = str(value or "").strip()
    if not size or not text:
        raise ValueError(f"Shadowsocks-2022 method '{method}' requires an iPSK")
    decoded = _decoded_base64(text)
    raw = decoded if decoded is not None else text.encode("utf-8")
    if len(raw) != size:
        raise ValueError(
            f"Shadowsocks-2022 method '{method}' requires a {size}-byte iPSK"
        )
    return text


def ss2022_delivery_password(
    method: Any, server_key: Any, user_secret: Any, *, multi_user: bool = True
) -> str:
    """Build the client-side SIP022 key, or the single-user server key."""
    ipsk = validate_ss2022_server_key(server_key, method)
    if not multi_user:
        return ipsk
    return f"{ipsk}:{normalize_ss2022_user_key(user_secret, method)}"


def _inbound_value(inbound: dict[str, Any], key: str) -> Any:
    nested = inbound.get("settings")
    if isinstance(nested, dict) and key in nested:
        return nested.get(key)
    return inbound.get(key)


def ss2022_user_client(
    client: dict[str, Any], method: Any, server_key: Any = None
) -> dict[str, Any]:
    """Convert a stored user row to Xray's SS-2022 multi-user JSON shape."""
    method = str(method or "").strip().lower()
    if not is_ss2022_method(method):
        return dict(client)
    if method not in SS2022_AES_METHODS:
        raise ValueError(
            f"Shadowsocks-2022 multi-user method '{method}' supports AES only"
        )
    if server_key is not None:
        validate_ss2022_server_key(server_key, method)
    result = dict(client)
    secret = result.get("password") or result.get("key")
    result["method"] = ""
    result["password"] = normalize_ss2022_user_key(secret, method)
    result.pop("key", None)
    result.pop("ipsk", None)
    return result


def ss2022_bootstrap_client(method: Any) -> dict[str, str]:
    """Create the internal account that keeps an explicit SS-2022 user list
    in Xray's multi-user handler.  The caller persists the returned row; do
    not call this on every render/restart."""
    size = ss2022_key_size(method)
    if not size:
        raise ValueError(f"Shadowsocks-2022 method '{method}' has no key size")
    return {
        "email": SS2022_BOOTSTRAP_EMAIL,
        "method": "",
        "password": base64.b64encode(secrets.token_bytes(size)).decode("ascii"),
    }


def ensure_ss2022_multi_user(inbound: dict[str, Any]) -> bool:
    """Normalize an explicit SS-2022 user list and bootstrap it if empty.

    Returns whether the inbound explicitly requested a user list.  With no
    ``clients``/``users`` key the inbound is native single-user SS-2022 and is
    deliberately left alone.  If only ``users`` is present, copy it to
    ``clients`` because Xray gives ``clients`` precedence and Zagros's restart
    injector uses that list for live account updates.
    """
    settings = inbound.get("settings")
    if not isinstance(settings, dict):
        return False
    method = str(settings.get("method") or inbound.get("method") or "").strip().lower()
    if not is_ss2022_method(method):
        return False
    has_clients = "clients" in settings
    has_users = "users" in settings
    if not has_clients and not has_users:
        return False

    clients = settings.get("clients")
    users = settings.get("users")
    if clients is not None and not isinstance(clients, list):
        raise ValueError("Shadowsocks-2022 clients must be a list")
    if users is not None and not isinstance(users, list):
        raise ValueError("Shadowsocks-2022 users must be a list")
    clients = list(clients or [])
    # If clients is empty but users contains native rows, preserve those rows
    # instead of replacing them with a bootstrap account.
    if not clients and users:
        clients = list(users)
    if not clients:
        clients.append(ss2022_bootstrap_client(method))
    settings["clients"] = clients
    return True


def ss2022_inbound_credentials(
    inbound: dict[str, Any], account_settings: dict[str, Any], *,
    default_multi_user: bool = False,
) -> tuple[str, str]:
    """Return ``(method, client_password)`` for one listener/account pair.

    Classic users keep their own password.  For an SS-2022 listener the
    listener's iPSK and the account's deterministic uPSK are combined using
    SIP022's colon-separated client key.  Native single-user SS-2022 inbounds
    use just their iPSK; panel multi-user listeners carry an explicit marker
    in the catalog so an empty initial ``clients`` list is not mistaken for a
    single-user listener.
    """
    account_method = str(account_settings.get("method") or "").strip().lower()
    listener_method = str(_inbound_value(inbound, "method") or "").strip().lower()
    if is_ss2022_method(listener_method) or is_ss2022_method(account_method):
        method = listener_method or account_method
    else:
        # Classic multi-user listeners authorize each user's own cipher;
        # the listener-level method is only a fallback for old rows.
        method = account_method or listener_method
    if not is_ss2022_method(method) and is_ss2022_method(account_method) and listener_method:
        # A user may be granted both classic and 2022 listeners.  The
        # listener owns the cipher; never send a 2022 method to a classic
        # listener merely because that was the account's default.
        method = listener_method
    if not is_ss2022_method(method):
        return method or account_method, str(account_settings.get("password") or "")

    server_key = (
        _inbound_value(inbound, "password")
        or _inbound_value(inbound, "key")
        or _inbound_value(inbound, "ipsk")
    )
    if not server_key:
        raise ValueError(
            f"Shadowsocks-2022 inbound has no server iPSK for method '{method}'"
        )
    marker = inbound.get("ss2022_multi_user")
    if marker is None:
        nested = inbound.get("settings")
        if isinstance(nested, dict) and ("clients" in nested or "users" in nested):
            # Xray gives clients precedence, including an explicitly empty
            # list.  Only actual rows select the multi-user client form when
            # no catalog marker is available.
            rows = nested.get("clients") if "clients" in nested else nested.get("users")
            multi_user = bool(rows)
        elif "clients" in inbound or "users" in inbound:
            rows = inbound.get("clients") if "clients" in inbound else inbound.get("users")
            multi_user = bool(rows)
        else:
            multi_user = default_multi_user
    elif isinstance(marker, str):
        multi_user = marker.strip().lower() in ("1", "true", "yes", "on")
    else:
        multi_user = bool(marker)
    password = ss2022_delivery_password(
        method, server_key, account_settings.get("password"), multi_user=multi_user
    )
    return method, password


# Xray's classic protobuf/account surface plus the two AES methods supported
# by its SS-2022 multi-user listener.  The per-user account message is a
# different protobuf (key, not password/cipher_type), handled by the account
# adapter rather than by pretending these are classic cipher enum values.
XRAY_SS_ACCOUNT_METHODS = frozenset({
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    *SS2022_AES_METHODS,
})

# sing-box's multi-user account/listener path (``users`` present).  CFB,
# ``none``, the legacy chacha20-poly1305 spelling, and 2022-ChaCha are not
# accepted by this construct even when another sing-box mode accepts them.
SINGBOX_SS_ACCOUNT_METHODS = frozenset({
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
})

# A native sing-box inbound without a users list has a wider binary surface.
# This is for raw/native documents, not the panel's multi-user account bridge.
SINGBOX_SS_NATIVE_INBOUND_METHODS = frozenset({
    *SINGBOX_SS_ACCOUNT_METHODS,
    "2022-blake3-chacha20-poly1305",
    "none",
})

# Flat Xray Shadowsocks outbound settings.  chacha20-poly1305 is a real Xray
# alias for chacha20-ietf-poly1305; it is normalized by the helper below rather
# than presented as a second cipher choice in the dashboard.
XRAY_SS_OUTBOUND_METHODS = frozenset({
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
})
XRAY_SS_OUTBOUND_ALIASES = {
    "chacha20-poly1305": "chacha20-ietf-poly1305",
}

# sing-box outbound settings are intentionally broader than its account
# inbound.  chacha20-poly1305 is the one probed method this engine rejects.
SINGBOX_SS_OUTBOUND_METHODS = frozenset({
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "aes-128-cfb",
    "aes-256-cfb",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "none",
})

SS_OUTBOUND_METHODS_BY_CORE = {
    "xray": XRAY_SS_OUTBOUND_METHODS,
    "sing-box": SINGBOX_SS_OUTBOUND_METHODS,
}
# Stable presentation order for schema consumers; sets remain the authority
# for validation.
SS_OUTBOUND_METHOD_ORDER = (
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
    "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "aes-128-cfb", "aes-256-cfb",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305", "none",
)
SS_ACCOUNT_METHODS_BY_CORE = {
    "xray": XRAY_SS_ACCOUNT_METHODS,
    "sing-box": SINGBOX_SS_ACCOUNT_METHODS,
}
SS_ACCOUNT_METHOD_ORDER = (
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
    "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305", "none",
)


def normalize_ss_outbound_method(core: str, method: Any) -> str:
    """Return the native spelling for an outbound method, if it has one.

    Xray accepts the legacy ``chacha20-poly1305`` alias.  sing-box does not,
    so this function deliberately does not canonicalize that spelling for
    sing-box: accepting it there would hide an engine error until deployment.
    """
    value = str(method or "").strip().lower()
    if core == "xray":
        return XRAY_SS_OUTBOUND_ALIASES.get(value, value)
    return value


def ss_outbound_methods(core: str | None = None) -> frozenset[str]:
    """Methods accepted by a core's outbound renderer.

    With no core, return the union for legacy rows whose automatic execution
    core has not yet been selected.  Explicit rows are validated by the model
    and by each driver.
    """
    if core is None or not str(core).strip():
        return frozenset().union(*SS_OUTBOUND_METHODS_BY_CORE.values())
    return SS_OUTBOUND_METHODS_BY_CORE.get(str(core).strip().lower(), frozenset())


def valid_ss_outbound_method(core: str | None, method: Any) -> bool:
    """Whether *method* can be rendered by the selected outbound engine."""
    normalized_core = str(core or "").strip().lower()
    normalized = normalize_ss_outbound_method(normalized_core, method)
    if normalized_core:
        return normalized in ss_outbound_methods(normalized_core)
    # An unpinned legacy row may be auto-selected later.  Accept only methods
    # understood by at least one native engine; arbitrary strings stay closed.
    return any(
        normalize_ss_outbound_method(candidate, method) in methods
        for candidate, methods in SS_OUTBOUND_METHODS_BY_CORE.items()
    )
