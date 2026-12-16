from functools import lru_cache
from typing import TYPE_CHECKING


from app import xray
from app.models.user import UserResponse
from app.utils.concurrency import threaded_function
from xray_api import XRay as XRayAPI
from xray_api.types.account import Account, XTLSFlows

if TYPE_CHECKING:
    from app.db import User as DBUser


@lru_cache(maxsize=None)
def get_tls():
    from app.db import GetDB, get_tls_certificate
    with GetDB() as db:
        tls = get_tls_certificate(db)
        return {
            "key": tls.key,
            "certificate": tls.certificate
        }


@threaded_function
def _add_user_to_inbound(api: XRayAPI, inbound_tag: str, account: Account):
    try:
        api.add_inbound_user(tag=inbound_tag, user=account, timeout=30)
    except (xray.exc.EmailExistsError, xray.exc.ConnectionError):
        pass


@threaded_function
def _remove_user_from_inbound(api: XRayAPI, inbound_tag: str, email: str):
    try:
        api.remove_inbound_user(tag=inbound_tag, email=email, timeout=30)
    except (xray.exc.EmailNotFoundError, xray.exc.ConnectionError):
        pass


@threaded_function
def _alter_inbound_user(api: XRayAPI, inbound_tag: str, account: Account):
    try:
        api.remove_inbound_user(tag=inbound_tag, email=account.email, timeout=30)
    except (xray.exc.EmailNotFoundError, xray.exc.ConnectionError):
        pass
    try:
        api.add_inbound_user(tag=inbound_tag, user=account, timeout=30)
    except (xray.exc.EmailExistsError, xray.exc.ConnectionError):
        pass


def _flow_allowed_for(account: Account, inbound: dict) -> bool:
    """XTLS Vision flow policy, mirroring the xray binary's runtime rules.

    * Vision runs over raw TCP/mKCP + TLS/REALITY only (XTLS: "XTLS only
      supports TLS and REALITY directly for now"), OR
      when the VLESS-native encryption layer is enabled (`decryption` on the
      inbound is something other than ``none``) on any transport but xdrive
      — the encryption handshake wraps the connection in CommonConn, which
      the runtime accepts on any transport.
    * Trojan flow is a REMOVED feature in xray 26.x — the binary rejects a
      trojan user with `flow` ("Flow for Trojan"), so it is always stripped.
    """
    protocol = getattr(account, "protocol", None)
    # Account models don't carry `protocol`; the inbound's protocol is the
    # authoritative gate (and the binary only defines flow for VLESS).
    if str(inbound.get("protocol") or "") == "trojan":
        return False
    if not getattr(account, "flow", None):
        return False
    network = inbound.get("network", "tcp")
    if network == "xdrive":
        return False
    tls_level = inbound.get("tls")
    if (network in ("tcp", "kcp", "raw") and tls_level in ("tls", "reality")
            and inbound.get("header_type") != "http"):
        return True
    return str(inbound.get("decryption") or "none") not in ("", "none")


def _sanitize_account_flow(account: Account, inbound: dict) -> None:
    """Strip the account's flow when the inbound cannot carry it."""
    if getattr(account, "flow", None) and not _flow_allowed_for(account, inbound):
        account.flow = XTLSFlows.NONE


def add_user(dbuser: "DBUser"):
    user = UserResponse.model_validate(dbuser)
    email = f"{dbuser.id}.{dbuser.username}"

    for proxy_type, inbound_tags in user.inbounds.items():
        for inbound_tag in inbound_tags:
            inbound = xray.config.inbounds_by_tag.get(inbound_tag, {})

            try:
                proxy_settings = user.proxies[proxy_type].dict(no_obj=True)
            except KeyError:
                pass
            account = proxy_type.account_model(email=email, **proxy_settings)

            _sanitize_account_flow(account, inbound)

            _add_user_to_inbound(xray.api, inbound_tag, account)  # main core


def remove_user(dbuser: "DBUser"):
    email = f"{dbuser.id}.{dbuser.username}"

    for inbound_tag in xray.config.inbounds_by_tag:
        _remove_user_from_inbound(xray.api, inbound_tag, email)


def update_user(dbuser: "DBUser"):
    user = UserResponse.model_validate(dbuser)
    email = f"{dbuser.id}.{dbuser.username}"

    active_inbounds = []
    for proxy_type, inbound_tags in user.inbounds.items():
        for inbound_tag in inbound_tags:
            active_inbounds.append(inbound_tag)
            inbound = xray.config.inbounds_by_tag.get(inbound_tag, {})

            try:
                proxy_settings = user.proxies[proxy_type].dict(no_obj=True)
            except KeyError:
                pass
            account = proxy_type.account_model(email=email, **proxy_settings)

            _sanitize_account_flow(account, inbound)

            _alter_inbound_user(xray.api, inbound_tag, account)  # main core

    for inbound_tag in xray.config.inbounds_by_tag:
        if inbound_tag in active_inbounds:
            continue
        # remove disabled inbounds
        _remove_user_from_inbound(xray.api, inbound_tag, email)


__all__ = [
    "add_user",
    "remove_user",
]
