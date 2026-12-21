import asyncio
from datetime import datetime
from typing import List, Optional, Union

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from sqlalchemy.exc import IntegrityError

from app import logger, xray
from app.admin_permissions import fastapi_dep


def _restrict_inbounds(model, admin):
    """f-panel-5: a restricted admin only grants inbounds they may see.

    Applied to BOTH the legacy ``inbounds`` selection and the multi-core
    ``core_access`` grants (same tag namespace). A selection that collapses
    to nothing is rejected loudly — direct API callers must not silently
    receive fewer inbounds than they asked for.
    """
    from app import admin_permissions as _ap
    allowed = None if admin.is_sudo else _ap.allowed_inbounds(admin.permissions)
    if allowed is None:
        return
    inb = getattr(model, "inbounds", None) or {}
    if inb:
        filtered = {p: [tg for tg in (tags or []) if tg in allowed]
                    for p, tags in inb.items()}
        filtered = {p: t for p, t in filtered.items() if t}
        asked = sum(len(v or []) for v in inb.values())
        kept = sum(len(v) for v in filtered.values())
        if asked > kept:
            raise HTTPException(
                422, "Selected inbounds are not permitted for your account")
        model.inbounds = filtered
    ca = getattr(model, "core_access", None)
    if ca:
        filtered = {c: [tg for tg in (tags or []) if tg in allowed]
                    for c, tags in ca.items()}
        asked = sum(len(v or []) for v in ca.values())
        kept = sum(len(v) for v in filtered.values())
        if asked > kept:
            # Issue #11: a core_access tag outside the admin's permission was
            # silently dropped (200, user ends up WITHOUT the access the
            # caller believes it granted). Mirror the Xray inbounds contract:
            # refuse the request instead of silently shrinking the grant.
            raise HTTPException(
                422, "Selected inbounds are not permitted for your account")
        model.core_access = {c: t for c, t in filtered.items() if t}
from app.db import Session, crud, get_db
from app.dependencies import get_expired_users_list, get_validated_user, validate_dates
from app.models.admin import Admin
from app.models.proxy import ProxySettings, ProxyTypes
from app.models.user import (
    UserCreate,
    UserModify,
    UserResponse,
    UsersResponse,
    UserStatus,
    UsersUsagesResponse,
    UserUsagesResponse,
)
from app.utils import report, responses

router = APIRouter(tags=["User"], prefix="/api", responses={401: responses._401})


def _platform_runtime(request: Request):
    return getattr(request.app.state, "zagros", None)


def _ensure_xray_bandwidth_identity(
    dbuser, *, platform_user_id: int | None = None,
) -> None:
    """Refresh Xray routing only for a missing canonical limited identity.

    Every user present at Xray start already has an outbound SO_MARK route, so
    ordinary 0 -> N -> M -> 0 updates never restart the core.  The sole gap is
    a newly created limited Xray user added through the runtime API after that
    start; it receives one bounded refresh before the request is accepted.
    """
    limited = (int(getattr(dbuser, "download_limit_mbps", 0) or 0) > 0
               or int(getattr(dbuser, "upload_limit_mbps", 0) or 0) > 0)
    if not limited or not (getattr(dbuser, "proxies", None) or []):
        return
    identity_id = int(platform_user_id if platform_user_id is not None else dbuser.id)
    loaded = getattr(xray.core, "bandwidth_user_ids", set())
    if bool(getattr(xray.core, "started", False)) and identity_id in loaded:
        return
    try:
        xray.core.restart(xray.config.include_db_users())
    except Exception as exc:  # noqa: BLE001 — admission must fail closed
        raise HTTPException(
            status_code=503,
            detail=f"Xray bandwidth identity refresh failed: {exc}",
        ) from exc
    if (not bool(getattr(xray.core, "started", False))
            or identity_id not in getattr(xray.core, "bandwidth_user_ids", set())):
        raise HTTPException(
            status_code=503,
            detail=("Xray bandwidth identity refresh completed without the "
                    "canonical per-user mark"),
        )


def _bridge_sync(request: Request, dbuser, grants) -> int | None:
    """Converge the platform projection + per-core accounts for a legacy user.

    The platform runtime is optional (tests/minimal installs); when no grants
    were requested we degrade to a no-op quietly — but when the admin DID ask
    for multi-core access and the runtime is down, failing loudly (503) is the
    only honest answer: never pretend accounts exist.
    """
    runtime = _platform_runtime(request)
    if runtime is None:
        if grants is not None:
            raise HTTPException(status_code=503,
                                detail="Zagros platform runtime is not initialized; core access cannot be provisioned")
        return None
    from app.platform import provisioning

    try:
        # An explicitly-present core_access mapping is FULL-STATE (the
        # dashboard always sends the complete desired selection): cores the
        # admin un-selected must actually lose their accounts. A mapping
        # that is absent (None) stays keep-everything PATCH (status/limit
        # paths and Marzban-style bots never send the key).
        platform_id = asyncio.run(provisioning.sync_user(
            runtime, dbuser, grants,
            revoke_missing=grants is not None))
        runtime.bandwidth.reconcile()
        return platform_id
    except provisioning.GrantError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail=f"bandwidth limiter could not apply user state: {exc}",
        ) from exc


def _selection_differs_from_template(modify, template, dbuser) -> bool:
    """Issue #14: does an explicit access selection in this modify differ from
    the linked template's selection? ``{protocol: []}`` means "every inbound
    of the protocol" on both sides, so it is expanded before comparing."""
    fields = getattr(modify, "model_fields_set", None) or set()
    template_inbounds = getattr(template, "inbounds_json", None)
    if template_inbounds is None:
        template_inbounds = {}
    if not isinstance(template_inbounds, dict):
        template_inbounds = {}

    def _effective_inbounds(value) -> dict[str, set[str]]:
        out: dict[str, set[str]] = {}
        for proto, tags in (value or {}).items():
            key = proto.value.lower() if hasattr(proto, "value") else str(proto).lower()
            tags = [str(t) for t in (tags or [])]
            if tags:
                out[key] = set(tags)
            else:
                try:
                    out[key] = {i["tag"] for i in
                                xray.config.inbounds_by_protocol.get(proto, [])}
                except Exception:  # noqa: BLE001 — unknown protocol: empty
                    out[key] = set()
        return out

    if "inbounds" in fields:
        sent = _effective_inbounds(modify.inbounds or {})
        linked = _effective_inbounds(template_inbounds)
        if sent != linked:
            return True
    if "core_access" in fields:
        sent_ca = {c: sorted(t or []) for c, t in (modify.core_access or {}).items() if t}
        linked_ca = {c: sorted(t or []) for c, t in
                     (getattr(template, "core_access", None) or {}).items() if t}
        if sent_ca != linked_ca:
            return True
    return False


def _default_api_grants(request: Request) -> dict | None:
    """Panel-wide default ``core_access`` for a create request without one."""
    runtime = _platform_runtime(request)
    if runtime is None:
        return None
    from app.platform import api_defaults

    try:
        return asyncio.run(api_defaults.default_core_access(runtime))
    except Exception as exc:  # noqa: BLE001 — defaults are best-effort
        logger.warning("default core_access could not be resolved: %s", exc)
        return None


def _bridge_grants(request: Request, username: str) -> dict | None:
    runtime = _platform_runtime(request)
    if runtime is None:
        return None
    from app.platform import provisioning

    return asyncio.run(provisioning.grants_of(runtime, username))


def _sync_nodes_after_user_change(request: Request) -> None:
    """A user was added, edited or removed — the nodes must hear about it.

    Without this a node keeps serving yesterday's accounts, so a freshly
    created user's config (which points at the node) simply does not connect
    while every older user keeps working. Runs after the response: the
    dashboard must not wait on node traffic.
    """
    runtime = _platform_runtime(request)
    if runtime is None:
        return
    from app.nodes.service import fanout_accounts

    try:
        asyncio.run(fanout_accounts(runtime, force=True))
    except Exception as exc:  # noqa: BLE001 — a node push never fails a request
        logger.warning("node account sync after a user change failed: %s", exc)


def _bridge_remove(request: Request, username: str) -> None:
    runtime = _platform_runtime(request)
    if runtime is None:
        return
    from app.platform import provisioning

    try:
        asyncio.run(provisioning.remove_user(runtime, username))
        runtime.bandwidth.reconcile()
    except Exception as exc:  # noqa: BLE001 — legacy delete must still proceed
        logger.warning(f"platform cleanup for '{username}' failed (local rows are removed anyway): {exc}")


@router.post("/user", response_model=UserResponse, responses={400: responses._400, 409: responses._409})
def add_user(
    new_user: UserCreate,
    bg: BackgroundTasks,
    request: Request,
    db: Session = Depends(get_db),
    admin: Admin = Depends(fastapi_dep("users", "edit")),
):
    """
    Add a new user

    - **username**: 3 to 32 characters, can include a-z, 0-9, and underscores.
    - **status**: User's status, defaults to `active`. Special rules if `on_hold`.
    - **expire**: UTC timestamp for account expiration. Use `0` for unlimited.
    - **data_limit**: Max data usage in bytes (e.g., `1073741824` for 1GB). `0` means unlimited.
    - **data_limit_reset_strategy**: Defines how/if data limit resets. `no_reset` means it never resets.
    - **proxies**: Dictionary of protocol settings (e.g., `vmess`, `vless`).
    - **inbounds**: Dictionary of protocol tags to specify inbound connections.
    - **note**: Optional text field for additional user information or notes.
    - **on_hold_timeout**: UTC timestamp when `on_hold` status should start or end.
    - **on_hold_expire_duration**: Duration (in seconds) for how long the user should stay in `on_hold` status.
    - **next_plan**: Next user plan (resets after use).
    """

    # API contract note: `expire` is a unix timestamp (inherited upstream
       # API shape). It stays a timestamp forever for client
       # compatibility; this is intentional, not debt.

    for proxy_type in new_user.proxies:
        if not xray.config.inbounds_by_protocol.get(proxy_type):
            raise HTTPException(
                status_code=400,
                detail=f"Protocol {proxy_type} is disabled on your server",
            )
    _restrict_inbounds(new_user, admin)

    try:
        dbuser = crud.create_user(
            db, new_user, admin=crud.get_admin(db, admin.username)
        )
    except crud.AdminLimitError as exc:
        db.rollback()
        # Governance cap hit (max users / allocation budget) — tell the
        # caller exactly which cap and why.
        raise HTTPException(status_code=403, detail=str(exc))
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="User already exists")

    bg.add_task(xray.operations.add_user, dbuser=dbuser)
    bg.add_task(_sync_nodes_after_user_change, request)
    # Marzban-compatible clients (bots, shops) never send ``core_access``:
    # they get the panel's default grants (Settings → API defaults) so a
    # bot-created user is not silently xray-only on a multi-core panel. An
    # explicit mapping — even {} — is the caller's decision and wins.
    grants = new_user.core_access
    if grants is None:
        grants = _default_api_grants(request)
    try:
        platform_id = _bridge_sync(request, dbuser, grants)
        _ensure_xray_bandwidth_identity(
            dbuser, platform_user_id=platform_id)
    except HTTPException:
        # Provisioning failed AFTER the legacy row committed — roll the whole
        # create back so the caller never gets a half-created user, and say
        # exactly which core rejected the grant.
        _bridge_remove(request, dbuser.username)
        try:
            crud.remove_user(db, dbuser)
        except Exception:
            db.rollback()
        raise
    # f-panel-4: optional per-user delivery mode at creation. 'default'
    # (or omitted) leaves both columns NULL -> the user follows the
    # panel-wide Subscriptions setting. Runs AFTER _bridge_sync projected
    # the row into the platform DB (platform_id) — applying it earlier is
    # impossible (separate databases). Failures are logged but never fail
    # the creation itself.
    _mode = (getattr(new_user, "access_mode", None) or "").strip().lower()
    if _mode in ("subscription", "application") and platform_id:
        _runtime = _platform_runtime(request)
        if _runtime is not None:
            try:
                _hint = None
                try:
                    from app.persistence.models import SettingModel as _SM
                    with _runtime.session_factory() as _s:
                        _row = _s.get(_SM, "portal.settings")
                        _raw = ((_row.value_json or {}).get("client_auth_mode")
                                if _row is not None else "") or ""
                    _hint = ("application" if _raw == "application_login"
                             else "subscription")
                except Exception:  # noqa: BLE001 — hint is best-effort
                    _hint = None
                _runtime.users.set_access_mode(
                    platform_id, _mode, default_mode_hint=_hint)
            except Exception:  # noqa: BLE001 — never fail user creation
                logger.warning("access_mode apply failed for new user %s",
                               getattr(dbuser, "username", "?"), exc_info=True)
    user = UserResponse.model_validate(dbuser)
    user.core_access = _bridge_grants(request, dbuser.username) or new_user.core_access
    report.user_created(user=user, user_id=dbuser.id, by=admin, user_admin=dbuser.admin)
    logger.info(f'New user "{dbuser.username}" added')
    return user


@router.get("/user/{username}", response_model=UserResponse, responses={403: responses._403, 404: responses._404})
def get_user(request: Request, dbuser: UserResponse = Depends(get_validated_user)):
    """Get user information"""
    try:
        grants = _bridge_grants(request, dbuser.username)
    except Exception as exc:  # noqa: BLE001 — issue #12: never 500 on a grant read
        logger.warning("grant read failed for user %s: %s", dbuser.username, exc)
        dbuser.core_access_error = True
        return dbuser
    if grants is not None:
        dbuser.core_access = grants
    return dbuser


@router.put("/user/{username}", response_model=UserResponse, responses={400: responses._400, 403: responses._403, 404: responses._404})
def modify_user(
    modified_user: UserModify,
    bg: BackgroundTasks,
    request: Request,
    db: Session = Depends(get_db),
    dbuser: UsersResponse = Depends(get_validated_user),
    admin: Admin = Depends(fastapi_dep('users', 'edit')),
):
    """
    Modify an existing user

    - **username**: Cannot be changed. Used to identify the user.
    - **status**: User's new status. Can be 'active', 'disabled', 'on_hold', 'limited', or 'expired'.
    - **expire**: UTC timestamp for new account expiration. Set to `0` for unlimited, `null` for no change.
    - **data_limit**: New max data usage in bytes (e.g., `1073741824` for 1GB). Set to `0` for unlimited, `null` for no change.
    - **data_limit_reset_strategy**: New strategy for data limit reset. Options include 'daily', 'weekly', 'monthly', or 'no_reset'.
    - **proxies**: Dictionary of new protocol settings (e.g., `vmess`, `vless`). Omitted/null keeps the current protocols; an EMPTY dictionary removes every protocol (f-xrayclear-1).
    - **inbounds**: Dictionary of new protocol tags to specify inbound connections. Omitted/null means no change.
    - **note**: New optional text for additional user information or notes. `null` means no change.
    - **on_hold_timeout**: New UTC timestamp for when `on_hold` status should start or end. Only applicable if status is changed to 'on_hold'.
    - **on_hold_expire_duration**: New duration (in seconds) for how long the user should stay in `on_hold` status. Only applicable if status is changed to 'on_hold'.
    - **next_plan**: Next user plan (resets after use).
    - **template_id**: Record/clear the template link without touching limits (PATCH: omitted = no change, `0` = detach).

    Note: Fields set to `null` or omitted will not be modified.
    """

    for proxy_type in (modified_user.proxies or {}):
        if not xray.config.inbounds_by_protocol.get(proxy_type):
            raise HTTPException(
                status_code=400,
                detail=f"Protocol {proxy_type} is disabled on your server",
            )
    _restrict_inbounds(modified_user, admin)

    # Issue #14: validate an explicitly-sent template link.
    _fields_set = getattr(modified_user, "model_fields_set", None) or set()
    if "template_id" in _fields_set and modified_user.template_id:
        if crud.get_user_template(db, int(modified_user.template_id)) is None:
            raise HTTPException(status_code=404,
                                detail=f"template {modified_user.template_id} not found")

    old_status = dbuser.status
    old_download_limit = int(getattr(dbuser, "download_limit_mbps", 0) or 0)
    old_upload_limit = int(getattr(dbuser, "upload_limit_mbps", 0) or 0)
    try:
        dbuser = crud.update_user(db, dbuser, modified_user)

        # Issue #14: a modify that explicitly rewrites the access selection
        # (inbounds / core_access) away from the linked template must drop
        # the stale link, or a later template sync would put the old
        # template's access back on this moved user. An explicit template_id
        # in the same request always wins (handled in update_user).
        if ("template_id" not in _fields_set
                and getattr(dbuser, "template_id", None)
                and ("inbounds" in _fields_set or "core_access" in _fields_set)):
            _tpl = crud.get_user_template(db, int(dbuser.template_id))
            if _tpl is not None and _selection_differs_from_template(
                    modified_user, _tpl, dbuser):
                dbuser.template_id = None
                db.commit()
                db.refresh(dbuser)
    except crud.AdminLimitError as exc:
        db.rollback()
        raise HTTPException(status_code=403, detail=str(exc))
    user = UserResponse.model_validate(dbuser)

    # Converge the platform projection + per-core accounts. An explicit
    # core_access mapping applies a grant diff; omitted keeps grants and only
    # syncs status/limits/enabled flags.
    try:
        platform_id = _bridge_sync(request, dbuser, modified_user.core_access)
        _ensure_xray_bandwidth_identity(
            dbuser, platform_user_id=platform_id)
    except HTTPException:
        # CRUD commits before cross-core reconciliation. Restore only the two
        # limiter fields on apply failure so the database can never claim an
        # unenforced nonzero limit.
        if (modified_user.download_limit_mbps is not None
                or modified_user.upload_limit_mbps is not None):
            dbuser.download_limit_mbps = old_download_limit
            dbuser.upload_limit_mbps = old_upload_limit
            db.commit()
            runtime = _platform_runtime(request)
            if runtime is not None:
                try:
                    asyncio.run(__import__(
                        "app.platform.provisioning", fromlist=["sync_platform_user"]
                    ).sync_platform_user(runtime, dbuser))
                    runtime.bandwidth.reconcile()
                except Exception as rollback_exc:  # noqa: BLE001
                    logger.critical("bandwidth limit rollback failed: %s", rollback_exc)
        raise
    user = UserResponse.model_validate(dbuser)
    user.core_access = _bridge_grants(request, dbuser.username)

    if user.status in [UserStatus.active, UserStatus.on_hold]:
        bg.add_task(xray.operations.update_user, dbuser=dbuser)
    else:
        bg.add_task(xray.operations.remove_user, dbuser=dbuser)
    bg.add_task(_sync_nodes_after_user_change, request)

    bg.add_task(report.user_updated, user=user, user_admin=dbuser.admin, by=admin)

    logger.info(f'User "{user.username}" modified')

    if user.status != old_status:
        bg.add_task(
            report.status_change,
            username=user.username,
            status=user.status,
            user=user,
            user_admin=dbuser.admin,
            by=admin,
        )
        logger.info(
            f'User "{dbuser.username}" status changed from {old_status} to {user.status}'
        )

    return user


@router.delete("/user/{username}", responses={403: responses._403, 404: responses._404})
def remove_user(
    bg: BackgroundTasks,
    request: Request,
    db: Session = Depends(get_db),
    dbuser: UserResponse = Depends(get_validated_user),
    admin: Admin = Depends(fastapi_dep("users", "edit")),
):
    """Remove a user"""
    _bridge_remove(request, dbuser.username)
    crud.remove_user(db, dbuser)
    bg.add_task(xray.operations.remove_user, dbuser=dbuser)
    bg.add_task(_sync_nodes_after_user_change, request)

    # An imported user (3x-ui / Marzban archive) may have no owning admin —
    # deleting it must not 500 on validating ``None`` as an Admin.
    owner = Admin.model_validate(dbuser.admin) if dbuser.admin is not None else None
    bg.add_task(report.user_deleted, username=dbuser.username, user_admin=owner, by=admin)

    logger.info(f'User "{dbuser.username}" deleted')
    return {"detail": "User successfully deleted"}


@router.post("/user/{username}/reset", response_model=UserResponse, responses={403: responses._403, 404: responses._404})
def reset_user_data_usage(
    bg: BackgroundTasks,
    request: Request,
    db: Session = Depends(get_db),
    dbuser: UserResponse = Depends(get_validated_user),
    admin: Admin = Depends(Admin.get_current),
):
    """Reset user data usage"""
    dbuser = crud.reset_user_data_usage(db=db, dbuser=dbuser)
    platform_id = _bridge_sync(request, dbuser, None)
    # The legacy row and the unified all-core quota are one accounting period.
    # Merely re-syncing cannot move a live quota backwards, so reset the exact
    # projected user explicitly for consistent User Statistics.
    runtime = _platform_runtime(request)
    if runtime is not None and platform_id is not None:
        asyncio.run(runtime.quota.reset(platform_id))
    if dbuser.status in [UserStatus.active, UserStatus.on_hold]:
        bg.add_task(xray.operations.add_user, dbuser=dbuser)

    user = UserResponse.model_validate(dbuser)
    bg.add_task(
        report.user_data_usage_reset, user=user, user_admin=dbuser.admin, by=admin
    )

    logger.info(f'User "{dbuser.username}"\'s usage was reset')
    return dbuser


@router.post(
    "/user/{username}/revoke_credential/{proxy_type}",
    response_model=UserResponse,
    responses={400: responses._400, 403: responses._403, 404: responses._404},
)
def revoke_user_credential(
    proxy_type: str,
    bg: BackgroundTasks,
    request: Request,
    db: Session = Depends(get_db),
    dbuser: UserResponse = Depends(get_validated_user),
    admin: Admin = Depends(fastapi_dep('users', 'edit')),
):
    """Rotate ONE assigned inbound credential (f-panel-keys-1).

    ``vless``/``vmess`` → new uuid, ``trojan``/``shadowsocks`` → new
    password. The old secret stops working immediately; the replacement is
    converged onto every core (xray reload + platform projection + nodes)
    exactly like a user edit, and the new value is returned so the admin
    can re-deliver it.
    """
    if proxy_type not in ProxyTypes.__members__ and proxy_type not in {p.value for p in ProxyTypes}:
        raise HTTPException(status_code=400, detail=f"unknown proxy type '{proxy_type}'")
    proxy = next((p for p in dbuser.proxies if str(p.type) == proxy_type), None)
    if proxy is None:
        raise HTTPException(status_code=404,
                            detail=f"user has no '{proxy_type}' inbound assigned")
    settings = ProxySettings.from_dict(ProxyTypes(proxy_type), dict(proxy.settings or {}))
    settings.revoke()
    proxy.settings = settings.dict(no_obj=True)
    db.add(proxy)
    db.commit()
    db.refresh(dbuser)

    # Converge every consumer of the credential (same tail as modify_user).
    if dbuser.status in [UserStatus.active, UserStatus.on_hold]:
        bg.add_task(xray.operations.update_user, dbuser=dbuser)
    else:
        bg.add_task(xray.operations.remove_user, dbuser=dbuser)
    bg.add_task(_sync_nodes_after_user_change, request)
    try:
        _bridge_sync(request, dbuser, None)
    except HTTPException as exc:
        # The rotation itself committed; projection failure is surfaced as a
        # warning path, never a fake total success.
        logger.warning("credential rotation projection failed for %s: %s",
                       dbuser.username, exc.detail)
    user = UserResponse.model_validate(dbuser)
    logger.info('User "%s" credential revoked for %s', dbuser.username, proxy_type)
    return user


@router.post("/user/{username}/revoke_sub", response_model=UserResponse, responses={403: responses._403, 404: responses._404})
def revoke_user_subscription(
    request: Request,
    bg: BackgroundTasks,
    db: Session = Depends(get_db),
    dbuser: UserResponse = Depends(get_validated_user),
    admin: Admin = Depends(Admin.get_current),
):
    """Revoke users subscription (Subscription link and proxies)

    Issue #7: the subscription link was the only thing revoked — the config
    credentials (UUID/password) stayed valid because ``crud.revoke_user_sub``
    routed the fresh values through ``update_user()``'s credential-preserving
    guard. Proxy credentials are now rotated for real, and the route carries
    the same convergence tail as ``revoke_credential``: xray reload, node
    fan-out, platform projection (otherwise the 30 s node sweep re-pushed the
    OLD uuid to every node), plus rotation of non-Xray core accounts.
    """
    dbuser = crud.revoke_user_sub(db=db, dbuser=dbuser)

    if dbuser.status in [UserStatus.active, UserStatus.on_hold]:
        bg.add_task(xray.operations.update_user, dbuser=dbuser)
    else:
        bg.add_task(xray.operations.remove_user, dbuser=dbuser)
    user = UserResponse.model_validate(dbuser)
    bg.add_task(_sync_nodes_after_user_change, request)
    try:
        _bridge_sync(request, dbuser, None)
    except HTTPException as exc:
        # The rotation itself committed; projection failure is surfaced as a
        # warning path, never a fake total success.
        logger.warning("revoke_sub projection failed for %s: %s",
                       dbuser.username, exc.detail)
    rotated = _rotate_core_credentials(request, dbuser.username)
    if rotated:
        logger.info("revoke_sub also rotated non-Xray credentials for %s: %s",
                    dbuser.username, ", ".join(rotated))
    bg.add_task(
        report.user_subscription_revoked, user=user, user_admin=dbuser.admin, by=admin
    )

    logger.info(f'User "{dbuser.username}" subscription revoked')

    return user


def _rotate_core_credentials(request: Request, username: str) -> list[str]:
    """Issue #7: rotate the user's non-Xray core accounts too.

    Xray credentials live in the legacy ``proxies`` table and are rotated by
    ``crud.revoke_user_sub``. Other cores (WireGuard keys, OpenVPN/SSH/
    SoftEther passwords, sing-box UUIDs) live only in the platform store and
    ``apply_grants`` deliberately preserves their settings on every sync — a
    shared WG/OpenVPN config stayed connected after a revoke. Each driver's
    ``rotate_credentials`` (the KEY_ROTATION contract already used by
    ``/zagros/user/{username}/core-credentials/rotate``) is applied here.
    Cores that do not support rotation are skipped and reported.
    """
    runtime = _platform_runtime(request)
    if runtime is None:
        return []
    rotated: list[str] = []
    try:
        platform_user = runtime.users.get_user_by_username(username)
        if platform_user is None:
            return []
        entries = runtime.users.accounts_of(platform_user.id)
    except Exception as exc:  # noqa: BLE001 — rotation is best-effort
        logger.warning("revoke_sub: could not list core accounts for %s: %s",
                       username, exc)
        return []
    from app.cores.exceptions import CapabilityNotSupportedError
    from app.cores.types import UserAccount as _UA

    for entry in entries:
        core_id = entry.get("core_id")
        if not core_id or core_id == "xray":
            continue
        try:
            driver = runtime.core_manager.get(core_id)
            account = _UA(
                user_id=platform_user.id, username=username,
                account_id=entry["account_id"], protocol=entry["protocol"],
                enabled=bool(entry.get("enabled")),
                settings=dict(entry.get("settings") or {}),
            )
            rotated_account = asyncio.run(driver.rotate_credentials(account))
            asyncio.run(asyncio.to_thread(
                runtime.users.upsert_core_account,
                user_id=platform_user.id, core_id=core_id,
                account_id=entry["account_id"], protocol=entry["protocol"],
                enabled=bool(entry.get("enabled")),
                settings=dict(rotated_account.settings)))
            rotated.append(core_id)
        except CapabilityNotSupportedError:
            logger.info("revoke_sub: core '%s' does not support key rotation "
                        "(account %s left unchanged)", core_id, entry.get("account_id"))
        except Exception as exc:  # noqa: BLE001 — one core must not fail the rest
            logger.warning("revoke_sub: rotating %s account %s failed: %s",
                           core_id, entry.get("account_id"), exc)
    return rotated


@router.get(
    "/user/{username}/sub_update",
    responses={403: responses._403, 404: responses._404},
)
def get_user_subscription_updates(
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=10, ge=1, le=100),
    dbuser: UserResponse = Depends(get_validated_user),
):
    """Legacy subscription-update shape used by older MirzaBot profiles.

    Zagros stores the latest fetch timestamp/user-agent on the user row rather
    than a historical event table. Expose that authoritative snapshot as a
    one-row paginated collection; current MirzaBot asks for offset=0&limit=1.
    """
    updates = []
    if dbuser.sub_updated_at is not None:
        updates.append({
            "created_at": dbuser.sub_updated_at,
            "user_agent": dbuser.sub_last_user_agent,
        })
    return {"updates": updates[offset:offset + limit], "total": len(updates)}


@router.get("/users", response_model=UsersResponse, responses={400: responses._400, 403: responses._403, 404: responses._404})
def get_users(
    request: Request,
    offset: int = None,
    limit: int = None,
    username: List[str] = Query(None),
    search: Union[str, None] = None,
    owner: Union[List[str], None] = Query(None, alias="admin"),
    status: UserStatus = None,
    sort: str = None,
    template: Union[int, None] = Query(None, alias="template"),
    db: Session = Depends(get_db),
    admin: Admin = Depends(fastapi_dep("users", "view")),
):
    """Get all users"""
    if sort is not None:
        opts = sort.strip(",").split(",")
        sort = []
        for opt in opts:
            try:
                sort.append(crud.UsersSortingOptions[opt])
            except KeyError:
                raise HTTPException(
                    status_code=400, detail=f'"{opt}" is not a valid sort option'
                )

    users, count = crud.get_users(
        db=db,
        offset=offset,
        limit=limit,
        search=search,
        usernames=username,
        status=status,
        sort=sort,
        admins=owner if admin.is_sudo else [admin.username],
        template_id=template,
        return_with_count=True,
    )

    # attach multi-core grants (page-size batch via the platform projections)
    runtime = getattr(request.app.state, "zagros", None)
    if runtime is not None and users:
        from app.platform import provisioning

        for u in users:
            try:
                grants = asyncio.run(provisioning.grants_of(runtime, u.username))
                if grants:
                    u.core_access = grants  # ORM attr; serialized via response model
            except Exception as exc:  # noqa: BLE001 — listing must never 500 on grants
                # Issue #12: mark the row so the client can tell a read
                # failure from "this user has no core grants" (null).
                logger.warning("grant read failed for user %s: %s",
                               getattr(u, "username", "?"), exc)
                u.core_access_error = True
                continue

    return {"users": users, "total": count}


@router.post("/users/reset", responses={403: responses._403, 404: responses._404})
def reset_users_data_usage(
    db: Session = Depends(get_db), admin: Admin = Depends(Admin.check_sudo_admin)
):
    """Reset all users data usage"""
    dbadmin = crud.get_admin(db, admin.username)
    crud.reset_all_users_data_usage(db=db, admin=dbadmin)
    startup_config = xray.config.include_db_users()
    xray.core.restart(startup_config)
    return {"detail": "Users successfully reset."}


@router.get("/user/{username}/usage", response_model=UserUsagesResponse, responses={403: responses._403, 404: responses._404})
def get_user_usage(
    dbuser: UserResponse = Depends(get_validated_user),
    start: str = "",
    end: str = "",
    db: Session = Depends(get_db),
):
    """Get users usage"""
    start, end = validate_dates(start, end)

    usages = crud.get_user_usages(db, dbuser, start, end)

    return {"usages": usages, "username": dbuser.username}


@router.post("/user/{username}/active-next", response_model=UserResponse, responses={403: responses._403, 404: responses._404})
def active_next_plan(
    bg: BackgroundTasks,
    db: Session = Depends(get_db),
    dbuser: UserResponse = Depends(get_validated_user),
):
    """Reset user by next plan"""
    dbuser = crud.reset_user_by_next(db=db, dbuser=dbuser)

    if (dbuser is None or dbuser.next_plan is None):
        raise HTTPException(
            status_code=404,
            detail=f"User doesn't have next plan",
        )

    if dbuser.status in [UserStatus.active, UserStatus.on_hold]:
        bg.add_task(xray.operations.add_user, dbuser=dbuser)

    user = UserResponse.model_validate(dbuser)
    bg.add_task(
        report.user_data_reset_by_next, user=user, user_admin=dbuser.admin,
    )

    logger.info(f'User "{dbuser.username}"\'s usage was reset by next plan')
    return dbuser


@router.get("/users/usage", response_model=UsersUsagesResponse)
def get_users_usage(
    start: str = "",
    end: str = "",
    db: Session = Depends(get_db),
    owner: Union[List[str], None] = Query(None, alias="admin"),
    admin: Admin = Depends(Admin.get_current),
):
    """Get all users usage"""
    start, end = validate_dates(start, end)

    usages = crud.get_all_users_usages(
        db=db, start=start, end=end, admin=owner if admin.is_sudo else [admin.username]
    )

    return {"usages": usages}


@router.put("/user/{username}/set-owner", response_model=UserResponse)
def set_owner(
    admin_username: str,
    dbuser: UserResponse = Depends(get_validated_user),
    db: Session = Depends(get_db),
    admin: Admin = Depends(Admin.check_sudo_admin),
):
    """Set a new owner (admin) for a user."""
    new_admin = crud.get_admin(db, username=admin_username)
    if not new_admin:
        raise HTTPException(status_code=404, detail="Admin not found")

    dbuser = crud.set_owner(db, dbuser, new_admin)
    user = UserResponse.model_validate(dbuser)

    logger.info(f'{user.username}"owner successfully set to{admin.username}')

    return user


@router.get("/users/expired", response_model=List[str])
def get_expired_users(
    expired_after: Optional[datetime] = Query(None, example="2024-01-01T00:00:00"),
    expired_before: Optional[datetime] = Query(None, example="2024-01-31T23:59:59"),
    db: Session = Depends(get_db),
    admin: Admin = Depends(Admin.get_current),
):
    """
    Get users who have expired within the specified date range.

    - **expired_after** UTC datetime (optional)
    - **expired_before** UTC datetime (optional)
    - At least one of expired_after or expired_before must be provided for filtering
    - If both are omitted, returns all expired users
    """

    expired_after, expired_before = validate_dates(expired_after, expired_before)

    expired_users = get_expired_users_list(db, admin, expired_after, expired_before)
    return [u.username for u in expired_users]


@router.delete("/users/expired", response_model=List[str])
def delete_expired_users(
    bg: BackgroundTasks,
    expired_after: Optional[datetime] = Query(None, example="2024-01-01T00:00:00"),
    expired_before: Optional[datetime] = Query(None, example="2024-01-31T23:59:59"),
    db: Session = Depends(get_db),
    admin: Admin = Depends(Admin.get_current),
):
    """
    Delete users who have expired within the specified date range.

    - **expired_after** UTC datetime (optional)
    - **expired_before** UTC datetime (optional)
    - At least one of expired_after or expired_before must be provided
    """
    expired_after, expired_before = validate_dates(expired_after, expired_before)

    expired_users = get_expired_users_list(db, admin, expired_after, expired_before)
    removed_users = [u.username for u in expired_users]

    if not removed_users:
        raise HTTPException(
            status_code=404, detail="No expired users found in the specified date range"
        )

    crud.remove_users(db, expired_users)

    for removed_user in removed_users:
        logger.info(f'User "{removed_user}" deleted')
        bg.add_task(
            report.user_deleted,
            username=removed_user,
            user_admin=next(
                (u.admin for u in expired_users if u.username == removed_user), None
            ),
            by=admin,
        )

    return removed_users
