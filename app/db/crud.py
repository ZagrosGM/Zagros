"""
Functions for managing proxy hosts, users, user templates, nodes, and administrative tasks.
"""

from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Dict, List, Optional, Tuple, Union

from sqlalchemy import and_, delete, func, or_
from sqlalchemy.orm import Query, Session, joinedload
from sqlalchemy.sql.functions import coalesce

from app.db.models import (
    JWT,
    TLS,
    Admin,
    AdminUsageLogs,
    NextPlan,
    Node,
    NodeUserUsage,
    NotificationReminder,
    Proxy,
    ProxyHost,
    ProxyInbound,
    ProxyTypes,
    System,
    User,
    UserTemplate,
    UserUsageResetLogs,
)
from app.models.admin import AdminCreate, AdminModify, AdminPartialModify
from app.models.proxy import ProxyHost as ProxyHostModify
from app.models.user import (
    ReminderType,
    UserCreate,
    UserDataLimitResetStrategy,
    UserModify,
    UserResponse,
    UserStatus,
    UserUsageResponse,
)
from app.models.user_template import UserTemplateCreate, UserTemplateModify
from app.utils.helpers import calculate_expiration_days, calculate_usage_percent
from config import NOTIFY_DAYS_LEFT, NOTIFY_REACHED_USAGE_PERCENT, USERS_AUTODELETE_DAYS


def add_default_host(db: Session, inbound: ProxyInbound):
    """
    Adds a default host to a proxy inbound.

    Args:
        db (Session): Database session.
        inbound (ProxyInbound): Proxy inbound to add the default host to.
    """
    host = ProxyHost(remark="🛸 Zagros ({USERNAME}) [{PROTOCOL} - {TRANSPORT}]", address="{SERVER_IP}", inbound=inbound)
    db.add(host)
    db.commit()


def get_or_create_inbound(db: Session, inbound_tag: str) -> ProxyInbound:
    """
    Retrieves or creates a proxy inbound based on the given tag.

    Args:
        db (Session): Database session.
        inbound_tag (str): The tag of the inbound.

    Returns:
        ProxyInbound: The retrieved or newly created proxy inbound.
    """
    inbound = db.query(ProxyInbound).filter(ProxyInbound.tag == inbound_tag).first()
    if not inbound:
        inbound = ProxyInbound(tag=inbound_tag)
        db.add(inbound)
        db.commit()
        add_default_host(db, inbound)
        db.refresh(inbound)
    return inbound


def remove_inbound_row(db: Session, inbound_tag: str) -> bool:
    """Delete a legacy ``inbounds`` row plus every association pointing at it.

    ``exclude_inbounds_association`` and ``template_inbounds_association``
    are plain ``REFERENCES inbounds(tag)`` FKs with no ON DELETE CASCADE, so
    deleting a wizard-removed listener while a restored proxy (or a user
    template) still references its tag makes MySQL answer 1451 and the DELETE
    endpoint 500. The association rows are removed first, then the inbound
    (its hosts go with it via delete-orphan). Returns True when a row was
    actually deleted.

    SQLite note: the test harness enables ``PRAGMA foreign_keys`` so the
    same ordering is pinned there.
    """
    from app.db.models import (
        excluded_inbounds_association,
        template_inbounds_association,
    )

    db.execute(excluded_inbounds_association.delete().where(
        excluded_inbounds_association.c.inbound_tag == inbound_tag))
    db.execute(template_inbounds_association.delete().where(
        template_inbounds_association.c.inbound_tag == inbound_tag))
    row = db.query(ProxyInbound).filter(ProxyInbound.tag == inbound_tag).first()
    if row is None:
        # still commit the association cleanup (a stray tag could point at a
        # non-existent inbound row only when broken data was pre-existing)
        db.commit()
        return False
    db.delete(row)
    db.commit()
    return True


def get_hosts(db: Session, inbound_tag: str) -> List[ProxyHost]:
    """
    Retrieves hosts for a given inbound tag.

    Args:
        db (Session): Database session.
        inbound_tag (str): The tag of the inbound.

    Returns:
        List[ProxyHost]: List of hosts for the inbound.
    """
    inbound = get_or_create_inbound(db, inbound_tag)
    return inbound.hosts


def add_host(db: Session, inbound_tag: str, host: ProxyHostModify) -> List[ProxyHost]:
    """
    Adds a new host to a proxy inbound.

    Args:
        db (Session): Database session.
        inbound_tag (str): The tag of the inbound.
        host (ProxyHostModify): Host details to be added.

    Returns:
        List[ProxyHost]: Updated list of hosts for the inbound.
    """
    inbound = get_or_create_inbound(db, inbound_tag)
    inbound.hosts.append(
        ProxyHost(
            remark=host.remark,
            address=host.address,
            port=host.port,
            path=host.path,
            sni=host.sni,
            host=host.host,
            inbound=inbound,
            security=host.security,
            alpn=host.alpn,
            fingerprint=host.fingerprint
        )
    )
    db.commit()
    db.refresh(inbound)
    return inbound.hosts


def update_hosts(db: Session, inbound_tag: str, modified_hosts: List[ProxyHostModify]) -> List[ProxyHost]:
    """
    Updates hosts for a given inbound tag.

    Args:
        db (Session): Database session.
        inbound_tag (str): The tag of the inbound.
        modified_hosts (List[ProxyHostModify]): List of modified hosts.

    Returns:
        List[ProxyHost]: Updated list of hosts for the inbound.
    """
    inbound = get_or_create_inbound(db, inbound_tag)
    inbound.hosts = [
        ProxyHost(
            remark=host.remark,
            address=host.address,
            port=host.port,
            path=host.path,
            sni=host.sni,
            host=host.host,
            inbound=inbound,
            security=host.security,
            alpn=host.alpn,
            fingerprint=host.fingerprint,
            allowinsecure=host.allowinsecure,
            is_disabled=host.is_disabled,
            mux_enable=host.mux_enable,
            fragment_setting=host.fragment_setting,
            noise_setting=host.noise_setting,
            random_user_agent=host.random_user_agent,
            use_sni_as_host=host.use_sni_as_host,
        ) for host in modified_hosts
    ]
    db.commit()
    db.refresh(inbound)
    return inbound.hosts


def get_user_queryset(db: Session) -> Query:
    """
    Retrieves the base user query with joined admin details.

    Args:
        db (Session): Database session.

    Returns:
        Query: Base user query.
    """
    return db.query(User).options(joinedload(User.admin)).options(joinedload(User.next_plan))


def get_user(db: Session, username: str) -> Optional[User]:
    """
    Retrieves a user by username.

    Args:
        db (Session): Database session.
        username (str): The username of the user.

    Returns:
        Optional[User]: The user object if found, else None.
    """
    return get_user_queryset(db).filter(User.username == username).first()


def get_user_by_id(db: Session, user_id: int) -> Optional[User]:
    """
    Retrieves a user by user ID.

    Args:
        db (Session): Database session.
        user_id (int): The ID of the user.

    Returns:
        Optional[User]: The user object if found, else None.
    """
    return get_user_queryset(db).filter(User.id == user_id).first()


UsersSortingOptions = Enum('UsersSortingOptions', {
    'username': User.username.asc(),
    'used_traffic': User.used_traffic.asc(),
    'data_limit': User.data_limit.asc(),
    'expire': User.expire.asc(),
    'created_at': User.created_at.asc(),
    '-username': User.username.desc(),
    '-used_traffic': User.used_traffic.desc(),
    '-data_limit': User.data_limit.desc(),
    '-expire': User.expire.desc(),
    '-created_at': User.created_at.desc(),
})


def get_users(db: Session,
              offset: Optional[int] = None,
              limit: Optional[int] = None,
              usernames: Optional[List[str]] = None,
              search: Optional[str] = None,
              status: Optional[Union[UserStatus, list]] = None,
              sort: Optional[List[UsersSortingOptions]] = None,
              admin: Optional[Admin] = None,
              admins: Optional[List[str]] = None,
              template_id: Optional[int] = None,
              reset_strategy: Optional[Union[UserDataLimitResetStrategy, list]] = None,
              return_with_count: bool = False) -> Union[List[User], Tuple[List[User], int]]:
    """
    Retrieves users based on various filters and options.

    Args:
        db (Session): Database session.
        offset (Optional[int]): Number of records to skip.
        limit (Optional[int]): Number of records to retrieve.
        usernames (Optional[List[str]]): List of usernames to filter by.
        search (Optional[str]): Search term to filter by username or note.
        status (Optional[Union[UserStatus, list]]): User status or list of statuses to filter by.
        sort (Optional[List[UsersSortingOptions]]): Sorting options.
        admin (Optional[Admin]): Admin to filter users by.
        admins (Optional[List[str]]): List of admin usernames to filter users by.
        reset_strategy (Optional[Union[UserDataLimitResetStrategy, list]]): Data limit reset strategy to filter by.
        return_with_count (bool): Whether to return the total count of users.

    Returns:
        Union[List[User], Tuple[List[User], int]]: List of users or tuple of users and total count.
    """
    query = get_user_queryset(db)

    if search:
        query = query.filter(or_(User.username.ilike(f"%{search}%"), User.note.ilike(f"%{search}%")))

    if usernames:
        query = query.filter(User.username.in_(usernames))

    if status:
        if isinstance(status, list):
            query = query.filter(User.status.in_(status))
        else:
            query = query.filter(User.status == status)

    if reset_strategy:
        if isinstance(reset_strategy, list):
            query = query.filter(User.data_limit_reset_strategy.in_(reset_strategy))
        else:
            query = query.filter(User.data_limit_reset_strategy == reset_strategy)

    if admin:
        query = query.filter(User.admin == admin)

    if admins:
        query = query.filter(User.admin.has(Admin.username.in_(admins)))
    # f-templink-1: template membership filter (Users page column/filter).
    if template_id:
        query = query.filter(User.template_id == int(template_id))

    if return_with_count:
        count = query.count()

    # f-usersort-1: deterministic ordering. Without a default ORDER BY,
    # PostgreSQL returns heap order — rows jump between pages after any
    # UPDATE, so pagination repeats/loses users. An explicit sort still gets
    # a unique tie-breaker (id) so pages are stable when sort keys tie.
    if sort:
        query = query.order_by(*(opt.value for opt in sort), User.id)
    else:
        query = query.order_by(User.id)

    if offset:
        query = query.offset(offset)
    if limit:
        query = query.limit(limit)

    if return_with_count:
        return query.all(), count

    return query.all()


def get_user_usages(db: Session, dbuser: User, start: datetime, end: datetime) -> List[UserUsageResponse]:
    """
    Retrieves user usages within a specified date range.

    Args:
        db (Session): Database session.
        dbuser (User): The user object.
        start (datetime): Start date for usage retrieval.
        end (datetime): End date for usage retrieval.

    Returns:
        List[UserUsageResponse]: List of user usage responses.
    """

    usages = {0: UserUsageResponse(  # Main Core
        node_id=None,
        node_name="Master",
        used_traffic=0
    )}

    for node in db.query(Node).all():
        usages[node.id] = UserUsageResponse(
            node_id=node.id,
            node_name=node.name,
            used_traffic=0
        )

    cond = and_(NodeUserUsage.user_id == dbuser.id,
                NodeUserUsage.created_at >= start,
                NodeUserUsage.created_at <= end)

    for v in db.query(NodeUserUsage).filter(cond):
        try:
            usages[v.node_id or 0].used_traffic += v.used_traffic
        except KeyError:
            pass

    return list(usages.values())


def get_users_count(db: Session, status: UserStatus = None, admin: Admin = None) -> int:
    """
    Retrieves the count of users based on status and admin filters.

    Args:
        db (Session): Database session.
        status (UserStatus, optional): Status to filter users by.
        admin (Admin, optional): Admin to filter users by.

    Returns:
        int: Count of users matching the criteria.
    """
    query = db.query(User.id)
    if admin:
        query = query.filter(User.admin == admin)
    if status:
        query = query.filter(User.status == status)
    return query.count()


# --------------------------------------------------------------------- #
# Admin governance (Zagros)
#
# Four optional caps on every DB-backed admin account, all enforced
# transaction-safely (the admin row is locked with SELECT ... FOR UPDATE
# before any check runs, so concurrent writers serialize on the row; on
# SQLite the database-level write lock provides the same guarantee):
#
#   * max_users             — create_user fails once the admin owns that
#                             many users.
#   * expire_at             — login and every admin API action die.
#   * traffic_alloc_limit   — create_user/update_user fail when the sum
#                             of users' data_limit would exceed the
#                             admin's allocation budget.
#   * traffic_consume_limit — when the sum of users' LIFETIME traffic
#                             (used_traffic + reset logs) reaches the cap,
#                             all of the admin's users are SUSPENDED
#                             (status=disabled, flagged, never deleted);
#                             raising the cap (or removing it) re-activates
#                             exactly the users the reconciler suspended.
# --------------------------------------------------------------------- #

class AdminLimitError(Exception):
    """A create/update was rejected by an admin-governance cap."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def admin_is_expired(dbadmin: Admin) -> bool:
    return dbadmin.expire_at is not None and dbadmin.expire_at <= datetime.utcnow()


def admin_lifetime_usage(db: Session, admin_id: int) -> int:
    """Total bytes ever consumed by this admin's users (survives resets)."""
    live = db.query(func.coalesce(func.sum(User.used_traffic), 0)) \
        .filter(User.admin_id == admin_id).scalar()
    past = db.query(func.coalesce(func.sum(UserUsageResetLogs.used_traffic_at_reset), 0)) \
        .join(User, User.id == UserUsageResetLogs.user_id) \
        .filter(User.admin_id == admin_id).scalar()
    return int(live or 0) + int(past or 0)


def admin_allocated_traffic(db: Session, admin_id: int) -> int:
    """Sum of users' data_limit (the admin's allocated budget in use)."""
    total = db.query(func.coalesce(func.sum(User.data_limit), 0)) \
        .filter(User.admin_id == admin_id).scalar()
    return int(total or 0)


def _lock_admin_row(db: Session, admin_id: int) -> None:
    """Serialize concurrent governance decisions on the admin row until the
    session commits.

    * Postgres/MySQL: ``SELECT ... FOR UPDATE`` — the loser of a race
      blocks until the winner commits, then reads the fresh committed
      counters. Race-free by construction.
    * SQLite has no row locks or FOR UPDATE; a REAL UPDATE statement
      (same-value assignment still writes) takes the database write lock
      for the rest of the transaction, which serializes writers exactly
      the same way.
    """
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "sqlite":
        db.execute(
            Admin.__table__.update()
            .where(Admin.id == admin_id)
            .values(users_usage=Admin.users_usage)
        )
    else:
        db.query(Admin.id).filter(Admin.id == admin_id).with_for_update().first()


def _dump_template_ids(ids) -> Optional[str]:
    """f-reseller-policy-1: JSON-encode the enforced-template id list.

    None/empty -> NULL (unrestricted); the dashboard sends [1, 2] lists."""
    if not ids:
        return None
    import json as _json
    try:
        clean = sorted({int(i) for i in ids})
    except (TypeError, ValueError):
        return None
    return _json.dumps(clean) if clean else None


def _load_template_ids(raw) -> List[int]:
    import json as _json
    if not raw:
        return []
    try:
        val = _json.loads(raw)
    except (ValueError, TypeError):
        return []
    return [int(i) for i in val] if isinstance(val, (list, tuple)) else []


def _enforce_reseller_user_policy(db: Session, admin: Optional[Admin],
                                  user: "UserCreate") -> None:
    """f-reseller-policy-1 — creation-side policy for resellers (FR).

    Mutates ``user`` so the stored user ALWAYS matches the admin's policy:
      * enforced templates: the user must come from one of the admin's
        templates; quota, expiry and access are re-applied from the template
        row server-side, whatever the API request claimed;
      * max_user_duration_days: expiry (or on-hold duration) beyond the cap
        is REJECTED with a clear governance error;
      * clamp_user_expiry: instead of rejecting, expiry is pulled back to
        the admin's own expire_at.

    Runs BEFORE _check_user_create_limits so the budget sees the FINAL
    (template-locked) data_limit, never the client-sent one.
    """
    if admin is None:
        return

    # -- expiry guards ------------------------------------------------
    max_days = admin.max_user_duration_days
    if max_days:
        horizon = datetime.utcnow() + timedelta(days=int(max_days))
        horizon_ts = int(horizon.replace(tzinfo=timezone.utc).timestamp())
        expire = getattr(user, "expire", None)
        if expire and int(expire) > horizon_ts:
            raise AdminLimitError(
                "max_user_duration",
                f"admin '{admin.username}' allows user durations of at most "
                f"{int(max_days)} days — this expiry exceeds that cap.")
        hold = getattr(user, "on_hold_expire_duration", None)
        if hold and int(hold) > int(max_days) * 86400:
            raise AdminLimitError(
                "max_user_duration",
                f"admin '{admin.username}' allows user durations of at most "
                f"{int(max_days)} days — this on-hold duration exceeds it.")

    clamp_on = bool(admin.clamp_user_expiry) and admin.expire_at is not None
    if clamp_on:
        admin_exp = admin.expire_at
        if admin_exp.tzinfo is None:
            admin_exp = admin_exp.replace(tzinfo=timezone.utc)
        admin_ts = int(admin_exp.timestamp())
        expire = getattr(user, "expire", None)
        if expire and int(expire) > admin_ts:
            user.expire = admin_ts

    # -- enforced templates --------------------------------------------
    enforced = _load_template_ids(admin.allowed_template_ids)
    if not enforced:
        return
    template_id = getattr(user, "template_id", None)
    if not template_id:
        names = ", ".join(str(i) for i in enforced)
        raise AdminLimitError(
            "enforced_templates",
            f"admin '{admin.username}' may only create users from the "
            f"assigned templates (ids: {names}) — template_id is required.")
    if int(template_id) not in enforced:
        raise AdminLimitError(
            "enforced_templates",
            f"template {int(template_id)} is not assigned to admin "
            f"'{admin.username}'.")
    tpl = db.query(UserTemplate).get(int(template_id))
    if tpl is None:
        raise AdminLimitError(
            "enforced_templates",
            f"template {int(template_id)} no longer exists.")
    # LOCKED fields: server wins over the request, always.
    user.data_limit = (tpl.data_limit or None)
    if tpl.expire_duration:
        user.expire = int((datetime.utcnow() +
                           timedelta(seconds=int(tpl.expire_duration)))
                          .replace(tzinfo=timezone.utc).timestamp())
    else:
        user.expire = None
    if tpl.core_access:
        user.core_access = dict(tpl.core_access)
    else:
        user.core_access = {}
    # Xray legacy grants: map the template's inbound rows through the live
    # xray config exactly like UserTemplateResponse does for the UI.
    try:
        from app.models.proxy import ProxyTypes
        tags = {i.tag for i in (tpl.inbounds or [])}
        mapping: dict = {}
        if tags:
            from app import xray as _xray
            for protocol, inbounds in (_xray.config.inbounds_by_protocol or {}).items():
                hit = [i["tag"] for i in inbounds if i.get("tag") in tags]
                if hit:
                    mapping[ProxyTypes(protocol)] = hit
        user.inbounds = mapping or {}
    except Exception:
        user.inbounds = {}


def _enforce_reseller_update_policy(db: Session, dbuser: User,
                                    modify: "UserModify") -> None:
    """f-reseller-policy-1 — the same duration cap / clamp on EDITS."""
    if dbuser.admin_id is None:
        return
    admin = db.query(Admin).get(dbuser.admin_id)
    if admin is None:
        return
    max_days = admin.max_user_duration_days
    new_expire = getattr(modify, "expire", None)  # None = unchanged
    if new_expire:
        if max_days:
            horizon = datetime.utcnow() + timedelta(days=int(max_days))
            if int(new_expire) > int(horizon.replace(tzinfo=timezone.utc).timestamp()):
                raise AdminLimitError(
                    "max_user_duration",
                    f"admin '{admin.username}' allows user durations of at "
                    f"most {int(max_days)} days.")
        if bool(admin.clamp_user_expiry) and admin.expire_at is not None:
            admin_exp = admin.expire_at
            if admin_exp.tzinfo is None:
                admin_exp = admin_exp.replace(tzinfo=timezone.utc)
            if int(new_expire) > int(admin_exp.timestamp()):
                modify.expire = int(admin_exp.timestamp())


def _admin_user_count(db: Session, admin_id: int) -> int:
    return int(db.query(func.count(User.id)).filter(User.admin_id == admin_id).scalar() or 0)


def _check_user_create_limits(db: Session, admin: Optional[Admin], new_data_limit: Optional[int]) -> None:
    """max_users + allocation budget, evaluated while the admin row is
    locked (see _lock_admin_row): the check and the insert below are one
    serialized unit on every supported database."""
    if admin is None:
        return
    if admin.max_users is None and admin.traffic_alloc_limit is None:
        return
    _lock_admin_row(db, admin.id)
    if admin.max_users is not None and _admin_user_count(db, admin.id) >= admin.max_users:
        raise AdminLimitError(
            "max_users",
            f"admin '{admin.username}' reached the user cap "
            f"({admin.max_users}); delete a user or raise the cap first.")
    if admin.traffic_alloc_limit is not None:
        # f-allocgap-1: a falsy data_limit (None/0 = UNLIMITED) used to skip
        # the budget entirely — a reseller with a 100 GB cap could mint any
        # number of unlimited users. An allocation-capped admin simply
        # cannot grant unlimited users; the cap owner must raise the budget
        # or grant explicit finite limits instead.
        if not new_data_limit:
            raise AdminLimitError(
                "traffic_alloc_limit",
                f"admin '{admin.username}' has an allocation budget "
                f"({admin.traffic_alloc_limit} bytes): unlimited users are "
                "not possible — set a finite data_limit.")
        projected = admin_allocated_traffic(db, admin.id) + int(new_data_limit)
        if projected > admin.traffic_alloc_limit:
            raise AdminLimitError(
                "traffic_alloc_limit",
                f"admin '{admin.username}' allocation budget exceeded: granting "
                f"{int(new_data_limit)} more bytes pushes allocated traffic to "
                f"{projected}, past the {admin.traffic_alloc_limit} byte cap.")


def _check_user_update_limits(db: Session, dbuser: User, new_data_limit: Optional[int]) -> None:
    """Re-validate the allocation budget (under the admin row lock) when a
    user's data_limit changes — edits must not smuggle past the budget."""
    if dbuser.admin_id is None:
        return
    admin = db.query(Admin).get(dbuser.admin_id)
    if admin is None or admin.traffic_alloc_limit is None:
        return
    # f-allocgap-1: same rule as creation — an allocation-capped admin
    # cannot EDIT a user into unlimitedness (0/None) either.
    if not new_data_limit:
        raise AdminLimitError(
            "traffic_alloc_limit",
            f"admin '{admin.username}' has an allocation budget "
            f"({admin.traffic_alloc_limit} bytes): users cannot be made "
            "unlimited — set a finite data_limit.")
    _lock_admin_row(db, admin.id)
    others = db.query(func.coalesce(func.sum(User.data_limit), 0)) \
        .filter(User.admin_id == admin.id, User.id != dbuser.id).scalar()
    projected = int(others or 0) + int(new_data_limit or 0)
    if projected > admin.traffic_alloc_limit:
        raise AdminLimitError(
            "traffic_alloc_limit",
            f"admin '{admin.username}' allocation budget exceeded: the new "
            f"data_limit would push allocated traffic to {projected}, past "
            f"the {admin.traffic_alloc_limit} byte cap.")


def enforce_admin_consumption(db: Session, dbadmin: Admin) -> Dict[str, List[User]]:
    """Reconcile users against the admin's consumption cap (idempotent).

    Over the cap: every ACTIVE user is disabled and flagged
    (``admin_limit_disabled=True``) so they — and only they — are revived
    once usage falls back under the cap (typically after the cap is
    raised). Users an operator disabled manually are never touched.
    """
    limit = dbadmin.traffic_consume_limit
    over = limit is not None and admin_lifetime_usage(db, dbadmin.id) >= limit
    suspended: List[User] = []
    reactivated: List[User] = []
    users = db.query(User).filter(User.admin_id == dbadmin.id).all()
    for dbuser in users:
        if over and dbuser.status == UserStatus.active and not dbuser.admin_limit_disabled:
            dbuser.status = UserStatus.disabled
            dbuser.admin_limit_disabled = True
            dbuser.last_status_change = datetime.utcnow()
            suspended.append(dbuser)
        elif not over and dbuser.admin_limit_disabled:
            dbuser.status = UserStatus.active
            dbuser.admin_limit_disabled = False
            dbuser.last_status_change = datetime.utcnow()
            reactivated.append(dbuser)
    if suspended or reactivated:
        db.commit()
    return {"suspended": suspended, "reactivated": reactivated}


def create_user(db: Session, user: UserCreate, admin: Admin = None) -> User:
    """
    Creates a new user with provided details.

    Args:
        db (Session): Database session.
        user (UserCreate): User creation details.
        admin (Admin, optional): Admin associated with the user.

    Returns:
        User: The created user object.
    """
    # f-reseller-policy-1: template lock / duration cap / expiry clamp run
    # first — they may MUTATE the request (template's quota wins), and the
    # budget below must validate the final values.
    _enforce_reseller_user_policy(db, admin, user)
    # Governance gate FIRST (under the admin row lock) — never insert a
    # user that violates the admin's caps, never partially apply one.
    _check_user_create_limits(db, admin, user.data_limit or None)

    excluded_inbounds_tags = user.excluded_inbounds
    proxies = []
    for proxy_type, settings in user.proxies.items():
        excluded_inbounds = [
            get_or_create_inbound(db, tag) for tag in excluded_inbounds_tags[proxy_type]
        ]
        proxies.append(
            Proxy(type=proxy_type.value,
                  settings=settings.dict(no_obj=True),
                  excluded_inbounds=excluded_inbounds)
        )

    dbuser = User(
        username=user.username,
        proxies=proxies,
        status=user.status,
        data_limit=(user.data_limit or None),
        ip_limit=(user.ip_limit or None),
        device_limit=(user.device_limit or None),
        download_limit_mbps=int(user.download_limit_mbps or 0),
        upload_limit_mbps=int(user.upload_limit_mbps or 0),
        expire=(user.expire or None),
        admin=admin,
        data_limit_reset_strategy=user.data_limit_reset_strategy,
        note=user.note,
        on_hold_expire_duration=(user.on_hold_expire_duration or None),
        on_hold_timeout=(user.on_hold_timeout or None),
        auto_delete_in_days=user.auto_delete_in_days,
        # f-templink-1: remember the creation template (enforced or not)
        template_id=(getattr(user, "template_id", None) or None),
        next_plan=NextPlan(
            data_limit=user.next_plan.data_limit,
            expire=user.next_plan.expire,
            add_remaining_traffic=user.next_plan.add_remaining_traffic,
            fire_on_either=user.next_plan.fire_on_either,
        ) if user.next_plan else None
    )
    db.add(dbuser)
    db.commit()
    db.refresh(dbuser)
    return dbuser


def remove_user(db: Session, dbuser: User) -> User:
    """
    Removes a user from the database.

    Args:
        db (Session): Database session.
        dbuser (User): The user object to be removed.

    Returns:
        User: The removed user object.
    """
    db.delete(dbuser)
    db.commit()
    return dbuser


def remove_users(db: Session, dbusers: List[User]):
    """
    Removes multiple users from the database.

    Args:
        db (Session): Database session.
        dbusers (List[User]): List of user objects to be removed.
    """
    for dbuser in dbusers:
        db.delete(dbuser)
    db.commit()
    return


def update_user(db: Session, dbuser: User, modify: UserModify) -> User:
    """
    Updates a user with new details.

    Args:
        db (Session): Database session.
        dbuser (User): The user object to be updated.
        modify (UserModify): New details for the user.

    Returns:
        User: The updated user object.
    """
    added_proxies: Dict[ProxyTypes, Proxy] = {}
    # f-xrayclear-1: None = field omitted (no change); {} = remove every
    # protocol. The old truthiness test made an explicit empty mapping mean
    # "no change", so the dashboard could never take the last Xray protocol
    # off a user.
    if modify.proxies is not None:
        for proxy_type, settings in modify.proxies.items():
            dbproxy = db.query(Proxy) \
                .where(Proxy.user == dbuser, Proxy.type == proxy_type) \
                .first()
            if dbproxy:
                existing_settings = dict(dbproxy.settings or {})
                new_settings = settings.dict(no_obj=True)
                # Preserve existing proxy credentials (id/uuid, password, method, flow)
                # so editing a user's limits or status never mutates their keys/passwords.
                if existing_settings.get("id"):
                    new_settings["id"] = existing_settings["id"]
                if existing_settings.get("password"):
                    new_settings["password"] = existing_settings["password"]
                if existing_settings.get("method") and not new_settings.get("method"):
                    new_settings["method"] = existing_settings["method"]
                if existing_settings.get("flow") and not new_settings.get("flow"):
                    new_settings["flow"] = existing_settings["flow"]
                dbproxy.settings = new_settings
            else:
                new_proxy = Proxy(type=proxy_type, settings=settings.dict(no_obj=True))
                dbuser.proxies.append(new_proxy)
                added_proxies.update({proxy_type: new_proxy})
        for proxy in dbuser.proxies:
            if proxy.type not in modify.proxies:
                db.delete(proxy)
    if modify.inbounds is not None:
        for proxy_type, tags in modify.excluded_inbounds.items():
            dbproxy = db.query(Proxy) \
                .where(Proxy.user == dbuser, Proxy.type == proxy_type) \
                .first() or added_proxies.get(proxy_type)
            if dbproxy:
                dbproxy.excluded_inbounds = [get_or_create_inbound(db, tag) for tag in tags]

    if modify.status is not None:
        dbuser.status = modify.status

    # Limit updates: None (field absent) = keep; 0 = explicit unlimited.
    if modify.ip_limit is not None:
        dbuser.ip_limit = (modify.ip_limit or None)
    if modify.device_limit is not None:
        dbuser.device_limit = (modify.device_limit or None)
    if modify.download_limit_mbps is not None:
        dbuser.download_limit_mbps = int(modify.download_limit_mbps)
    if modify.upload_limit_mbps is not None:
        dbuser.upload_limit_mbps = int(modify.upload_limit_mbps)

    if modify.data_limit is not None:
        # Governance: the admin's allocation budget must still hold.
        _check_user_update_limits(db, dbuser, modify.data_limit or None)
        dbuser.data_limit = (modify.data_limit or None)
        if dbuser.status not in (UserStatus.expired, UserStatus.disabled):
            if not dbuser.data_limit or dbuser.used_traffic < dbuser.data_limit:
                if dbuser.status != UserStatus.on_hold:
                    dbuser.status = UserStatus.active

                for percent in sorted(NOTIFY_REACHED_USAGE_PERCENT, reverse=True):
                    if not dbuser.data_limit or (calculate_usage_percent(
                            dbuser.used_traffic, dbuser.data_limit) < percent):
                        reminder = get_notification_reminder(db, dbuser.id, ReminderType.data_usage, threshold=percent)
                        if reminder:
                            delete_notification_reminder(db, reminder)

            else:
                dbuser.status = UserStatus.limited

    if modify.expire is not None:
        # f-reseller-policy-1: duration cap / admin-expiry clamp on edits
        # (may rewrite modify.expire before it lands).
        _enforce_reseller_update_policy(db, dbuser, modify)
        dbuser.expire = (modify.expire or None)
        if dbuser.status in (UserStatus.active, UserStatus.expired):
            if not dbuser.expire or dbuser.expire > datetime.utcnow().timestamp():
                dbuser.status = UserStatus.active
                for days_left in sorted(NOTIFY_DAYS_LEFT):
                    if not dbuser.expire or (calculate_expiration_days(
                            dbuser.expire) > days_left):
                        reminder = get_notification_reminder(
                            db, dbuser.id, ReminderType.expiration_date, threshold=days_left)
                        if reminder:
                            delete_notification_reminder(db, reminder)
            else:
                dbuser.status = UserStatus.expired

    if modify.note is not None:
        dbuser.note = modify.note or None

    if modify.data_limit_reset_strategy is not None:
        dbuser.data_limit_reset_strategy = modify.data_limit_reset_strategy.value

    if modify.on_hold_timeout is not None:
        dbuser.on_hold_timeout = modify.on_hold_timeout

    if modify.on_hold_expire_duration is not None:
        dbuser.on_hold_expire_duration = modify.on_hold_expire_duration

    # Issue #14: template link is now patchable. Only when the field was
    # actually sent (model_fields_set) — 0/null detaches, a positive id
    # records the link WITHOUT touching limits (apply-template does that).
    if "template_id" in (getattr(modify, "model_fields_set", None) or set()):
        raw_template = getattr(modify, "template_id", None)
        dbuser.template_id = int(raw_template) if raw_template else None

    if modify.next_plan is not None:
        dbuser.next_plan = NextPlan(
            data_limit=modify.next_plan.data_limit,
            expire=modify.next_plan.expire,
            add_remaining_traffic=modify.next_plan.add_remaining_traffic,
            fire_on_either=modify.next_plan.fire_on_either,
        )
    elif dbuser.next_plan is not None:
        db.delete(dbuser.next_plan)

    dbuser.edit_at = datetime.utcnow()

    db.commit()
    db.refresh(dbuser)
    return dbuser


def reset_user_data_usage(db: Session, dbuser: User) -> User:
    """
    Resets the data usage of a user and logs the reset.

    Args:
        db (Session): Database session.
        dbuser (User): The user object whose data usage is to be reset.

    Returns:
        User: The updated user object.
    """
    usage_log = UserUsageResetLogs(
        user=dbuser,
        used_traffic_at_reset=dbuser.used_traffic,
    )
    db.add(usage_log)

    dbuser.used_traffic = 0
    dbuser.node_usages.clear()
    # (UserStatus.expired or UserStatus.disabled) evaluated to just
    # UserStatus.expired — a single status — so a reset re-activated
    # disabled and on_hold users. Only ``limited`` must become active again:
    # it was limited by the usage that is now zero.
    if dbuser.status not in (UserStatus.expired.value, UserStatus.disabled.value,
                             UserStatus.on_hold.value):
        dbuser.status = UserStatus.active.value

    if dbuser.next_plan:
        db.delete(dbuser.next_plan)
        dbuser.next_plan = None
    db.add(dbuser)

    db.commit()
    db.refresh(dbuser)
    return dbuser


def reset_user_by_next(db: Session, dbuser: User) -> User:
    """
    Resets the data usage of a user based on next user.

    Args:
        db (Session): Database session.
        dbuser (User): The user object whose data usage is to be reset.

    Returns:
        User: The updated user object.
    """

    if (dbuser.next_plan is None):
        return

    usage_log = UserUsageResetLogs(
        user=dbuser,
        used_traffic_at_reset=dbuser.used_traffic,
    )
    db.add(usage_log)

    dbuser.node_usages.clear()
    dbuser.status = UserStatus.active.value

    dbuser.data_limit = dbuser.next_plan.data_limit + \
        (0 if dbuser.next_plan.add_remaining_traffic else dbuser.data_limit - dbuser.used_traffic)
    dbuser.expire = dbuser.next_plan.expire

    dbuser.used_traffic = 0
    db.delete(dbuser.next_plan)
    dbuser.next_plan = None
    db.add(dbuser)

    db.commit()
    db.refresh(dbuser)
    return dbuser


def revoke_user_sub(db: Session, dbuser: User) -> User:
    """
    Revokes the subscription of a user and updates proxies settings.

    Issue #7: the old body generated fresh credentials (``settings.revoke()``)
    and then saved them through ``update_user()``, whose Zagros-added guard
    copies the EXISTING id/password back over whatever was passed in — so the
    rotation was thrown away and only ``sub_revoked_at`` survived. The config
    credentials (UUID/password) stayed valid forever. The new credentials are
    now written straight onto the proxy rows (exactly like the per-protocol
    ``revoke_credential`` endpoint does), so revoking the subscription really
    cuts off the shared configs.

    Args:
        db (Session): Database session.
        dbuser (User): The user object whose subscription is to be revoked.

    Returns:
        User: The updated user object.
    """
    from app.models.proxy import ProxySettings

    dbuser.sub_revoked_at = datetime.utcnow()

    for dbproxy in list(dbuser.proxies):
        proxy_type = getattr(dbproxy.type, "value", dbproxy.type)
        settings = ProxySettings.from_dict(proxy_type, dict(dbproxy.settings or {}))
        settings.revoke()  # new uuid / password
        dbproxy.settings = settings.dict(no_obj=True)
        db.add(dbproxy)

    db.commit()
    db.refresh(dbuser)
    return dbuser


def update_user_sub(db: Session, dbuser: User, user_agent: str) -> User:
    """
    Updates the user's subscription details.

    Args:
        db (Session): Database session.
        dbuser (User): The user object whose subscription is to be updated.
        user_agent (str): The user agent string to update.

    Returns:
        User: The updated user object.
    """
    dbuser.sub_updated_at = datetime.utcnow()
    dbuser.sub_last_user_agent = user_agent

    db.commit()
    db.refresh(dbuser)
    return dbuser


def reset_all_users_data_usage(db: Session, admin: Optional[Admin] = None):
    """
    Resets the data usage for all users or users under a specific admin.

    Args:
        db (Session): Database session.
        admin (Optional[Admin]): Admin to filter users by, if any.
    """
    query = get_user_queryset(db)

    if admin:
        query = query.filter(User.admin == admin)

    for dbuser in query.all():
        dbuser.used_traffic = 0
        if dbuser.status not in [UserStatus.on_hold, UserStatus.expired, UserStatus.disabled]:
            dbuser.status = UserStatus.active
        dbuser.usage_logs.clear()
        dbuser.node_usages.clear()
        if dbuser.next_plan:
            db.delete(dbuser.next_plan)
            dbuser.next_plan = None
        db.add(dbuser)

    db.commit()


def disable_all_active_users(db: Session, admin: Optional[Admin] = None):
    """
    Disable all active users or users under a specific admin.

    Args:
        db (Session): Database session.
        admin (Optional[Admin]): Admin to filter users by, if any.
    """
    query = db.query(User).filter(User.status.in_((UserStatus.active, UserStatus.on_hold)))
    if admin:
        query = query.filter(User.admin == admin)

    query.update({User.status: UserStatus.disabled, User.last_status_change: datetime.utcnow()}, synchronize_session=False)

    db.commit()


def activate_all_disabled_users(db: Session, admin: Optional[Admin] = None):
    """
    Activate all disabled users or users under a specific admin.

    Args:
        db (Session): Database session.
        admin (Optional[Admin]): Admin to filter users by, if any.
    """
    query_for_active_users = db.query(User).filter(User.status == UserStatus.disabled)
    query_for_on_hold_users = db.query(User).filter(
        and_(
            User.status == UserStatus.disabled, User.expire.is_(
                None), User.on_hold_expire_duration.isnot(None), User.online_at.is_(None)
        ))
    if admin:
        query_for_active_users = query_for_active_users.filter(User.admin == admin)
        query_for_on_hold_users = query_for_on_hold_users.filter(User.admin == admin)

    query_for_on_hold_users.update(
        {User.status: UserStatus.on_hold, User.last_status_change: datetime.utcnow()}, synchronize_session=False)
    query_for_active_users.update(
        {User.status: UserStatus.active, User.last_status_change: datetime.utcnow()}, synchronize_session=False)

    db.commit()


def autodelete_expired_users(db: Session,
                             include_limited_users: bool = False) -> List[User]:
    """
    Deletes expired (optionally also limited) users whose auto-delete time has passed.

    Args:
        db (Session): Database session
        include_limited_users (bool, optional): Whether to delete limited users as well.
            Defaults to False.

    Returns:
        list[User]: List of deleted users.
    """
    target_status = (
        [UserStatus.expired] if not include_limited_users
        else [UserStatus.expired, UserStatus.limited]
    )

    auto_delete = coalesce(User.auto_delete_in_days, USERS_AUTODELETE_DAYS)

    query = db.query(
        User, auto_delete,  # Use global auto-delete days as fallback
    ).filter(
        auto_delete >= 0,  # Negative values prevent auto-deletion
        User.status.in_(target_status),
    ).options(joinedload(User.admin))

    # Known limitation (documented, not a pending task): the time filter is
    # applied in Python rather than in SQL. The job batches a bounded
    # candidate set, so the post-filter is correct and cheap; pushing the
    # comparison into SQL is deferred because sqlite/MySQL/PostgreSQL
    # disagree on datetime arithmetic — a wrong cross-dialect port would
    # silently delete users at the wrong time.
    expired_users = [
        user
        for (user, auto_delete) in query
        if user.last_status_change + timedelta(days=auto_delete) <= datetime.utcnow()
    ]

    if expired_users:
        remove_users(db, expired_users)

    return expired_users


def get_all_users_usages(
        db: Session, admin: Admin, start: datetime, end: datetime
) -> List[UserUsageResponse]:
    """
    Retrieves usage data for all users associated with an admin within a specified time range.

    This function calculates the total traffic used by users across different nodes,
    including a "Master" node that represents the main core.

    Args:
        db (Session): Database session for querying.
        admin (Admin): The admin user for which to retrieve user usage data.
        start (datetime): The start date and time of the period to consider.
        end (datetime): The end date and time of the period to consider.

    Returns:
        List[UserUsageResponse]: A list of UserUsageResponse objects, each representing
        the usage data for a specific node or the main core.
    """
    usages = {0: UserUsageResponse(  # Main Core
        node_id=None,
        node_name="Master",
        used_traffic=0
    )}

    for node in db.query(Node).all():
        usages[node.id] = UserUsageResponse(
            node_id=node.id,
            node_name=node.name,
            used_traffic=0
        )

    admin_users = set(user.id for user in get_users(db=db, admins=admin))

    cond = and_(
        NodeUserUsage.created_at >= start,
        NodeUserUsage.created_at <= end,
        NodeUserUsage.user_id.in_(admin_users)
    )

    for v in db.query(NodeUserUsage).filter(cond):
        try:
            usages[v.node_id or 0].used_traffic += v.used_traffic
        except KeyError:
            pass

    return list(usages.values())


def update_user_status(db: Session, dbuser: User, status: UserStatus) -> User:
    """
    Updates a user's status and records the time of change.

    Args:
        db (Session): Database session.
        dbuser (User): The user to update.
        status (UserStatus): The new status.

    Returns:
        User: The updated user object.
    """
    dbuser.status = status
    dbuser.last_status_change = datetime.utcnow()
    db.commit()
    db.refresh(dbuser)
    return dbuser


def set_owner(db: Session, dbuser: User, admin: Admin) -> User:
    """
    Sets the owner (admin) of a user.

    Args:
        db (Session): Database session.
        dbuser (User): The user object whose owner is to be set.
        admin (Admin): The admin to set as owner.

    Returns:
        User: The updated user object.
    """
    dbuser.admin = admin
    db.commit()
    db.refresh(dbuser)
    return dbuser


def start_user_expire(db: Session, dbuser: User) -> User:
    """
    Starts the expiration timer for a user.

    Args:
        db (Session): Database session.
        dbuser (User): The user object whose expiration timer is to be started.

    Returns:
        User: The updated user object.
    """
    expire = int(datetime.utcnow().timestamp()) + dbuser.on_hold_expire_duration
    dbuser.expire = expire
    dbuser.on_hold_expire_duration = None
    dbuser.on_hold_timeout = None
    db.commit()
    db.refresh(dbuser)
    return dbuser


def get_system_usage(db: Session) -> System:
    """
    Retrieves system usage information.

    Args:
        db (Session): Database session.

    Returns:
        System: System usage information.
    """
    return db.query(System).first()


def get_jwt_secret_key(db: Session) -> str | None:
    """
    Retrieves the JWT secret key.

    Args:
        db (Session): Database session.

    Returns:
        str | None: JWT secret key, or ``None`` when the row has not been
        seeded yet (the ``init_jwt_table`` migration inserts it). Returning
        ``None`` instead of dereferencing it lets the caller explain what to
        do, instead of dying on an 'NoneType has no attribute' traceback.
    """
    row = db.query(JWT).first()
    return None if row is None else row.secret_key


def get_tls_certificate(db: Session) -> TLS:
    """
    Retrieves the TLS certificate.

    Args:
        db (Session): Database session.

    Returns:
        TLS: TLS certificate information.
    """
    return db.query(TLS).first()


def get_admin(db: Session, username: str) -> Admin:
    """
    Retrieves an admin by username.

    Args:
        db (Session): Database session.
        username (str): The username of the admin.

    Returns:
        Admin: The admin object.
    """
    return db.query(Admin).filter(Admin.username == username).first()


def _dump_perms(v) -> str | None:
    import json as _json
    return _json.dumps(v) if v is not None else None


def create_admin(db: Session, admin: AdminCreate) -> Admin:
    """
    Creates a new admin in the database.

    Args:
        db (Session): Database session.
        admin (AdminCreate): The admin creation data.

    Returns:
        Admin: The created admin object.
    """
    dbadmin = Admin(
        username=admin.username,
        hashed_password=admin.hashed_password,
        is_sudo=admin.is_sudo,
        permissions=_dump_perms(getattr(admin, "permissions", None)),
        telegram_id=admin.telegram_id if admin.telegram_id else None,
        discord_webhook=admin.discord_webhook if admin.discord_webhook else None,
        max_users=(admin.max_users or None),
        expire_at=admin.expire_at,
        traffic_alloc_limit=(admin.traffic_alloc_limit or None),
        traffic_consume_limit=(admin.traffic_consume_limit or None),
        allowed_template_ids=_dump_template_ids(
            getattr(admin, "allowed_template_ids", None)),
        max_user_duration_days=(
            int(admin.max_user_duration_days)
            if getattr(admin, "max_user_duration_days", None) else None),
        clamp_user_expiry=getattr(admin, "clamp_user_expiry", None),
    )
    db.add(dbadmin)
    db.commit()
    db.refresh(dbadmin)
    return dbadmin


def _apply_governance_fields(dbadmin: Admin, modified_admin) -> None:
    """Apply the governance fields with explicit-presence semantics:
    field absent from the payload -> keep; present-but-falsy -> clear;
    positive value -> set."""
    fields_set = getattr(modified_admin, "model_fields_set", set()) or set()
    for field, column in (
        ("max_users", "max_users"),
        ("expire_at", "expire_at"),
        ("traffic_alloc_limit", "traffic_alloc_limit"),
        ("traffic_consume_limit", "traffic_consume_limit"),
        ("max_user_duration_days", "max_user_duration_days"),
    ):
        if field not in fields_set:
            continue
        value = getattr(modified_admin, field, None)
        if column == "expire_at":
            setattr(dbadmin, column, value or None)
        else:
            setattr(dbadmin, column, (int(value) if value and value > 0 else None))
    # f-reseller-policy-1: list/bool policy fields — present = replace.
    if "allowed_template_ids" in fields_set:
        dbadmin.allowed_template_ids = _dump_template_ids(
            getattr(modified_admin, "allowed_template_ids", None))
    if "clamp_user_expiry" in fields_set:
        dbadmin.clamp_user_expiry = (
            bool(modified_admin.clamp_user_expiry)
            if modified_admin.clamp_user_expiry is not None else None)


def update_admin(db: Session, dbadmin: Admin, modified_admin: AdminModify) -> Admin:
    """
    Updates an admin's details.

    Args:
        db (Session): Database session.
        dbadmin (Admin): The admin object to be updated.
        modified_admin (AdminModify): The modified admin data.

    Returns:
        Admin: The updated admin object.
    """
    # f-panel-5: is_sudo is a REQUIRED bool on AdminModify — honoring only
    # truthy values made sudo a one-way door (no demotion was ever stored).
    dbadmin.is_sudo = modified_admin.is_sudo
    if "permissions" in modified_admin.model_fields_set:
        dbadmin.permissions = _dump_perms(modified_admin.permissions)
    if modified_admin.password is not None and dbadmin.hashed_password != modified_admin.hashed_password:
        dbadmin.hashed_password = modified_admin.hashed_password
        dbadmin.password_reset_at = datetime.utcnow()
    if modified_admin.telegram_id:
        dbadmin.telegram_id = modified_admin.telegram_id
    if modified_admin.discord_webhook:
        dbadmin.discord_webhook = modified_admin.discord_webhook
    _apply_governance_fields(dbadmin, modified_admin)

    db.commit()
    db.refresh(dbadmin)
    return dbadmin


def partial_update_admin(db: Session, dbadmin: Admin, modified_admin: AdminPartialModify) -> Admin:
    """
    Partially updates an admin's details.

    Args:
        db (Session): Database session.
        dbadmin (Admin): The admin object to be updated.
        modified_admin (AdminPartialModify): The modified admin data.

    Returns:
        Admin: The updated admin object.
    """
    if modified_admin.is_sudo is not None:
        dbadmin.is_sudo = modified_admin.is_sudo
    if modified_admin.password is not None and dbadmin.hashed_password != modified_admin.hashed_password:
        dbadmin.hashed_password = modified_admin.hashed_password
        dbadmin.password_reset_at = datetime.utcnow()
    if modified_admin.telegram_id is not None:
        dbadmin.telegram_id = modified_admin.telegram_id
    if modified_admin.discord_webhook is not None:
        dbadmin.discord_webhook = modified_admin.discord_webhook
    _apply_governance_fields(dbadmin, modified_admin)

    db.commit()
    db.refresh(dbadmin)
    return dbadmin


def remove_admin(db: Session, dbadmin: Admin) -> Admin:
    """
    Removes an admin from the database.

    Args:
        db (Session): Database session.
        dbadmin (Admin): The admin object to be removed.

    Returns:
        Admin: The removed admin object.
    """
    db.delete(dbadmin)
    db.commit()
    return dbadmin


def get_admin_by_id(db: Session, id: int) -> Admin:
    """
    Retrieves an admin by their ID.

    Args:
        db (Session): Database session.
        id (int): The ID of the admin.

    Returns:
        Admin: The admin object.
    """
    return db.query(Admin).filter(Admin.id == id).first()


def get_admin_by_telegram_id(db: Session, telegram_id: int) -> Admin:
    """
    Retrieves an admin by their Telegram ID.

    Args:
        db (Session): Database session.
        telegram_id (int): The Telegram ID of the admin.

    Returns:
        Admin: The admin object.
    """
    return db.query(Admin).filter(Admin.telegram_id == telegram_id).first()


def get_admins(db: Session,
               offset: Optional[int] = None,
               limit: Optional[int] = None,
               username: Optional[str] = None) -> List[Admin]:
    """
    Retrieves a list of admins with optional filters and pagination.

    Args:
        db (Session): Database session.
        offset (Optional[int]): The number of records to skip (for pagination).
        limit (Optional[int]): The maximum number of records to return.
        username (Optional[str]): The username to filter by.

    Returns:
        List[Admin]: A list of admin objects.
    """
    query = db.query(Admin)
    if username:
        query = query.filter(Admin.username.ilike(f'%{username}%'))
    if offset:
        query = query.offset(offset)
    if limit:
        query = query.limit(limit)
    admins = query.all()
    # Attach governance aggregates as plain attributes — the pydantic
    # response model (from_attributes) picks them up for the dashboard.
    for dbadmin in admins:
        counts = db.query(
            func.count(User.id),
            func.coalesce(func.sum(User.data_limit), 0),
            func.coalesce(func.sum(User.used_traffic), 0),
        ).filter(User.admin_id == dbadmin.id).one()
        past = db.query(func.coalesce(func.sum(UserUsageResetLogs.used_traffic_at_reset), 0)) \
            .join(User, User.id == UserUsageResetLogs.user_id) \
            .filter(User.admin_id == dbadmin.id).scalar()
        dbadmin.users_count = int(counts[0] or 0)
        dbadmin.users_allocated_traffic = int(counts[1] or 0)
        dbadmin.users_lifetime_usage = int(counts[2] or 0) + int(past or 0)
    return admins


def reset_admin_usage(db: Session, dbadmin: Admin) -> int:
    """
    Retrieves an admin's usage by their username.
    Args:
        db (Session): Database session.
        dbadmin (Admin): The admin object to be updated.
    Returns:
        Admin: The updated admin.
    """
    if (dbadmin.users_usage == 0):
        return dbadmin

    usage_log = AdminUsageLogs(
        admin=dbadmin,
        used_traffic_at_reset=dbadmin.users_usage
    )
    db.add(usage_log)
    dbadmin.users_usage = 0

    db.commit()
    db.refresh(dbadmin)
    return dbadmin


def create_user_template(db: Session, user_template: UserTemplateCreate) -> UserTemplate:
    """
    Creates a new user template in the database.

    Args:
        db (Session): Database session.
        user_template (UserTemplateCreate): The user template creation data.

    Returns:
        UserTemplate: The created user template object.
    """
    inbound_tags: List[str] = []
    for _, i in user_template.inbounds.items():
        inbound_tags.extend(i)
    # f-tplsel-1: the operator's selection is stored VERBATIM (protocol →
    # tags, [] = wildcard) — the association rows below stay best-effort for
    # older readers, but querying them against the live xray registry on
    # every read zeroed templates on panels whose xray core was not running.
    from app.models.user_template import _normalize_inbounds

    dbuser_template = UserTemplate(
        name=user_template.name,
        data_limit=user_template.data_limit,
        expire_duration=user_template.expire_duration,
        username_prefix=user_template.username_prefix,
        username_suffix=user_template.username_suffix,
        core_access=user_template.core_access,
        inbounds_json=_normalize_inbounds(user_template.inbounds),
        inbounds=db.query(ProxyInbound).filter(ProxyInbound.tag.in_(inbound_tags)).all()
    )
    db.add(dbuser_template)
    db.commit()
    db.refresh(dbuser_template)
    return dbuser_template


def update_user_template(
        db: Session, dbuser_template: UserTemplate, modified_user_template: UserTemplateModify) -> UserTemplate:
    """
    Updates a user template's details.

    Args:
        db (Session): Database session.
        dbuser_template (UserTemplate): The user template object to be updated.
        modified_user_template (UserTemplateModify): The modified user template data.

    Returns:
        UserTemplate: The updated user template object.
    """
    if modified_user_template.name is not None:
        dbuser_template.name = modified_user_template.name
    if modified_user_template.data_limit is not None:
        dbuser_template.data_limit = modified_user_template.data_limit
    if modified_user_template.expire_duration is not None:
        dbuser_template.expire_duration = modified_user_template.expire_duration
    if modified_user_template.username_prefix is not None:
        dbuser_template.username_prefix = modified_user_template.username_prefix
    if modified_user_template.username_suffix is not None:
        dbuser_template.username_suffix = modified_user_template.username_suffix
    if modified_user_template.core_access is not None:
        dbuser_template.core_access = modified_user_template.core_access or None

    # f-tplsel-1: ALWAYS overwrite the verbatim selection — an empty dict is
    # the "all xray inbounds" wildcard and must replace a previous concrete
    # selection (the old `if modified_user_template.inbounds:` guard made
    # the wildcard unpersistable and kept stale tags alive).
    from app.models.user_template import _normalize_inbounds

    dbuser_template.inbounds_json = _normalize_inbounds(
        modified_user_template.inbounds)

    if modified_user_template.inbounds:
        inbound_tags: List[str] = []
        for _, i in modified_user_template.inbounds.items():
            inbound_tags.extend(i)
        dbuser_template.inbounds = db.query(ProxyInbound).filter(ProxyInbound.tag.in_(inbound_tags)).all()
    else:
        dbuser_template.inbounds = []

    db.commit()
    db.refresh(dbuser_template)
    return dbuser_template


def remove_user_template(db: Session, dbuser_template: UserTemplate):
    """
    Removes a user template from the database.

    Issue #15: users created from a template keep its id after the template
    is deleted (a stale id means "template was removed"). On SQLite a plain
    INTEGER PRIMARY KEY reuses the highest deleted rowid, so the NEXT
    template created received the same id and those old users silently
    became bound to an unrelated template (its users_count included them and
    a template sync rewrote their quota/expiry/access). Clearing the link at
    delete time makes a reused id unfindable — and also protects MySQL/
    MariaDB pre-8.0, whose AUTO_INCREMENT counter is not persisted across a
    restart after deleting the highest row.

    Args:
        db (Session): Database session.
        dbuser_template (UserTemplate): The user template object to be removed.
    """
    db.query(User).filter(User.template_id == dbuser_template.id).update(
        {User.template_id: None}, synchronize_session=False
    )
    db.delete(dbuser_template)
    db.commit()


def get_user_template(db: Session, user_template_id: int) -> UserTemplate:
    """
    Retrieves a user template by its ID.

    Args:
        db (Session): Database session.
        user_template_id (int): The ID of the user template.

    Returns:
        UserTemplate: The user template object.
    """
    return db.query(UserTemplate).filter(UserTemplate.id == user_template_id).first()


def get_user_templates(
        db: Session, offset: Union[int, None] = None, limit: Union[int, None] = None) -> List[UserTemplate]:
    """
    Retrieves a list of user templates with optional pagination.

    Args:
        db (Session): Database session.
        offset (Union[int, None]): The number of records to skip (for pagination).
        limit (Union[int, None]): The maximum number of records to return.

    Returns:
        List[UserTemplate]: A list of user template objects.
    """
    dbuser_templates = db.query(UserTemplate)
    if offset:
        dbuser_templates = dbuser_templates.offset(offset)
    if limit:
        dbuser_templates = dbuser_templates.limit(limit)

    return dbuser_templates.all()


def create_notification_reminder(
        db: Session, reminder_type: ReminderType, expires_at: datetime, user_id: int, threshold: Optional[int] = None) -> NotificationReminder:
    """
    Creates a new notification reminder.

    Args:
        db (Session): The database session.
        reminder_type (ReminderType): The type of reminder.
        expires_at (datetime): The expiration time of the reminder.
        user_id (int): The ID of the user associated with the reminder.
        threshold (Optional[int]): The threshold value to check for (e.g., days left or usage percent).

    Returns:
        NotificationReminder: The newly created NotificationReminder object.
    """
    reminder = NotificationReminder(type=reminder_type, expires_at=expires_at, user_id=user_id)
    if threshold is not None:
        reminder.threshold = threshold
    db.add(reminder)
    db.commit()
    db.refresh(reminder)
    return reminder


def get_notification_reminder(
        db: Session, user_id: int, reminder_type: ReminderType, threshold: Optional[int] = None
) -> Union[NotificationReminder, None]:
    """
    Retrieves a notification reminder for a user.

    Args:
        db (Session): The database session.
        user_id (int): The ID of the user.
        reminder_type (ReminderType): The type of reminder to retrieve.
        threshold (Optional[int]): The threshold value to check for (e.g., days left or usage percent).

    Returns:
        Union[NotificationReminder, None]: The NotificationReminder object if found and not expired, None otherwise.
    """
    query = db.query(NotificationReminder).filter(
        NotificationReminder.user_id == user_id,
        NotificationReminder.type == reminder_type
    )

    # If a threshold is provided, filter for reminders with this threshold
    if threshold is not None:
        query = query.filter(NotificationReminder.threshold == threshold)

    reminder = query.first()

    if reminder is None:
        return None

    # Check if the reminder has expired
    if reminder.expires_at and reminder.expires_at < datetime.utcnow():
        db.delete(reminder)
        db.commit()
        return None

    return reminder


def delete_notification_reminder_by_type(
        db: Session, user_id: int, reminder_type: ReminderType, threshold: Optional[int] = None
) -> None:
    """
    Deletes a notification reminder for a user based on the reminder type and optional threshold.

    Args:
        db (Session): The database session.
        user_id (int): The ID of the user.
        reminder_type (ReminderType): The type of reminder to delete.
        threshold (Optional[int]): The threshold to delete (e.g., days left or usage percent). If not provided, deletes all reminders of that type.
    """
    stmt = delete(NotificationReminder).where(
        NotificationReminder.user_id == user_id,
        NotificationReminder.type == reminder_type
    )

    # If a threshold is provided, include it in the filter
    if threshold is not None:
        stmt = stmt.where(NotificationReminder.threshold == threshold)

    db.execute(stmt)
    db.commit()


def delete_notification_reminder(db: Session, dbreminder: NotificationReminder) -> None:
    """
    Deletes a specific notification reminder.

    Args:
        db (Session): The database session.
        dbreminder (NotificationReminder): The NotificationReminder object to delete.
    """
    db.delete(dbreminder)
    db.commit()
    return


def count_online_users(db: Session, within_seconds: int = 90):
    """Users whose ``online_at`` falls inside the presence window.

    The window is SECONDS, not hours, and defaults to the same 90s the rest
    of the panel uses (platform totals and the multi-core presence
    endpoint). A 24h window answered "who connected today", which the
    Overview then displayed under the label "Online now".
    """
    cutoff = datetime.utcnow() - timedelta(seconds=within_seconds)
    query = db.query(func.count(User.id)).filter(User.online_at.isnot(
        None), User.online_at >= cutoff)
    return query.scalar()
