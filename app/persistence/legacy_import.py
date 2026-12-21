"""Write imported users into the store the panel actually manages.

The migration pipeline imported users into the *platform* database, reported
``users_migrated: 338``, and the operator saw an unchanged user list. Both
sides were telling the truth: the rows existed — just not in the database the
panel's user management runs on.

The panel still keeps users where Marzban kept them (``app.db``: ``users`` +
``proxies``, the tables behind ``/api/users``, subscriptions and config
generation). An import that only writes the platform side produces a user that
cannot be listed, edited, delivered or billed — a success that yields nothing.

So this module writes that half. It is deliberately separate from the
platform-side migration: two stores, two shapes, one snapshot feeding both.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.models.proxy import ProxyTypes
from app.models.user import UserStatus

logger = logging.getLogger(__name__)

# Protocols the legacy store can represent. A Marzban/3x-ui client on anything
# else (hysteria2, tuic, …) cannot be turned into a proxy row here, and saying
# so is better than dropping it silently.
SUPPORTED_PROTOCOLS: frozenset[str] = frozenset(p.value for p in ProxyTypes)


def _normalize_method(settings: dict[str, Any]) -> dict[str, Any]:
    """Canonicalize the Shadowsocks cipher in-place.

    Legacy Marzban archives (and 3x-ui exports) commonly spell the cipher
    ``chacha20-poly1305``; the panel's settings enum only accepts
    ``chacha20-ietf-poly1305`` and one raw-alias row 500s the whole users
    list, so the cipher is normalized here at import time. ``method`` only
    ever appears on Shadowsocks settings, so any payload carrying it is
    safe to touch.
    """
    if isinstance(settings, dict) and "method" in settings:
        from app.models.proxy import canonical_ss_method

        settings["method"] = (canonical_ss_method(settings["method"])
                              or "chacha20-ietf-poly1305")
    return settings


def _as_settings(value: Any) -> dict[str, Any]:
    """Proxy settings as a mapping.

    Marzban (and 3x-ui) keep settings in a JSON *text* column, so the reader
    hands back a string. Stored as a string, the panel's response model
    rejects the row and ``/api/users`` answers 500 — the import looks fine and
    the user list is simply unreachable.
    """
    if isinstance(value, dict):
        return _normalize_method(dict(value))
    if isinstance(value, (bytes, bytearray)):
        value = value.decode("utf-8", "replace")
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except (ValueError, TypeError):
            return {}
        return _normalize_method(parsed) if isinstance(parsed, dict) else {}
    return {}


def protocol_supported(name: Any) -> bool:
    return str(name or "").strip().lower() in SUPPORTED_PROTOCOLS


def _coerce_status(raw: Any) -> UserStatus:
    try:
        return UserStatus(str(raw or "active").strip().lower())
    except ValueError:
        return UserStatus.active


VALID_RESET_STRATEGIES = frozenset({"no_reset", "day", "week", "month", "year"})


def _coerce_strategy(raw: Any) -> str:
    """An unrecognised reset strategy must not become a failed INSERT."""
    value = str(raw or "no_reset").strip().lower()
    return value if value in VALID_RESET_STRATEGIES else "no_reset"


def _as_dt(value: Any) -> datetime | None:
    """Source panels store DATETIME strings (Marzban) or epochs; normalise."""
    if value in (None, "", 0):
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=None) if value.tzinfo else value
    text = str(value).strip()
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        pass
    try:
        return datetime.utcfromtimestamp(int(text))
    except (ValueError, OSError, OverflowError):
        return None


def _as_int(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _proxy_exclusions(proxy: dict[str, Any]) -> list[str]:
    """Inbound tags a snapshot proxy must be LIMITED to — i.e. the OTHER
    listeners of its protocol, computed by the 3x-ui reader from the source's
    ``client_inbounds`` links (empty = the classic Marzban 'serve every
    inbound of the protocol')."""
    out: list[str] = []
    for tag in (proxy.get("excluded_inbounds") or []):
        tag = str(tag).strip()
        if tag and tag not in out:
            out.append(tag)
    return out


def _attach_exclusions(session, proxy_row, tags: list[str]) -> int:
    """Attach the exclusion rows to a freshly built :class:`Proxy`.

    Exclusions name listener TAGS, and the legacy store references them
    through ``ProxyInbound`` rows. The rows are created on demand (same
    ``get_or_create_inbound`` the panel uses everywhere), so the association
    survives even when this run imports the users BEFORE the listeners of the
    archive are materialized on the core — the materializer then reuses the
    very same tag rows. One bad tag must never fail the user's import.
    """
    from app.db.crud import get_or_create_inbound

    attached = 0
    for tag in tags:
        try:
            proxy_row.excluded_inbounds.append(get_or_create_inbound(session, tag))
            attached += 1
        except Exception as exc:  # noqa: BLE001 — keep importing the rest
            logger.warning("import: exclusion %s for %s not attached: %s",
                           tag, proxy_row.type, exc)
    return attached


def _admin_hash(entry: dict[str, Any]) -> str:
    """The hash to store for an imported admin row.

    bcrypt (Marzban's own scheme) is kept byte-for-byte so the admin keeps the
    password they already had; a source whose hashing we cannot verify arrives
    with a generated password and gets a real hash instead of an unusable row.
    """
    from app.persistence.migration import is_verifiable_hash

    generated = entry.get("generated_password")
    if generated:
        from app.utils.passwords import hash_password

        return hash_password(str(generated))
    stored = str(entry.get("password_hash") or entry.get("hashed_password") or "").strip()
    return stored if is_verifiable_hash(stored) else ""


def import_admins(snapshot: Any, session_factory, *, dry_run: bool = False) -> dict[str, Any]:
    """Mirror the source's admins into the panel's OWN ``admins`` table.

    The platform-side migration already imported them, and that is where the
    operator saw the account — but the legacy store is what owns the users
    (``users.admin_id``), the login session and the per-admin usage counters.
    Without these rows every imported user has no owner and no imported admin
    can sign in.
    """
    from app.db.models import Admin

    report: dict[str, Any] = {"created": 0, "skipped_existing": 0,
                              "admin_ids": {}, "warnings": []}
    entries = list(getattr(snapshot, "admins", None) or [])
    if not entries:
        return report
    with session_factory() as session:
        existing = {str(row.username).lower(): row for row in session.query(Admin).all()}
        for entry in entries:
            username = str(entry.get("username") or "").strip()
            if not username:
                continue
            row = existing.get(username.lower())
            if row is not None:
                report["skipped_existing"] += 1
                report["admin_ids"][entry.get("id")] = row.id
                continue
            if dry_run:
                report["created"] += 1
                continue
            hashed = _admin_hash(entry)
            if not hashed:
                report["warnings"].append(
                    f"admin '{username}' has no usable password hash and was not imported")
                continue
            row = Admin(
                username=username[:34],
                hashed_password=hashed,
                is_sudo=bool(entry.get("is_sudo")),
                telegram_id=entry.get("telegram_id"),
            )
            session.add(row)
            try:
                session.commit()
            except IntegrityError:
                session.rollback()
                report["skipped_existing"] += 1
                row = session.query(Admin).filter(
                    Admin.username == username[:34]).first()
                if row is not None:
                    report["admin_ids"][entry.get("id")] = row.id
                continue
            existing[username.lower()] = row
            report["created"] += 1
            report["admin_ids"][entry.get("id")] = row.id
    return report


def import_usage_reset_logs(snapshot: Any, session_factory, *,
                            dry_run: bool = False) -> dict[str, Any]:
    """Carry the source's reset ledger — i.e. the users' LIFETIME usage.

    ``used_traffic`` is only the CURRENT cycle; the panel derives lifetime as
    ``used_traffic + sum(user_usage_logs.used_traffic_at_reset)``. Importing
    the users without the ledger is how a 500 GB user arrived showing 12 GB.

    Rows whose ``user_id`` is NULL carry no owner (Marzban writes them when a
    user is deleted) and cannot be attributed — they are counted, never
    guessed. Attribution is by the source's user id, and re-running the import
    cannot duplicate a row.
    """
    from sqlalchemy import select

    from app.db.models import User as LegacyUser
    from app.db.models import UserUsageResetLogs

    report: dict[str, Any] = {"imported": 0, "skipped_no_user": 0,
                              "skipped_unknown_user": 0, "skipped_duplicate": 0,
                              "warnings": []}
    rows = list(getattr(snapshot, "usage_reset_logs", None) or [])
    if not rows:
        return report
    by_source_id = {str(u.get("id")): str(u.get("username") or "").strip().lower()
                    for u in (getattr(snapshot, "users", None) or [])}
    with session_factory() as session:
        legacy_ids = {str(name).lower(): uid for uid, name
                      in session.execute(select(LegacyUser.id, LegacyUser.username)).all()}
        for row in rows:
            source_user = row.get("user_id")
            if source_user in (None, ""):
                report["skipped_no_user"] += 1
                continue
            username = by_source_id.get(str(source_user))
            user_id = legacy_ids.get(username or "")
            if user_id is None:
                report["skipped_unknown_user"] += 1
                continue
            used = _as_int(row.get("used_traffic_at_reset"))
            if used is None:
                report["skipped_unknown_user"] += 1
                continue
            reset_at = _as_dt(row.get("reset_at"))
            duplicate = session.execute(
                select(UserUsageResetLogs.id).where(
                    UserUsageResetLogs.user_id == user_id,
                    UserUsageResetLogs.used_traffic_at_reset == used,
                    UserUsageResetLogs.reset_at == reset_at,
                ).limit(1)
            ).first()
            if duplicate is not None:
                report["skipped_duplicate"] += 1
                continue
            if dry_run:
                report["imported"] += 1
                continue
            session.add(UserUsageResetLogs(user_id=user_id,
                                           used_traffic_at_reset=used,
                                           reset_at=reset_at))
            report["imported"] += 1
        if not dry_run:
            try:
                session.commit()
            except IntegrityError:
                session.rollback()
                report["warnings"].append(
                    "the usage ledger could not be written in one go — the users "
                    "keep their current-cycle traffic only")
                report["imported"] = 0
    return report


def import_nodes(snapshot: Any, session_factory, *, dry_run: bool = False) -> dict[str, Any]:
    """Mirror the source's nodes into the panel's OWN ``nodes`` table."""
    from app.db.models import Node
    from app.models.node import NodeStatus

    report: dict[str, Any] = {"created": 0, "skipped_existing": 0, "warnings": []}
    entries = list(getattr(snapshot, "nodes", None) or [])
    if not entries:
        return report
    known = {status.value for status in NodeStatus}
    with session_factory() as session:
        existing = {str(row.name).lower() for row in session.query(Node).all()}
        for entry in entries:
            name = str(entry.get("name") or "").strip()
            address = str(entry.get("address") or "").strip()
            if not name or not address:
                report["warnings"].append(
                    f"node id={entry.get('id')} has no name/address and was not imported")
                continue
            if name.lower() in existing:
                report["skipped_existing"] += 1
                continue
            if dry_run:
                report["created"] += 1
                continue
            raw_status = str(entry.get("status") or "").strip().lower()
            status = raw_status if raw_status in known else "connecting"
            row = Node(
                name=name[:256],
                address=address[:256],
                port=_as_int(entry.get("port")) or 62050,
                api_port=_as_int(entry.get("api_port")) or 62051,
                xray_version=(str(entry.get("xray_version"))[:32]
                              if entry.get("xray_version") else None),
                # A restored node has no agent channel here yet; saying
                # "connected" would be a lie the panel then acts on.
                status=NodeStatus(status),
                usage_coefficient=float(entry.get("usage_coefficient") or 1.0),
                uplink=_as_int(entry.get("uplink")) or 0,
                downlink=_as_int(entry.get("downlink")) or 0,
            )
            session.add(row)
            try:
                session.commit()
            except IntegrityError:
                session.rollback()
                report["skipped_existing"] += 1
                continue
            existing.add(name.lower())
            report["created"] += 1
    return report


def import_tls_row(snapshot: Any, session_factory, *, dry_run: bool = False) -> dict[str, Any]:
    """Carry the legacy self-signed TLS pair when the panel has none yet."""
    from app.db.models import TLS

    report: dict[str, Any] = {"imported": 0, "skipped": 0, "warnings": []}
    rows = list(getattr(snapshot, "tls", None) or [])
    if not rows:
        return report
    with session_factory() as session:
        if session.query(TLS.id).first() is not None:
            report["skipped"] = len(rows)
            return report
        for row in rows:
            key = str(row.get("key") or "")
            certificate = str(row.get("certificate") or "")
            if not key or not certificate:
                report["skipped"] += 1
                continue
            if len(key) > 4096 or len(certificate) > 2048:
                report["warnings"].append(
                    "the legacy TLS pair in the source is longer than this panel's "
                    "columns (key 4096 / certificate 2048 chars) and was kept as a "
                    "file instead")
                report["skipped"] += 1
                continue
            if dry_run:
                report["imported"] += 1
                continue
            session.add(TLS(key=key, certificate=certificate))
            report["imported"] += 1
        if not dry_run:
            session.commit()
    return report


def import_users(snapshot: Any, session_factory, *, admin_id: int | None = None,
                 admin_ids: dict[Any, int] | None = None,
                 dry_run: bool = False) -> dict[str, Any]:
    """Create one panel user per imported user, carrying its proxies over.

    Idempotent by username: importing the same archive twice must not create
    duplicates. Returns counts plus the warnings the operator needs — most
    importantly which protocols could not be represented.
    """
    from app.db.models import Proxy, User  # legacy store

    report: dict[str, Any] = {
        "created": 0, "skipped_existing": 0, "proxies_created": 0,
        "proxies_restricted": 0, "proxies_unsupported": 0,
        "unsupported_protocols": [], "conflicts": [],
        "warnings": [], "created_usernames": [],
    }
    proxy_types = {p.value: p for p in ProxyTypes}

    with session_factory() as session:
        # The username column is NOCASE-unique, so "Admin" and "admin" are the
        # same name here. Comparing case-sensitively let a 3x-ui "admin" through
        # on top of a Marzban "Admin" and the INSERT failed with a UNIQUE
        # violation — which aborted the whole import with a 500.
        existing = {str(name).lower() for (name,)
                    in session.execute(select(User.username)).all()}
        for entry in snapshot.users:
            username = str(entry.get("username") or "").strip()
            if not username:
                continue
            if username.lower() in existing:
                report["skipped_existing"] += 1
                continue

            proxies = [p for p in (snapshot.proxies or [])
                       if str(p.get("user_id")) == str(entry.get("id"))]
            usable = [p for p in proxies if protocol_supported(p.get("type"))]
            for skipped in (p for p in proxies if not protocol_supported(p.get("type"))):
                report["proxies_unsupported"] += 1
                name = str(skipped.get("type") or "unknown")
                if name not in report["unsupported_protocols"]:
                    report["unsupported_protocols"].append(name)

            if dry_run:
                report["created"] += 1
                report["proxies_created"] += len(usable)
                report["proxies_restricted"] += sum(
                    1 for p in usable if _proxy_exclusions(p))
                existing.add(username.lower())
                continue

            user = User(
                username=username,
                status=_coerce_status(entry.get("status")),
                used_traffic=_as_int(entry.get("used_traffic")) or 0,
                data_limit=_as_int(entry.get("data_limit")),
                data_limit_reset_strategy=_coerce_strategy(
                    entry.get("data_limit_reset_strategy")),
                expire=_as_int(entry.get("expire")),
                # Backups produced before the split omitted ip_limit and used
                # device_limit for online IPs. New backups preserve both.
                ip_limit=(_as_int(entry.get("ip_limit")) if "ip_limit" in entry
                          else _as_int(entry.get("device_limit"))),
                device_limit=(_as_int(entry.get("device_limit"))
                              if "ip_limit" in entry else None),
                download_limit_mbps=_as_int(entry.get("download_limit_mbps")) or 0,
                upload_limit_mbps=_as_int(entry.get("upload_limit_mbps")) or 0,
                note=(entry.get("note") or "")[:500] or None,
                admin_id=((admin_ids or {}).get(entry.get("admin_id")) or admin_id),
                # Marzban keeps the subscription bookkeeping on the user row.
                # Dropping it revoked every imported user's existing link
                # (sub_revoked_at) and reset their "last app" telemetry.
                sub_revoked_at=_as_dt(entry.get("sub_revoked_at")),
                sub_updated_at=_as_dt(entry.get("sub_updated_at")),
                sub_last_user_agent=(str(entry.get("sub_last_user_agent"))[:512]
                                     if entry.get("sub_last_user_agent") else None),
                on_hold_expire_duration=_as_int(entry.get("on_hold_expire_duration")),
                on_hold_timeout=_as_dt(entry.get("on_hold_timeout")),
                auto_delete_in_days=_as_int(entry.get("auto_delete_in_days")),
                online_at=_as_dt(entry.get("online_at")),
                last_status_change=_as_dt(entry.get("last_status_change")),
                # f-import-links: keep the original creation date so the
                # source panel's existing subscription links stay valid
                # (link validation refuses tokens older than the row).
                created_at=_as_dt(entry.get("created_at")),
            )
            for proxy in usable:
                row = Proxy(
                    type=proxy_types[str(proxy.get("type")).strip().lower()],
                    settings=_as_settings(proxy.get("settings")),
                )
                restricted = _attach_exclusions(session, row,
                                                _proxy_exclusions(proxy))
                report["proxies_restricted"] += 1 if restricted else 0
                user.proxies.append(row)
                report["proxies_created"] += 1
            session.add(user)
            try:
                # One row per commit: a single rejected username must not take
                # the other three hundred down with it.
                session.commit()
                existing.add(username.lower())
                report["created"] += 1
                report["created_usernames"].append(username)
            except IntegrityError:
                session.rollback()
                report["skipped_existing"] += 1
                report["conflicts"].append(username)

    if report["proxies_unsupported"]:
        report["warnings"].append(
            f"{report['proxies_unsupported']} client(s) used protocols this panel "
            f"cannot store ({', '.join(report['unsupported_protocols'][:6])}); those "
            "users were imported without a proxy.")
    if report["skipped_existing"]:
        report["warnings"].append(
            f"{report['skipped_existing']} user(s) already existed and were left alone.")
    if report["conflicts"]:
        report["warnings"].append(
            f"{len(report['conflicts'])} user(s) could not be stored "
            f"({', '.join(report['conflicts'][:6])}) — the rest were imported.")
    logger.info("legacy import: %s", {k: v for k, v in report.items() if isinstance(v, int)})
    return report
