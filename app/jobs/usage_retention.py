"""Bounded growth for the usage journal (f-usageretain-1).

Installer report: ``usage_records`` receives one row per active
(core, account, node) every 30 seconds and nothing ever shrank it —
~864,000 rows/day at 300 concurrent sessions, ~100 GB/year, with the
dashboard summing the whole table per poll.

Instead of deleting history (the per-user charts read the raw journal),
this job COLLAPSES old rows in place: every (day, user, core, node)
group older than the horizon becomes ONE row carrying the group's sums.
Long-range statistics keep working unchanged (the chart bucketing is
coarser than a day for big ranges anyway), while the daily row cost drops
from ~2,880/account to 1. Growth becomes bounded by ACTIVE days, not by
panel age.

Env: ``USAGE_RECORDS_COLLAPSE_DAYS`` (default 7; ``0`` disables the job).

f-usageretain-2: on top of the collapse, a HARD retention deletes rows older
than ``USAGE_RECORDS_RETENTION_DAYS`` (default 90; ``0`` disables deletion)
so the journal is bounded by policy, not by curiosity. Collapse runs first —
a hard-deleted day is gone for good, a collapsed day keeps its daily sums.

f-table-retention (issue #3 leftovers, v1.1.4): the same sweep now bounds the
four audit/observation tables that grew forever. ``USAGE_RECORDS_COLLAPSE_DAYS=0``
still disables the whole job (legacy contract); otherwise each table has its
own horizon (``0`` disables that table only):

* ``ip_activity``    — last_seen older than ``IP_ACTIVITY_RETENTION_DAYS``
  (default 30). The monitoring page only shows currently-known source IPs;
  a row untouched for a month is history.
* ``ip_bans``        — bans that EXPIRED before the horizon
  (``IP_BANS_RETENTION_DAYS``, default 30). Active bans are never touched.
* ``audit_logs``     — entries older than ``AUDIT_LOG_RETENTION_DAYS``
  (default 180 — a year would still grow without bound on busy panels).
* ``refresh_tokens`` — rows that expired or were revoked before
  ``REFRESH_TOKEN_RETENTION_DAYS`` (default 7). A dead token answers
  "invalid" whether the row is present or gone (revoked rows carry no
  successor, rotated rows only answer inside the 120 s rotation grace while
  the successor is alive and unexpired), so deleting them changes no
  authentication outcome — it only stops the table growing forever.
"""
from __future__ import annotations

import os
import time
from datetime import datetime, timedelta, timezone

from app import logger, scheduler
from app.persistence.models import UsageRecordModel

_COLLAPSE_DAYS_DEFAULT = 7
_RETENTION_DAYS_DEFAULT = 90
_BATCH_GROUPS = 400
_MAX_BATCHES_PER_RUN = 100          # a run is bounded even on a huge backlog
_SWEEP_SECONDS = 6 * 3600


def _collapse_days() -> int:
    raw = str(os.environ.get("USAGE_RECORDS_COLLAPSE_DAYS", "") or "").strip()
    try:
        return int(raw) if raw else _COLLAPSE_DAYS_DEFAULT
    except ValueError:
        return _COLLAPSE_DAYS_DEFAULT


def _retention_days() -> int:
    raw = str(os.environ.get("USAGE_RECORDS_RETENTION_DAYS", "") or "").strip()
    try:
        return int(raw) if raw else _RETENTION_DAYS_DEFAULT
    except ValueError:
        return _RETENTION_DAYS_DEFAULT


def _day_bucket(column, dialect: str):
    # the shared helper keeps the bucketing identical to the statistics page
    from app.platform.statistics import _sql_bucket

    return _sql_bucket(column, 86400, dialect)


def run_usage_retention(session_factory=None) -> int:
    """Collapse pre-horizon journal rows into daily rows; return row count."""
    from sqlalchemy import func, select

    from app.persistence.models import SystemUsageBucketModel, UsageAggregateModel

    days = _collapse_days()
    if days <= 0:
        return 0
    if session_factory is None:
        from app.db.base import SessionLocal as session_factory
    from datetime import datetime, timedelta, timezone

    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    collapsed = 0
    started = time.monotonic()
    with session_factory() as s:
        dialect = s.bind.dialect.name
        bucket = _day_bucket(UsageRecordModel.recorded_at, dialect).label("day")
        for _batch in range(_MAX_BATCHES_PER_RUN):
            groups = s.execute(
                select(
                    bucket,
                    UsageRecordModel.user_id,
                    UsageRecordModel.core_id,
                    UsageRecordModel.node_id,
                    func.coalesce(func.sum(UsageRecordModel.uplink_bytes), 0),
                    func.coalesce(func.sum(UsageRecordModel.downlink_bytes), 0),
                    func.count(),
                    func.min(UsageRecordModel.recorded_at),
                    func.max(UsageRecordModel.recorded_at),
                    # f-usagecoeff-2: last factor pair seen in the group —
                    # audit trail survives the collapse (raw sums stay raw)
                    func.max(UsageRecordModel.quota_factor),
                    func.max(UsageRecordModel.billing_factor),
                )
                .where(UsageRecordModel.recorded_at < cutoff)
                .group_by(bucket, UsageRecordModel.user_id,
                          UsageRecordModel.core_id, UsageRecordModel.node_id)
                .having(func.count() > 1)
                .limit(_BATCH_GROUPS)
            ).all()
            if not groups:
                break
            for _day, user_id, core_id, node_id, up, down, _n, first, last, qf, bf in groups:
                key = [UsageRecordModel.recorded_at >= first,
                       UsageRecordModel.recorded_at <= last,
                       UsageRecordModel.core_id == core_id]
                key.append(UsageRecordModel.user_id.is_(None) if user_id is None
                           else UsageRecordModel.user_id == user_id)
                key.append(UsageRecordModel.node_id.is_(None) if node_id is None
                           else UsageRecordModel.node_id == node_id)
                removed = s.query(UsageRecordModel).filter(*key).delete(synchronize_session=False)
                s.add(UsageRecordModel(
                    user_id=user_id, core_id=core_id, node_id=node_id,
                    account_id="",  # collapsed marker: details folded per user
                    uplink_bytes=int(up or 0), downlink_bytes=int(down or 0),
                    recorded_at=first,
                    quota_factor=qf, billing_factor=bf,
                ))
                collapsed += max(removed - 1, 0)
            s.commit()
    if collapsed:
        logger.info("usage retention: collapsed %d journal row(s) older "
                    "than %d day(s) into daily summaries (%.1fs)",
                    collapsed, days, time.monotonic() - started)

    # ---- f-usageretain-2: hard retention (default 90 days) ---- #
    deleted = _apply_hard_retention(session_factory)
    # ---- f-table-retention: audit/observation tables (issue #3) ---- #
    _apply_table_retention(session_factory)
    return collapsed


def _apply_hard_retention(session_factory) -> int:
    """DELETE journal rows past the hard horizon, batched; returns deleted."""
    from datetime import datetime, timedelta, timezone

    from sqlalchemy import delete

    days = _retention_days()
    if days <= 0:
        return 0
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    deleted = 0
    started = time.monotonic()
    batch = _BATCH_GROUPS * 8
    with session_factory() as s:
        # Batched by the seq PK (DELETE ... LIMIT is not portable across
        # SQLite/MySQL/PostgreSQL) so a huge first run cannot hold one
        # statement open forever; the sweep repeats until the backlog is gone.
        for _batch in range(_MAX_BATCHES_PER_RUN):
            seqs = [row[0] for row in (
                s.query(UsageRecordModel.seq)
                .filter(UsageRecordModel.recorded_at < cutoff)
                .limit(batch).all())]
            if not seqs:
                break
            removed = (s.query(UsageRecordModel)
                       .filter(UsageRecordModel.seq.in_(seqs))
                       .delete(synchronize_session=False))
            s.commit()
            deleted += removed
            if removed < batch:
                break
    if deleted:
        logger.info("usage retention: deleted %d journal row(s) older than "
                    "%d day(s) (%.1fs)", deleted, days,
                    time.monotonic() - started)
    return deleted


# --------------------------------------------------------------------- #
# f-table-retention: the audit / observation tables that grew forever
# --------------------------------------------------------------------- #

#: table -> (env var, default days; 0 disables that table only)
_TABLE_RETENTION: tuple[tuple[str, str, int], ...] = (
    ("ip_activity", "IP_ACTIVITY_RETENTION_DAYS", 30),
    ("ip_bans", "IP_BANS_RETENTION_DAYS", 30),
    ("audit_logs", "AUDIT_LOG_RETENTION_DAYS", 180),
    ("refresh_tokens", "REFRESH_TOKEN_RETENTION_DAYS", 7),
)


def _table_days(env_name: str, default: int) -> int:
    raw = str(os.environ.get(env_name, "") or "").strip()
    try:
        return int(raw) if raw else default
    except ValueError:
        return default


def _delete_batched(session_factory, model, pk_column, where, *,
                    batch: int = 2000, max_batches: int = 100) -> int:
    """DELETE rows matching ``where`` in bounded PK batches (portable:
    ``DELETE ... LIMIT`` is not available on PostgreSQL/MySQL alike)."""
    deleted = 0
    with session_factory() as s:
        for _ in range(max_batches):
            keys = [row[0] for row in s.query(pk_column).filter(where).limit(batch).all()]
            if not keys:
                break
            removed = (s.query(model).filter(pk_column.in_(keys))
                       .delete(synchronize_session=False))
            s.commit()
            deleted += int(removed or 0)
            if removed < batch:
                break
    return deleted


def _apply_table_retention(session_factory) -> dict[str, int]:
    """Bound the four unbounded audit/observation tables (issue #3).

    Every table has its own horizon env (``0`` disables that table only).
    Rows are deleted strictly by their last-observation timestamp, so an
    in-progress record is never touched:

    * ``ip_activity`` — by ``last_seen``; monitoring only shows live sources.
    * ``ip_bans`` — by ``expires_at``: a ban that expired before the horizon
      is history regardless of the ``active`` flag (the firewall projection
      already ignores expired rows, and ``_expire_and_load`` only flips the
      flag — a stopped ip_limits job must not pin rows forever).
    * ``audit_logs`` — by ``at``.
    * ``refresh_tokens`` — rows expired before the horizon OR revoked before
      it; a dead token is rejected whether the row exists or not, so no
      authentication outcome changes.
    """
    from app.persistence.models import (
        AuditLogModel, IPActivityModel, IPBanModel, RefreshTokenModel,
    )

    now = datetime.now(timezone.utc)
    results: dict[str, int] = {}
    started = time.monotonic()

    # --- ip_activity: last_seen < cutoff ------------------------------- #
    days = _table_days("IP_ACTIVITY_RETENTION_DAYS", 30)
    if days > 0:
        cutoff = now - timedelta(days=days)
        results["ip_activity"] = _delete_batched(
            session_factory, IPActivityModel, IPActivityModel.id,
            IPActivityModel.last_seen < cutoff)

    # --- ip_bans: expires_at < cutoff ---------------------------------- #
    days = _table_days("IP_BANS_RETENTION_DAYS", 30)
    if days > 0:
        cutoff = now - timedelta(days=days)
        results["ip_bans"] = _delete_batched(
            session_factory, IPBanModel, IPBanModel.id,
            IPBanModel.expires_at < cutoff)

    # --- audit_logs: at < cutoff --------------------------------------- #
    days = _table_days("AUDIT_LOG_RETENTION_DAYS", 180)
    if days > 0:
        cutoff = now - timedelta(days=days)
        results["audit_logs"] = _delete_batched(
            session_factory, AuditLogModel, AuditLogModel.id,
            AuditLogModel.at < cutoff)

    # --- refresh_tokens: expired or long-revoked ----------------------- #
    days = _table_days("REFRESH_TOKEN_RETENTION_DAYS", 7)
    if days > 0:
        cutoff = now - timedelta(days=days)
        from sqlalchemy import or_, and_

        results["refresh_tokens"] = _delete_batched(
            session_factory, RefreshTokenModel, RefreshTokenModel.token_hash,
            or_(RefreshTokenModel.expires_at < cutoff,
                and_(RefreshTokenModel.revoked.is_(True),
                     RefreshTokenModel.revoked_at.is_not(None),
                     RefreshTokenModel.revoked_at < cutoff)))

    removed = {name: count for name, count in results.items() if count}
    if removed:
        logger.info("usage retention: table sweep deleted %s (%.1fs)",
                    ", ".join(f"{name}={count}" for name, count in removed.items()),
                    time.monotonic() - started)
    return results


scheduler.add_job(run_usage_retention, 'interval',
                  seconds=_SWEEP_SECONDS,
                  id='usage_records_retention',
                  coalesce=True, max_instances=1)
logger.info("usage journal retention scheduled (%.0fh, horizon %s days)",
            _SWEEP_SECONDS / 3600,
            os.environ.get("USAGE_RECORDS_COLLAPSE_DAYS") or _COLLAPSE_DAYS_DEFAULT)
