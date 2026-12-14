"""f-usageretain-1 / f-backprune-1 / f-usagesum-1 — bounded journal growth.

Installer report: usage_records grew forever (~100 GB/year at 300
sessions), backup pruning silently stopped above a 50 MB archive, and the
dashboard summed the entire journal every 8 seconds per open tab.
"""
from __future__ import annotations

import asyncio
import importlib.util
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

_NEED = ("sqlalchemy", "pydantic")
_HAS = all(importlib.util.find_spec(m) for m in _NEED)
pytestmark = pytest.mark.skipif(not _HAS, reason="panel requirements not installed")


def _env_for(db_path: Path) -> dict[str, str]:
    env = os.environ.copy()
    env.update({
        "ZAGROS_DATABASE_URL": f"sqlite:///{db_path}",
        "SQLALCHEMY_DATABASE_URL": f"sqlite:///{db_path.parent / 'legacy.db'}",
        "ZAGROS_SECRET_KEY": "test-secret-0123456789abcdef",
        "ZAGROS_ALEMBIC_INI": str(ROOT / "alembic.ini"),
    })
    return env


def _migrate(env: dict[str, str]) -> None:
    r = subprocess_run = __import__("subprocess").run(
        [sys.executable, "-m", "alembic", "-c", str(ROOT / "alembic.ini"),
         "upgrade", "head"], cwd=ROOT, env=env,
        capture_output=True, text=True, timeout=300, check=False)
    assert r.returncode == 0, f"alembic upgrade failed:\n{r.stderr}"


@pytest.fixture(scope="module")
def db_session(tmp_path_factory):
    db = tmp_path_factory.mktemp("usageret") / "platform.db"
    env = _env_for(db)
    for var in ("ZAGROS_DATABASE_URL", "SQLALCHEMY_DATABASE_URL",
                "ZAGROS_SECRET_KEY", "ZAGROS_ALEMBIC_INI"):
        os.environ[var] = env[var]
    _migrate(env)
    if not hasattr(sys.modules.get("app"), "app"):
        for name in [n for n in sys.modules if n == "app" or n.startswith("app.")]:
            sys.modules.pop(name, None)
    import app as _app_warm
    _app_warm.app  # noqa: B018

    # the platform tables live on their OWN Declarative base and engine
    from app.persistence.base import Base as PBase, create_session_factory

    import app.persistence.models  # noqa: F401 — register ALL platform tables
    factory = create_session_factory(env["ZAGROS_DATABASE_URL"])
    PBase.metadata.create_all(factory.kw["bind"])

    session = factory()
    yield session
    session.close()


def _seed(session, rows: int, *, days_old: float, user_id=None, core="xray",
          node=None, account="1.alice"):
    from app.persistence.models import UsageRecordModel

    base = datetime.now(timezone.utc) - timedelta(days=days_old)
    for i in range(rows):
        session.add(UsageRecordModel(
            user_id=user_id, core_id=core, account_id=account, node_id=node,
            uplink_bytes=100, downlink_bytes=200,
            recorded_at=base + timedelta(seconds=30 * i)))
    session.commit()


class TestCollapse:
    def test_old_rows_collapse_to_one_daily_row(self, db_session):
        from app.persistence.models import UsageRecordModel
        from app.jobs.usage_retention import run_usage_retention

        _seed(db_session, 300, days_old=30)     # 2.5 hours of sweeps
        _seed(db_session, 10, days_old=0.05)    # fresh rows must survive
        before = db_session.query(UsageRecordModel).count()

        from sqlalchemy.orm import sessionmaker

        collapsed = run_usage_retention(
            sessionmaker(bind=db_session.get_bind()))
        assert collapsed > 0
        db_session.expire_all()
        old = db_session.query(UsageRecordModel).filter(
            UsageRecordModel.account_id == "1.alice").count()
        fresh = db_session.query(UsageRecordModel).filter(
            UsageRecordModel.account_id != "").count()
        assert fresh == 10, "fresh rows must never be collapsed"
        rows = db_session.query(UsageRecordModel).filter(
            UsageRecordModel.account_id == "").all()
        assert len(rows) <= 2, "one row per (day, user, core, node) group"
        totals = sum(r.uplink_bytes + r.downlink_bytes for r in rows)
        assert totals == 300 * 300, "collapsed rows must carry the exact sums"

    def test_totals_read_from_aggregates_not_journal(self, db_session):
        from sqlalchemy.orm import sessionmaker
        from app.persistence.models import UsageAggregateModel, UsageRecordModel
        from app.persistence.repositories import SQLUsageJournal

        db_session.merge(UsageAggregateModel(
            dimension="core:xray", uplink_bytes=11, downlink_bytes=22))
        db_session.commit()
        repo = SQLUsageJournal(
            sessionmaker(bind=db_session.get_bind()))
        totals = asyncio.run(repo.totals_by_core())
        assert totals.get("xray") == (11, 22),             "aggregate rows must answer without scanning the journal"

        # fallback: no aggregates at all → journal sum (legacy databases)
        db_session.query(UsageAggregateModel).delete()
        _seed(db_session, 3, days_old=0.001, core="wg")
        db_session.commit()
        totals = asyncio.run(repo.totals_by_core())
        assert totals.get("wg") == (300, 600)

    def test_runtime_usage_by_core_prefers_aggregates(self, db_session):
        from sqlalchemy.orm import sessionmaker
        from app.persistence.models import UsageAggregateModel
        from app.platform.runtime import _RuntimeUsageByCore

        db_session.merge(UsageAggregateModel(
            dimension="core:wg", uplink_bytes=5, downlink_bytes=7))
        db_session.commit()
        provider = _RuntimeUsageByCore(
            sessionmaker(bind=db_session.get_bind()))
        out = asyncio.run(provider.usage_by_core())
        assert out.get("wg") == (5, 7)


class TestHardRetention:
    def test_rows_past_horizon_are_deleted(self, db_session, monkeypatch):
        """f-usageretain-2: USAGE_RECORDS_RETENTION_DAYS (default 90) deletes
        rows older than the horizon — collapse first, delete second."""
        from sqlalchemy.orm import sessionmaker

        from app.persistence.models import UsageRecordModel

        from app.jobs.usage_retention import run_usage_retention

        monkeypatch.setenv("USAGE_RECORDS_COLLAPSE_DAYS", "7")
        monkeypatch.setenv("USAGE_RECORDS_RETENTION_DAYS", "90")
        db_session.query(UsageRecordModel).delete()  # order-independent
        db_session.commit()
        _seed(db_session, 5, days_old=400)     # past the hard horizon
        _seed(db_session, 5, days_old=30)      # collapsed, kept
        _seed(db_session, 3, days_old=0.01)    # fresh

        run_usage_retention(sessionmaker(bind=db_session.get_bind()))
        db_session.expire_all()
        cutoff = datetime.now(timezone.utc) - timedelta(days=90)
        remaining_old = db_session.query(UsageRecordModel).filter(
            UsageRecordModel.recorded_at < cutoff).count()
        assert remaining_old == 0, "rows past the hard horizon must be deleted"
        fresh = db_session.query(UsageRecordModel).filter(
            UsageRecordModel.account_id == "1.alice").count()
        assert fresh == 3, "fresh rows must survive the hard delete"

    def test_zero_disables_deletion(self, db_session, monkeypatch):
        from sqlalchemy.orm import sessionmaker

        from app.persistence.models import UsageRecordModel

        from app.jobs.usage_retention import run_usage_retention

        monkeypatch.setenv("USAGE_RECORDS_COLLAPSE_DAYS", "7")
        monkeypatch.setenv("USAGE_RECORDS_RETENTION_DAYS", "0")
        _seed(db_session, 5, days_old=400)

        run_usage_retention(sessionmaker(bind=db_session.get_bind()))
        db_session.expire_all()
        assert db_session.query(UsageRecordModel).count() > 0, \
            "retention=0 must disable the hard delete"


class TestTableRetention:
    """Issue #3 leftovers: ip_activity / ip_bans / audit_logs / refresh_tokens
    were never cleaned. One sweep, per-table env horizons, 0 disables."""

    def _user(self, session, username="alice"):
        from app.persistence.models import UserModel
        row = session.query(UserModel).filter(UserModel.username == username).one_or_none()
        if row is None:
            row = UserModel(username=username)
            session.add(row)
            session.commit()
        return row.id

    def test_old_rows_deleted_across_all_four_tables(self, db_session, monkeypatch):
        from sqlalchemy.orm import sessionmaker

        from app.jobs.usage_retention import run_usage_retention
        from app.persistence.models import (
            AuditLogModel, IPActivityModel, IPBanModel, RefreshTokenModel,
        )

        uid = self._user(db_session)
        now = datetime.now(timezone.utc)

        db_session.query(IPActivityModel).delete()
        db_session.query(IPBanModel).delete()
        db_session.query(AuditLogModel).delete()
        db_session.query(RefreshTokenModel).delete()

        # ip_activity: one stale (45 days), one fresh
        db_session.add(IPActivityModel(
            source_key="k-old", user_id=uid, ip="1.1.1.1", core_id="xray",
            first_seen=now - timedelta(days=45), active_since=now - timedelta(days=45),
            last_seen=now - timedelta(days=45)))
        db_session.add(IPActivityModel(
            source_key="k-new", user_id=uid, ip="2.2.2.2", core_id="xray",
            first_seen=now - timedelta(hours=1), active_since=now - timedelta(hours=1),
            last_seen=now - timedelta(hours=1)))
        # ip_bans: expired 45 days ago vs a currently-active ban
        db_session.add(IPBanModel(
            user_id=uid, ip="3.3.3.3", banned_at=now - timedelta(days=46),
            expires_at=now - timedelta(days=45), reason="old", active=False))
        db_session.add(IPBanModel(
            user_id=uid, ip="4.4.4.4", banned_at=now, expires_at=now + timedelta(days=1),
            reason="live", active=True))
        # audit_logs: 200 days old vs today
        db_session.add(AuditLogModel(at=now - timedelta(days=200), actor="x", action="old"))
        db_session.add(AuditLogModel(at=now, actor="x", action="new"))
        # refresh_tokens: expired 10 days ago; revoked 10 days ago; fresh
        db_session.add(RefreshTokenModel(
            token_hash="t-old", user_id=uid, expires_at=now - timedelta(days=10)))
        db_session.add(RefreshTokenModel(
            token_hash="t-rev", user_id=uid, expires_at=now + timedelta(days=5),
            revoked=True, revoked_at=now - timedelta(days=10)))
        db_session.add(RefreshTokenModel(
            token_hash="t-new", user_id=uid, expires_at=now + timedelta(days=5)))
        db_session.commit()

        monkeypatch.setenv("USAGE_RECORDS_COLLAPSE_DAYS", "7")
        monkeypatch.setenv("USAGE_RECORDS_RETENTION_DAYS", "90")
        run_usage_retention(sessionmaker(bind=db_session.get_bind()))
        db_session.expire_all()

        assert db_session.query(IPActivityModel).filter(
            IPActivityModel.source_key == "k-old").count() == 0
        assert db_session.query(IPActivityModel).filter(
            IPActivityModel.source_key == "k-new").count() == 1
        assert db_session.query(IPBanModel).filter(IPBanModel.ip == "3.3.3.3").count() == 0
        assert db_session.query(IPBanModel).filter(IPBanModel.ip == "4.4.4.4").count() == 1
        assert db_session.query(AuditLogModel).filter(
            AuditLogModel.action == "old").count() == 0
        assert db_session.query(AuditLogModel).filter(
            AuditLogModel.action == "new").count() == 1
        assert db_session.query(RefreshTokenModel).filter(
            RefreshTokenModel.token_hash.in_(["t-old", "t-rev"])).count() == 0
        assert db_session.query(RefreshTokenModel).filter(
            RefreshTokenModel.token_hash == "t-new").count() == 1

    def test_zero_disables_only_that_table(self, db_session, monkeypatch):
        from sqlalchemy.orm import sessionmaker

        from app.jobs.usage_retention import run_usage_retention
        from app.persistence.models import AuditLogModel, IPActivityModel

        uid = self._user(db_session)
        now = datetime.now(timezone.utc)
        db_session.query(IPActivityModel).delete()
        db_session.query(AuditLogModel).delete()
        db_session.add(IPActivityModel(
            source_key="z-old", user_id=uid, ip="5.5.5.5", core_id="xray",
            first_seen=now - timedelta(days=90), active_since=now - timedelta(days=90),
            last_seen=now - timedelta(days=90)))
        db_session.add(AuditLogModel(at=now - timedelta(days=400), actor="x", action="keep"))
        db_session.commit()

        monkeypatch.setenv("USAGE_RECORDS_COLLAPSE_DAYS", "7")
        monkeypatch.setenv("IP_ACTIVITY_RETENTION_DAYS", "0")
        monkeypatch.setenv("AUDIT_LOG_RETENTION_DAYS", "180")
        run_usage_retention(sessionmaker(bind=db_session.get_bind()))
        db_session.expire_all()

        assert db_session.query(IPActivityModel).filter(
            IPActivityModel.source_key == "z-old").count() == 1, \
            "IP_ACTIVITY_RETENTION_DAYS=0 must disable only ip_activity"
        assert db_session.query(AuditLogModel).filter(
            AuditLogModel.action == "keep").count() == 0, \
            "other tables keep their own horizons"
