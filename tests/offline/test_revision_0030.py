"""Regression: v1.1.5 databases must remain valid on every later image."""
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def alembic(db, *args):
    env = os.environ.copy()
    env.update(ZAGROS_DATABASE_URL=f"sqlite:///{db}", ZAGROS_ENV_FILE=str(db.parent / "absent.env"))
    env.pop("SQLALCHEMY_DATABASE_URL", None)
    subprocess.run([sys.executable, "-m", "alembic", *args], cwd=ROOT,
                   env=env, check=True, capture_output=True, text=True)


def state(db):
    with sqlite3.connect(db) as conn:
        revision = conn.execute("SELECT version_num FROM alembic_version").fetchone()[0]
        indexes = {row[1] for row in conn.execute("PRAGMA index_list(ip_activity)")}
        return revision, indexes


def test_released_0030_revision_upgrade_and_downgrade(tmp_path):
    db = tmp_path / "db.sqlite"
    alembic(db, "upgrade", "0029_usage_factors")
    # Fresh schemas use current metadata, while existing 0029 installs can
    # have the old index. Simulate the latter explicitly.
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE INDEX IF NOT EXISTS ix_ip_activity_last_seen ON ip_activity(last_seen)")
    alembic(db, "upgrade", "head")
    rev, indexes = state(db)
    assert rev == "0030_retention_cleanup"
    assert "ix_ip_activity_last_seen" not in indexes
    # A database already stamped by v1.1.5 is the reported failure case.
    alembic(db, "upgrade", "head")
    assert state(db)[0] == "0030_retention_cleanup"
    alembic(db, "downgrade", "0029_usage_factors")
    assert "ix_ip_activity_last_seen" in state(db)[1]
    alembic(db, "upgrade", "head")
    assert state(db)[0] == "0030_retention_cleanup"
