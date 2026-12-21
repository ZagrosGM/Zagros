"""Regression tests for the frozen entrypoint's isolated boot transaction."""
import ast
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_frozen_dbmerge_is_isolated_and_legacy_tree_is_not_replayed():
    source = (ROOT / 'pyinstaller_entry.py').read_text()
    ast.parse(source)
    assert '"--native-dbmerge"' in source
    assert 'subprocess.run(command + ["--native-dbmerge"], check=True)' in source
    assert 'fcntl.flock(handle.fileno(), fcntl.LOCK_EX)' in source
    assert 'command.upgrade(legacy_cfg' not in source


def test_installer_server_databases_do_not_share_legacy_and_use_psycopg3():
    source = (ROOT / 'offline-install.sh').read_text()
    section = source[source.index('setup_database() {'):source.index('\nensure_default_env() {')]
    assert section.count('CREATE DATABASE IF NOT EXISTS \\`${DB_LEGACY_NAME}\\`') == 2
    assert section.count('SQLALCHEMY_DATABASE_URL" "mysql+pymysql://${DB_USER}:${DB_PASS}@127.0.0.1:3306/${DB_LEGACY_NAME}') == 2
    assert 'postgresql+psycopg://${DB_USER}:${DB_PASS}@127.0.0.1:5432/${DB_LEGACY_NAME}' in section
    assert 'postgresql+psycopg2://' not in section


def test_frozen_app_includes_dynamic_revision_imports():
    spec = (ROOT / 'zagros.spec').read_text()
    assert 'Path("app").rglob("*.py")' in spec
    assert (ROOT / 'app/cores/consolidation.py').is_file()
