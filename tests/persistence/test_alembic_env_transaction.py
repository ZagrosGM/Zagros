"""Regression: env.py's version-column widening must not leak a transaction.

v1.1.5 field report (mysql): after upgrading to a revision whose DDL had
already been applied, ``alembic_version`` stayed on the OLD revision forever
and ``hostctl db-check`` kept reporting ``up_to_date: false`` even though the
index the migration drops was gone.

Root cause: ``_ensure_wide_revision_column`` reflects ``alembic_version`` via
``sqlalchemy.inspect(connection)``. That reflection *autobegins* a SQLAlchemy
transaction. When the column is already VARCHAR(255) (every install that ever
ran the widening once) the function returned early WITHOUT committing, so
``connection.in_transaction()`` was still True when alembic configured its
MigrationContext. Alembic reads that as an "external transaction", turns
``begin_transaction()`` into a no-op and therefore never commits its own
``UPDATE alembic_version``. MySQL DDL auto-commits, so the schema change
landed — but the version stamp rolled back, every boot re-ran the last
migration and the panel never became ``up_to_date``.

The fix wraps the body in try/finally so the reflection transaction is always
closed. These tests extract the real function from env.py (the module only
imports inside an alembic run) and drive it with a fake connection that models
sqlalchemy's autobegin semantics.
"""
from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]


def _load_fn():
    src = (ROOT / "app/persistence/alembic/env.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    fn = next(n for n in tree.body
              if isinstance(n, ast.FunctionDef)
              and n.name == "_ensure_wide_revision_column")
    mod = ast.Module(body=[fn], type_ignores=[])
    ns: dict = {}
    exec(compile(mod, str(ROOT / "app/persistence/alembic/env.py"), "exec"), ns)
    return ns["_ensure_wide_revision_column"]


class _FakeConnection:
    """Models the one SQLAlchemy behavior the bug hinges on: ``inspect`` and
    ``execute`` autobegin a transaction that only ``commit()`` closes."""

    def __init__(self, dialect: str = "mysql"):
        self.dialect = SimpleNamespace(name=dialect)
        self._in_tx = False
        self.executed: list[str] = []
        self.commits = 0

    def in_transaction(self) -> bool:
        return self._in_tx

    def commit(self) -> None:
        self.commits += 1
        self._in_tx = False

    def execute(self, clause) -> None:
        self.executed.append(str(clause))
        self._in_tx = True  # autobegin, like sqlalchemy 2.x


class _FakeInspector:
    def __init__(self, conn: _FakeConnection, *, has_table: bool, length: int):
        self._conn = conn
        self._has_table = has_table
        self._length = length

    def get_table_names(self):
        self._conn._in_tx = True  # reflection autobegins
        return ["alembic_version"] if self._has_table else []

    def get_columns(self, _table):
        self._conn._in_tx = True
        return [{"name": "version_num",
                 "type": SimpleNamespace(length=self._length)}]


def test_wide_column_reflection_leaves_no_open_transaction():
    """The exact v1.1.5 regression: column already VARCHAR(255) → early
    return must still close the transaction reflection opened."""
    fn = _load_fn()
    conn = _FakeConnection("mysql")
    insp = _FakeInspector(conn, has_table=True, length=255)
    with patch("sqlalchemy.inspect", lambda _c: insp):
        fn(conn)
    assert conn.executed == [], "nothing to alter when already wide"
    assert conn.in_transaction() is False, (
        "reflection transaction leaked: alembic will treat the connection as "
        "externally transactional and never commit its version stamp")

    # alembic's own reading of the connection: this is exactly the flag it
    # checks to decide whether begin_transaction() is a no-op.
    assert conn.in_transaction() is False


def test_narrow_column_is_widened_and_committed():
    fn = _load_fn()
    conn = _FakeConnection("mysql")
    insp = _FakeInspector(conn, has_table=True, length=32)
    with patch("sqlalchemy.inspect", lambda _c: insp):
        fn(conn)
    assert any("ALTER TABLE alembic_version MODIFY version_num" in s
               for s in conn.executed), conn.executed
    assert conn.in_transaction() is False


def test_postgresql_alters_with_its_own_syntax_and_commits():
    fn = _load_fn()
    conn = _FakeConnection("postgresql")
    insp = _FakeInspector(conn, has_table=True, length=32)
    with patch("sqlalchemy.inspect", lambda _c: insp):
        fn(conn)
    assert any("ALTER TABLE alembic_version ALTER COLUMN version_num" in s
               for s in conn.executed), conn.executed
    assert conn.in_transaction() is False


def test_missing_table_creates_wide_table_and_commits():
    fn = _load_fn()
    conn = _FakeConnection("mysql")
    insp = _FakeInspector(conn, has_table=False, length=0)
    with patch("sqlalchemy.inspect", lambda _c: insp):
        fn(conn)
    assert any("CREATE TABLE alembic_version" in s and "VARCHAR(255)" in s
               for s in conn.executed), conn.executed
    assert conn.in_transaction() is False


def test_sqlite_is_untouched():
    """sqlite ignores VARCHAR lengths — the function must not even reflect."""
    fn = _load_fn()
    conn = _FakeConnection("sqlite")
    with patch("sqlalchemy.inspect", lambda _c: (_ for _ in ()).throw(
            AssertionError("sqlite must not be inspected"))):
        fn(conn)
    assert conn.executed == [] and conn.commits == 0
    assert conn.in_transaction() is False
