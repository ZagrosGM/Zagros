#!/usr/bin/env bash
# Smoke the actual PyInstaller output in an isolated SQLite fixture.
set -euo pipefail
binary="$(realpath "${1:-dist/zagros/zagros}")"
d="$(mktemp -d)"
trap 'rm -rf "$d"' EXIT
cat > "$d/.env" <<EOF
ZAGROS_DATABASE_URL=sqlite:///$d/platform.db
SQLALCHEMY_DATABASE_URL=sqlite:///$d/legacy.db
ZAGROS_SECRET_KEY=frozen-build-smoke-test-secret-not-production
EOF
export ZAGROS_ENV_FILE="$d/.env" ZAGROS_MIGRATION_LOCK="$d/migration.lock" LC_ALL=C
cd "$d"
"$binary" --version
"$binary" --native-migrate
[[ ! -e "$d/legacy.db" ]] || { echo 'dbmerge recreated the retired legacy database' >&2; exit 1; }
"$binary" hostctl health > "$d/health.json"
python3 - "$d/health.json" "$d/platform.db" <<'PY'
import json, sqlite3, sys
with open(sys.argv[1], encoding='utf-8') as f:
    health = json.load(f)
assert health['ok'] and health['healthy'] and health['db']['up_to_date'], health
with sqlite3.connect(sys.argv[2]) as conn:
    assert conn.execute("SELECT 1 FROM settings WHERE key='dbmerge'").fetchone()
    assert conn.execute("SELECT 1 FROM sqlite_master WHERE name='legacy_admins'").fetchone()
print('Frozen native dbmerge, Alembic and hostctl health checks passed')
PY

# A second fixture exercises an actual legacy row, not only the empty-DB path.
mkdir "$d/populated"
cat > "$d/populated/.env" <<EOF
ZAGROS_DATABASE_URL=sqlite:///$d/populated/platform.db
SQLALCHEMY_DATABASE_URL=sqlite:///$d/populated/legacy.db
ZAGROS_SECRET_KEY=frozen-build-smoke-test-secret-not-production
EOF
python3 - "$d/populated/legacy.db" <<'PY'
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    db.execute('CREATE TABLE admins (id INTEGER PRIMARY KEY, username VARCHAR(34), '
               'hashed_password VARCHAR(128), is_sudo BOOLEAN, users_usage BIGINT)')
    db.execute("INSERT INTO admins VALUES (1, 'smoke_admin', 'test-only-hash', 1, 0)")
PY
export ZAGROS_ENV_FILE="$d/populated/.env" ZAGROS_MIGRATION_LOCK="$d/populated/migration.lock"
cd "$d/populated"
"$binary" --native-migrate
python3 - "$d/populated/platform.db" "$d/populated/legacy.db" <<'PY'
import sqlite3, sys
from pathlib import Path
with sqlite3.connect(sys.argv[1]) as db:
    assert db.execute("SELECT username, is_sudo FROM legacy_admins WHERE id=1").fetchone() == ('smoke_admin', 1)
assert not Path(sys.argv[2]).exists(), 'dbmerge did not retire the SQLite legacy file'
print('Frozen migration of populated legacy fixture passed')
PY
