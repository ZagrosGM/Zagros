"""Database snapshots for native upgrades, with the panel stopped.

Server databases must be dedicated to the panel. PostgreSQL is restricted to
its public schema so rollback can remove objects introduced by a migration.
Credentials remain in memory/environment and never enter snapshot manifests.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit


def _sqlite_paths(urls):
    """Compatibility helper for callers that explicitly require SQLite."""
    backends = _backends(urls)
    if any(b['kind'] != 'sqlite' for b in backends):
        raise ValueError('SQLite only')
    return [Path(b['path']) for b in backends]


def _backends(urls):
    result = []
    seen = set()
    for url in urls:
        parts = urlsplit(url)
        scheme = parts.scheme.split('+', 1)[0]
        if parts.query or parts.fragment:
            raise ValueError('Database URL query parameters are not supported for update')
        if scheme == 'sqlite' and url.startswith(parts.scheme + ':///'):
            raw = unquote(url.split(':///', 1)[1])
            if not raw or raw == ':memory:':
                raise ValueError('Automatic update requires file-backed SQLite')
            b = {'kind': 'sqlite', 'path': str(Path(raw).resolve())}
            identity = (b['kind'], b['path'])
        elif scheme in ('mysql', 'mariadb', 'postgresql', 'postgres'):
            kind = 'mysql' if scheme in ('mysql', 'mariadb') else 'postgresql'
            name = unquote(parts.path.lstrip('/'))
            if not parts.hostname or not parts.username or not name or '/' in name:
                raise ValueError('Server database URL requires host, username and database name')
            if not re.fullmatch(r'[A-Za-z0-9_$-]+', name):
                raise ValueError('Unsafe or unsupported server database name')
            b = {'kind': kind, 'host': parts.hostname, 'port': parts.port or (3306 if kind == 'mysql' else 5432),
                 'user': unquote(parts.username), 'password': unquote(parts.password or ''), 'database': name}
            identity = (kind, b['host'], b['port'], name)
        else:
            raise ValueError('Unsupported database URL for native update')
        if identity not in seen:
            result.append(b)
            seen.add(identity)
    return result


def _public(b):
    return {k: v for k, v in b.items() if k != 'password'}


def _env(b):
    env = os.environ.copy()
    # PyInstaller prepends its own libraries. System database clients must use
    # the host libraries, not the libraries frozen for the panel process.
    if getattr(sys, 'frozen', False):
        original = env.pop('LD_LIBRARY_PATH_ORIG', None)
        if original is None:
            env.pop('LD_LIBRARY_PATH', None)
        else:
            env['LD_LIBRARY_PATH'] = original
    env['MYSQL_PWD' if b['kind'] == 'mysql' else 'PGPASSWORD'] = b['password']
    return env


def _mysql_base(executable, b):
    return [executable, '--no-defaults', '--protocol=TCP', '--host', b['host'],
            '--port', str(b['port']), '--user', b['user']]


def _pg_base(executable, b):
    return [executable, '--host', b['host'], '--port', str(b['port']),
            '--username', b['user'], '--dbname', b['database']]


def _require(executable):
    path = shutil.which(executable)
    if not path:
        raise ValueError(f'Native update needs {executable} installed')
    return path


def _run(command, b, **kwargs):
    try:
        return subprocess.run(command, env=_env(b), check=True, **kwargs)
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f'Database command {Path(command[0]).name} failed (exit {exc.returncode})') from exc


def _check_postgres_schema(b):
    command = _pg_base(_require('psql'), b) + [
        '--no-psqlrc', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-c',
        "SELECT nspname || ':' || (pg_has_role(nspowner, 'MEMBER') OR "
        "current_setting('is_superuser') = 'on')::text FROM pg_namespace "
        "WHERE nspname NOT LIKE 'pg_%' AND nspname <> 'information_schema' ORDER BY 1"]
    found = _run(command, b, capture_output=True, text=True).stdout.splitlines()
    if found == ['public:false']:
        raise ValueError('PostgreSQL database user must own the public schema for safe rollback')
    if found != ['public:true']:
        raise ValueError('Automatic PostgreSQL rollback requires a dedicated database with only the public schema')


def check_databases(urls):
    """Validate tools and server connectivity before stopping the panel."""
    for b in _backends(urls):
        if b['kind'] == 'mysql':
            _require('mysqldump')
            cmd = _mysql_base(_require('mysql'), b) + ['--batch', '--skip-column-names', b['database'], '-e', 'SELECT 1']
            _run(cmd, b, stdout=subprocess.DEVNULL)
        elif b['kind'] == 'postgresql':
            _require('pg_dump'); _require('pg_restore')
            _check_postgres_schema(b)


def backup_databases(directory, urls):
    backends = _backends(urls)
    check_databases(urls)
    dest = Path(directory)
    dest.mkdir(mode=0o700, parents=True, exist_ok=False)
    records = []
    for index, b in enumerate(backends):
        entry = {'backend': _public(b), 'snapshot': f'db-{index}.backup', 'exists': True}
        target = dest / entry['snapshot']
        if b['kind'] == 'sqlite':
            path = Path(b['path'])
            entry['exists'] = path.is_file()
            if path.exists() and not path.is_file():
                raise ValueError(f'Database is not a regular file: {path}')
            if entry['exists']:
                source = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)
                try:
                    with sqlite3.connect(target) as snapshot: source.backup(snapshot)
                finally: source.close()
        elif b['kind'] == 'mysql':
            command = _mysql_base(_require('mysqldump'), b) + [
                '--single-transaction', '--routines', '--triggers', '--events', '--no-tablespaces',
                '--add-drop-database', '--databases', b['database']]
            with target.open('wb') as out: _run(command, b, stdout=out)
        else:
            _check_postgres_schema(b)
            command = _pg_base(_require('pg_dump'), b) + ['--format=custom', '--file', str(target)]
            _run(command, b)
        if entry['exists']:
            os.chmod(target, 0o600)
        records.append(entry)
    manifest = dest / 'databases.json'
    manifest.write_text(json.dumps(records), encoding='utf-8')
    os.chmod(manifest, 0o600)


def restore_databases(directory, urls):
    root = Path(directory)
    backends = _backends(urls)
    records = json.loads((root / 'databases.json').read_text(encoding='utf-8'))
    if not isinstance(records, list) or [e['backend'] for e in records] != [_public(b) for b in backends]:
        raise ValueError('Database snapshot does not match the current configuration')
    for i, entry in enumerate(records):
        if entry['snapshot'] != f'db-{i}.backup': raise ValueError('Invalid snapshot name')
        if entry['exists'] and not (root / entry['snapshot']).is_file(): raise ValueError('Missing database snapshot')
    for entry, b in zip(records, backends):
        target = root / entry['snapshot']
        if b['kind'] == 'sqlite':
            path = Path(b['path'])
            if entry['exists']:
                path.parent.mkdir(parents=True, exist_ok=True)
                temporary = path.with_name(path.name + '.zagros-restore-tmp')
                shutil.copyfile(target, temporary)
                os.chmod(temporary, 0o600)
                os.replace(temporary, path)
            elif path.exists(): path.unlink()
            for suffix in ('-wal', '-shm'): Path(str(path) + suffix).unlink(missing_ok=True)
        elif b['kind'] == 'mysql':
            command = _mysql_base(_require('mysql'), b)
            with target.open('rb') as source: _run(command, b, stdin=source)
        else:
            _check_postgres_schema(b)
            command = _pg_base(_require('psql'), b) + [
                '--no-psqlrc', '-X', '-v', 'ON_ERROR_STOP=1', '-c',
                'DROP SCHEMA public CASCADE; CREATE SCHEMA public;']
            _run(command, b, stdout=subprocess.DEVNULL)
            command = _pg_base(_require('pg_restore'), b) + [
                '--exit-on-error', '--no-owner', '--no-privileges', str(target)]
            _run(command, b)
