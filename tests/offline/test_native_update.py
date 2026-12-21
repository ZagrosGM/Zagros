import importlib.util
from pathlib import Path
import sqlite3

import pytest

spec = importlib.util.spec_from_file_location('native_update', Path(__file__).resolve().parents[2] / 'app/platform/native_update.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def test_snapshot_and_restore_distinct_sqlite_databases(tmp_path):
    db1, db2 = tmp_path / 'a.db', tmp_path / 'b.db'
    for db in (db1, db2):
        with sqlite3.connect(db) as con:
            con.execute('create table items (name text)')
            con.execute("insert into items values ('before')")
    urls = [f'sqlite:///{db1}', f'sqlite:///{db2}']
    snapshot = tmp_path / 'snapshot'
    module.backup_databases(snapshot, urls)
    for db in (db1, db2):
        with sqlite3.connect(db) as con:
            con.execute("update items set name='after'")
    module.restore_databases(snapshot, urls)
    for db in (db1, db2):
        with sqlite3.connect(db) as con:
            assert con.execute('select name from items').fetchone() == ('before',)


def test_invalid_database_is_refused_before_snapshot(tmp_path):
    with pytest.raises(ValueError, match='Unsupported database URL'):
        module.backup_databases(tmp_path / 'snapshot', ['sqlite:////var/lib/zagros/db.sqlite3', 'oracle://host/db'])
    assert not (tmp_path / 'snapshot').exists()


def test_restore_rejects_a_different_database(tmp_path):
    one = f'sqlite:///{tmp_path}/one.db'
    module.backup_databases(tmp_path / 'snapshot', [one])
    with pytest.raises(ValueError, match='does not match'):
        module.restore_databases(tmp_path / 'snapshot', [f'sqlite:///{tmp_path}/other.db'])


def test_update_transaction_success_and_migration_failure(tmp_path):
    import hashlib
    import io
    import os
    import subprocess
    import tarfile

    installer = (Path(__file__).resolve().parents[2] / 'offline-install.sh').read_text()
    function = installer[installer.index('install_cli() {'):installer.index('\nmain() {')]
    wrapper = tmp_path / 'wrapper'
    subprocess.run(['bash', '-c', f'''set -euo pipefail
CLI_PATH={str(wrapper)!r}
log_info() {{ :; }}
log_ok() {{ :; }}
{function}
install_cli
'''], check=True)
    home, data, bindir, fake = [tmp_path / n for n in ('opt', 'data', 'bin', 'fake')]
    for directory in (home / 'bin', data, bindir, fake): directory.mkdir(parents=True)
    (home / '.env').write_text('X=1\n')
    (home / 'bin/zagros').write_text('old binary')
    (home / 'bin/zagros').chmod(0o755)
    installed_cli = bindir / 'zagros'
    installed_cli.write_text('old cli')
    text = wrapper.read_text().replace('/opt/zagros', str(home)).replace('/var/lib/zagros', str(data)).replace('/usr/local/bin', str(bindir))
    text = text.replace('[[ "${EUID}" -eq 0 ]] ||', 'true ||')
    wrapper.write_text(text)
    (fake / 'systemctl').write_text('#!/bin/sh\nexit 0\n')
    (fake / 'curl').write_text('''#!/bin/bash
while (($#)); do
  if [[ "$1" == -o ]]; then out="$2"; shift 2; else url="$1"; shift; fi
done
case "$url" in */SHA256SUMS) cp "$FIXTURE/SHA256SUMS" "$out" ;; *) cp "$FIXTURE/release.tar.gz" "$out" ;; esac
''')
    for path in fake.iterdir(): path.chmod(0o755)
    # The fake binary models snapshot/migrate/health contracts without touching a real panel.
    binary = b'''#!/bin/bash
case "$1" in
  --native-check-db) exit 0 ;;
  --native-backup-db) mkdir "$2"; echo old > "$2/snapshot" ;;
  --native-restore-db) test -f "$2/snapshot"; echo restored >> "$TEST_LOG" ;;
  --native-create-backup) touch "$2" ;;
  --native-restore-backup) test -f "$2"; echo restored >> "$TEST_LOG" ;;
  --native-migrate) [[ "${FAIL_MIGRATE:-0}" != 1 ]] ;;
  hostctl) echo '{"ok":true,"healthy":true}' ;;
  *) exit 2 ;;
esac
'''
    export = b'''#!/bin/bash
[[ "$1" == --export-cli ]]
printf '#!/bin/sh\\necho new-cli\\n' > "$2"
chmod +x "$2"
'''
    files = {'zagros/zagros': binary, 'zagros/_internal/zagros-native-update-v1': b'native-update-v1\n', 'offline-install.sh': export}
    archive = tmp_path / 'release.tar.gz'
    with tarfile.open(archive, 'w:gz') as t:
        for name, content in files.items():
            entry = tarfile.TarInfo(name); entry.mode = 0o755 if name.endswith('zagros') or name.endswith('.sh') else 0o644; entry.size = len(content)
            t.addfile(entry, io.BytesIO(content))
    (tmp_path / 'SHA256SUMS').write_text(hashlib.sha256(archive.read_bytes()).hexdigest() + '  zagros-linux-amd64.tar.gz\n')
    env = {**os.environ, 'PATH': str(fake) + ':' + os.environ['PATH'], 'FIXTURE': str(tmp_path), 'TEST_LOG': str(tmp_path / 'log')}
    # Failed migration restores the original binary and does not replace CLI.
    failed = subprocess.run([str(wrapper), 'update', '--version', 'v1.2.3'], env={**env, 'FAIL_MIGRATE': '1'}, capture_output=True, text=True)
    assert failed.returncode != 0, failed.stdout + failed.stderr
    assert (home / 'bin/zagros').read_text() == 'old binary'
    assert installed_cli.read_text() == 'old cli'
    assert (tmp_path / 'log').exists(), failed.stdout + failed.stderr
    assert 'restored' in (tmp_path / 'log').read_text()
    success = subprocess.run([str(wrapper), 'update', '--version', 'v1.2.3'], env=env, capture_output=True, text=True)
    assert success.returncode == 0, success.stdout + success.stderr
    assert (home / 'bin/zagros').read_bytes() == binary
    assert 'new-cli' in installed_cli.read_text()

    # An update may temporarily start a stopped panel for validation but
    # must leave it stopped on success and never start it during rollback.
    systemctl = fake / 'systemctl'
    systemctl.write_text('''#!/bin/bash
printf '%s\\n' "$*" >> "$SYSTEMCTL_LOG"
case "$1" in
 is-active) [[ -f "$ACTIVE_FLAG" ]] ;;
 start) touch "$ACTIVE_FLAG" ;;
 stop) rm -f "$ACTIVE_FLAG" ;;
 *) exit 0 ;;
esac
''')
    inactive_env = {**env, 'SYSTEMCTL_LOG': str(tmp_path / 'systemctl.log'), 'ACTIVE_FLAG': str(tmp_path / 'active')}
    failed = subprocess.run([str(wrapper), 'update', '--version', 'v1.2.3'], env={**inactive_env, 'FAIL_MIGRATE': '1'}, capture_output=True, text=True)
    assert failed.returncode != 0
    assert not (tmp_path / 'active').exists()
    assert not any(line.startswith('start ') for line in (tmp_path / 'systemctl.log').read_text().splitlines())
    (tmp_path / 'systemctl.log').unlink()
    success = subprocess.run([str(wrapper), 'update', '--version', 'v1.2.3'], env=inactive_env, capture_output=True, text=True)
    assert success.returncode == 0, success.stdout + success.stderr
    assert not (tmp_path / 'active').exists()
    assert any(line.startswith('start ') for line in (tmp_path / 'systemctl.log').read_text().splitlines())


def test_server_url_normalization_and_secret_not_in_manifest(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(module, '_require', lambda tool: tool)
    def run(command, backend, **kwargs):
        calls.append(command)
        if command[0] == 'mysqldump':
            kwargs['stdout'].write(b'SQL-DUMP')
    monkeypatch.setattr(module, '_run', run)
    url = 'mysql+pymysql://panel:verysecret@localhost:3306/zagros'
    module.backup_databases(tmp_path / 'snapshot', [url, url])
    manifest = (tmp_path / 'snapshot/databases.json').read_text()
    assert 'verysecret' not in manifest
    assert manifest.count('db-0.backup') == 1
    assert all('verysecret' not in str(command) for command in calls)


def test_postgres_requires_owned_public_schema(monkeypatch):
    class Result:
        stdout = 'public:false\n'
    monkeypatch.setattr(module, '_require', lambda tool: tool)
    monkeypatch.setattr(module, '_run', lambda *args, **kwargs: Result())
    url = 'postgresql+psycopg2://panel:secret@localhost/zagros'
    with pytest.raises(ValueError, match='own the public schema'):
        module.check_databases([url])


def test_frozen_external_clients_use_original_libraries(monkeypatch):
    monkeypatch.setattr(module.sys, 'frozen', True, raising=False)
    monkeypatch.setenv('LD_LIBRARY_PATH', '/frozen/lib')
    monkeypatch.setenv('LD_LIBRARY_PATH_ORIG', '/host/lib')
    result = module._env({'kind': 'mysql', 'password': 'secret'})
    assert result['LD_LIBRARY_PATH'] == '/host/lib'
    assert 'LD_LIBRARY_PATH_ORIG' not in result
    assert result['MYSQL_PWD'] == 'secret'
