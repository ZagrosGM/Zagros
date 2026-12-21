import importlib.util
import io
import os
from pathlib import Path
import sqlite3
import tarfile

import pytest

ROOT = Path(__file__).resolve().parents[2]

def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'app/platform' / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

backup = load('native_backup')
db_ops = load('native_update')


def fixture(tmp_path):
    data = tmp_path / 'data'
    (data / 'backups').mkdir(parents=True)
    (data / 'cores/xray/bin').mkdir(parents=True)
    (data / 'cores/xray/bin/xray').write_text('core-v1')
    (data / 'app').mkdir()
    (data / 'app/templates').symlink_to('/opt/zagros/bin/_internal/app/templates')
    (data / 'logs').mkdir()
    (data / 'logs/panel.log').write_text('log')
    env = tmp_path / '.env'; env.write_text('UVICORN_PORT=8000\n')
    db = data / 'zagros.db'
    with sqlite3.connect(db) as con:
        con.execute('create table items(v text)')
        con.execute("insert into items values ('before')")
    urls = [f'sqlite:///{db}', f'sqlite:///{db}']
    return data, env, db, urls


def test_backup_restore_sqlite_and_data(tmp_path):
    data, env, db, urls = fixture(tmp_path)
    path = data / 'backups/full.tar.gz'
    backup.create_backup(path, data, env, urls, db_ops)
    assert os.stat(path).st_mode & 0o777 == 0o600
    backup.validate_backup(path, data, urls, db_ops)
    (data / 'cores/xray/bin/xray').write_text('core-v2')
    (data / 'new-file').write_text('remove me')
    env.write_text('UVICORN_PORT=9000\n')
    with sqlite3.connect(db) as con:
        con.execute("update items set v='after'")
        con.execute('create table introduced(v int)')
    backup.restore_backup(path, data, env, urls, db_ops)
    with sqlite3.connect(db) as con:
        assert con.execute('select v from items').fetchone() == ('before',)
        assert con.execute("select name from sqlite_master where name='introduced'").fetchone() is None
    assert (data / 'cores/xray/bin/xray').read_text() == 'core-v1'
    assert not (data / 'new-file').exists()
    assert (data / 'app/templates').is_symlink()
    assert not (data / 'logs/panel.log').exists()  # --logs was not requested
    assert env.read_text() == 'UVICORN_PORT=8000\n'
    assert path.exists()  # backup directory survives restoration


def test_restore_rejects_different_database_and_traversal(tmp_path):
    data, env, db, urls = fixture(tmp_path)
    path = data / 'backups/full.tar.gz'
    backup.create_backup(path, data, env, urls, db_ops)
    with pytest.raises(ValueError, match='database settings'):
        backup.restore_backup(path, data, env, [f'sqlite:///{data}/other.db'], db_ops)
    assert (data / 'cores/xray/bin/xray').exists()
    evil = data / 'backups/evil.tar.gz'
    with tarfile.open(evil, 'w:gz') as tar:
        entry = tarfile.TarInfo('../outside'); entry.size = 3
        tar.addfile(entry, io.BytesIO(b'bad'))
    with pytest.raises(ValueError, match='Unsafe'):
        backup.restore_backup(evil, data, env, urls, db_ops)
    assert not (tmp_path / 'outside').exists()
    assert (data / 'cores/xray/bin/xray').exists()


def test_logs_option_and_unsafe_symlink(tmp_path):
    data, env, db, urls = fixture(tmp_path)
    path = data / 'backups/with-logs.tar.gz'
    backup.create_backup(path, data, env, urls, db_ops, include_logs=True)
    with tarfile.open(path, 'r:gz') as tar:
        assert 'data/logs/panel.log' in tar.getnames()
    (data / 'bad-link').symlink_to('/etc')
    with pytest.raises(ValueError, match='Unsafe data symlink'):
        backup.create_backup(data / 'backups/bad.tar.gz', data, env, urls, db_ops)
    assert not (data / 'backups/bad.tar.gz').exists()


def test_backup_cli_restores_safety_snapshot_when_restore_fails(tmp_path):
    import subprocess
    script = (ROOT / 'offline-install.sh').read_text()
    function = script[script.index('install_cli() {'):script.index('\nmain() {')]
    wrapper = tmp_path / 'wrapper'
    subprocess.run(['bash', '-c', f'''set -euo pipefail
CLI_PATH={str(wrapper)!r}
log_info() {{ :; }}
log_ok() {{ :; }}
{function}
install_cli
'''], check=True)
    home, data, bindir, fake = [tmp_path / n for n in ('opt', 'data', 'bin', 'fake')]
    for d in (home / 'bin', data / 'backups', bindir, fake): d.mkdir(parents=True)
    (home / '.env').write_text('UVICORN_PORT=8000\n')
    text = wrapper.read_text().replace('/opt/zagros', str(home)).replace('/var/lib/zagros', str(data)).replace('/usr/local/bin', str(bindir))
    text = text.replace('[[ "${EUID}" -eq 0 ]] ||', 'true ||')
    wrapper.write_text(text)
    binary = home / 'bin/zagros'
    binary.write_text('''#!/bin/bash
printf 'binary %s\\n' "$*" >> "$TEST_LOG"
case "$1" in
  --native-check-db|--native-validate-backup) exit 0 ;;
  --native-create-backup) touch "$2" ;;
  --native-restore-backup) [[ "$2" != */input.tar.gz ]] ;;
  hostctl) echo '{"ok":true,"healthy":true}' ;;
  *) exit 3 ;;
esac
''')
    binary.chmod(0o755)
    systemctl = fake / 'systemctl'
    systemctl.write_text('#!/bin/bash\nprintf "systemctl %s\\n" "$*" >> "$TEST_LOG"\nexit 0\n')
    systemctl.chmod(0o755)
    input_file = tmp_path / 'input.tar.gz'; input_file.touch()
    env = {**os.environ, 'PATH': str(fake) + ':' + os.environ['PATH'], 'TEST_LOG': str(tmp_path / 'log')}
    proc = subprocess.run([str(wrapper), 'restore', str(input_file), '--yes'], capture_output=True, text=True, env=env)
    assert proc.returncode != 0
    log = (tmp_path / 'log').read_text()
    assert '--native-validate-backup ' + str(input_file) in log
    assert '--native-restore-backup ' + str(input_file) in log
    assert '--native-restore-backup ' + str(data / 'backups/zagros-binary-pre-restore-') in log
    assert 'systemctl start zagros' in log
    assert list((data / 'backups').glob('zagros-binary-pre-restore-*'))


def test_cli_clean_keeps_safety_backups(tmp_path):
    import subprocess
    script = (ROOT / 'offline-install.sh').read_text()
    function = script[script.index('install_cli() {'):script.index('\nmain() {')]
    wrapper = tmp_path / 'wrapper'
    subprocess.run(['bash', '-c', f'''set -euo pipefail
CLI_PATH={str(wrapper)!r}
log_info() {{ :; }}
log_ok() {{ :; }}
{function}
install_cli
'''], check=True)
    home, data = tmp_path / 'opt', tmp_path / 'data'
    home.mkdir(); (data / 'backups').mkdir(parents=True)
    text = wrapper.read_text().replace('/opt/zagros', str(home)).replace('/var/lib/zagros', str(data))
    text = text.replace('[[ "${EUID}" -eq 0 ]] ||', 'true ||')
    wrapper.write_text(text)
    for i in range(3):
        p = data / f'backups/zagros-binary-2026010{i}.tar.gz'; p.touch()
        os.utime(p, (i + 1, i + 1))
    safety = data / 'backups/zagros-binary-pre-update-important.tar.gz'; safety.touch()
    proc = subprocess.run([str(wrapper), 'advanced', 'clean', '--keep', '1'], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert sorted(p.name for p in (data / 'backups').iterdir()) == [
        'zagros-binary-20260102.tar.gz', 'zagros-binary-pre-update-important.tar.gz']


def test_native_rollback_and_failed_health_recovery(tmp_path):
    import subprocess
    script = (ROOT / 'offline-install.sh').read_text()
    function = script[script.index('install_cli() {'):script.index('\nmain() {')]
    wrapper = tmp_path / 'wrapper'
    subprocess.run(['bash', '-c', f'''set -euo pipefail
CLI_PATH={str(wrapper)!r}
log_info() {{ :; }}
log_ok() {{ :; }}
{function}
install_cli
'''], check=True)
    home, data, bindir, fake = [tmp_path / n for n in ('opt', 'data', 'bin', 'fake')]
    for d in (home / 'bin', data / 'backups', bindir, fake): d.mkdir(parents=True)
    (home / '.env').write_text('UVICORN_PORT=8000\n')
    text = wrapper.read_text().replace('/opt/zagros', str(home)).replace('/var/lib/zagros', str(data)).replace('/usr/local/bin', str(bindir))
    text = text.replace('[[ "${EUID}" -eq 0 ]] ||', 'true ||')
    wrapper.write_text(text)
    newer = '''#!/bin/bash
printf 'new %s\\n' "$*" >> "$TEST_LOG"
case "$1" in
 --native-check-db|--native-validate-backup|--native-restore-backup) exit 0 ;;
 --native-create-backup) touch "$2" ;;
 hostctl) echo '{"ok":true,"healthy":true}' ;;
 *) exit 2 ;;
esac
'''
    older = '''#!/bin/bash
printf 'old %s\\n' "$*" >> "$TEST_LOG"
if [[ "$1" == hostctl ]]; then
 if [[ "${FAIL_OLD_HEALTH:-0}" == 1 ]]; then echo '{"ok":true,"healthy":false}'; else echo '{"ok":true,"healthy":true}'; fi
else exit 2; fi
'''
    (home / 'bin/zagros').write_text(newer); (home / 'bin/zagros').chmod(0o755)
    installed_cli = bindir / 'zagros'; installed_cli.write_text('new cli')
    update = home / '.native-update.test'; (update / 'previous-bin/_internal').mkdir(parents=True)
    (update / 'previous-bin/zagros').write_text(older); (update / 'previous-bin/zagros').chmod(0o755)
    (update / 'previous-bin/_internal/zagros-native-update-v1').write_text('native-update-v1\n')
    (update / 'previous-cli').write_text('old cli')
    (update / 'previous-version').write_text('1.1.5\n')
    (update / 'complete').touch()
    archive = data / 'backups/zagros-binary-pre-update-test.tar.gz'; archive.touch()
    (update / 'pre-update-backup').write_text(str(archive) + '\n')
    (fake / 'systemctl').write_text('#!/bin/sh\nexit 0\n')
    (fake / 'sleep').write_text('#!/bin/sh\nexit 0\n')
    for p in fake.iterdir(): p.chmod(0o755)
    env = {**os.environ, 'PATH': str(fake) + ':' + os.environ['PATH'], 'TEST_LOG': str(tmp_path / 'log')}
    args = [str(wrapper), 'advanced', 'rollback', '--to', 'v1.1.5', '--yes']
    failure = subprocess.run(args, capture_output=True, text=True, env={**env, 'FAIL_OLD_HEALTH': '1'})
    assert failure.returncode != 0
    assert (home / 'bin/zagros').read_text() == newer
    assert (update / 'previous-bin/zagros').read_text() == older
    assert installed_cli.read_text() == 'new cli'
    assert (update / 'complete').exists()
    assert 'new --native-restore-backup ' + str(data / 'backups/zagros-binary-pre-rollback-') in (tmp_path / 'log').read_text()
    success = subprocess.run(args, capture_output=True, text=True, env=env)
    assert success.returncode == 0, success.stdout + success.stderr
    assert (home / 'bin/zagros').read_text() == older
    assert installed_cli.read_text() == 'old cli'
    assert not (update / 'complete').exists() and (update / 'rolled-back').exists()


def test_backup_never_replays_live_host_requests(tmp_path):
    data, env, db, urls = fixture(tmp_path)
    actions = data / 'host-actions'; actions.mkdir()
    (actions / 'panel-network.request.json').write_text('old request')
    (actions / '.agent-ready').write_text('')
    path = data / 'backups/full.tar.gz'
    backup.create_backup(path, data, env, urls, db_ops)
    with tarfile.open(path, 'r:gz') as tar:
        assert not any(name.startswith('data/host-actions') for name in tar.getnames())
    (actions / 'panel-network.request.json').write_text('current request')
    backup.restore_backup(path, data, env, urls, db_ops)
    assert (actions / 'panel-network.request.json').read_text() == 'current request'
    assert (actions / '.agent-ready').exists()


def test_native_repair_recreates_missing_unit_and_recovers_on_failure(tmp_path):
    import subprocess
    script = (ROOT / 'offline-install.sh').read_text()
    function = script[script.index('install_cli() {'):script.index('\nmain() {')]
    wrapper = tmp_path / 'wrapper'
    subprocess.run(['bash', '-c', f'''set -euo pipefail
CLI_PATH={str(wrapper)!r}
log_info() {{ :; }}
log_ok() {{ :; }}
{function}
install_cli
'''], check=True)
    home, data, units, fake = [tmp_path / n for n in ('opt', 'data', 'units', 'fake')]
    for d in (home / 'bin/_internal/app/templates', data, units, fake): d.mkdir(parents=True)
    envfile = home / '.env'; envfile.write_text('UVICORN_PORT=8000\n'); envfile.chmod(0o644)
    text = (wrapper.read_text().replace('/opt/zagros', str(home)).replace('/var/lib/zagros', str(data))
            .replace('/etc/systemd/system', str(units)))
    text = text.replace('[[ "${EUID}" -eq 0 ]] ||', 'true ||')
    wrapper.write_text(text)
    binary = home / 'bin/zagros'
    binary.write_text('''#!/bin/bash
printf 'binary %s\\n' "$*" >> "$TEST_LOG"
case "$1" in
 --native-check-db|--native-restore-backup) exit 0 ;;
 --native-create-backup) touch "$2" ;;
 --native-migrate) [[ "${FAIL_MIGRATE:-0}" != 1 ]] ;;
 hostctl) echo '{"ok":true,"healthy":true}' ;;
 *) exit 2 ;;
esac
'''); binary.chmod(0o755)
    systemctl = fake / 'systemctl'
    systemctl.write_text('''#!/bin/bash
printf 'systemctl %s\\n' "$*" >> "$TEST_LOG"
[[ "$1" != is-enabled ]]
'''); systemctl.chmod(0o755)
    env = {**os.environ, 'PATH': str(fake) + ':' + os.environ['PATH'], 'TEST_LOG': str(tmp_path / 'log')}
    fail = subprocess.run([str(wrapper), 'advanced', 'repair'], env={**env, 'FAIL_MIGRATE': '1'}, capture_output=True, text=True)
    assert fail.returncode != 0
    assert not (units / 'zagros.service').exists()
    assert 'binary --native-restore-backup ' in (tmp_path / 'log').read_text()
    ok = subprocess.run([str(wrapper), 'advanced', 'repair'], env=env, capture_output=True, text=True)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert (units / 'zagros.service').is_file()
    assert (data / 'app/templates').is_symlink()
    assert envfile.stat().st_mode & 0o777 == 0o600


def test_native_prune_keeps_latest_and_failed_update_recovery(tmp_path):
    import subprocess
    script = (ROOT / 'offline-install.sh').read_text()
    function = script[script.index('install_cli() {'):script.index('\nmain() {')]
    wrapper = tmp_path / 'wrapper'
    subprocess.run(['bash', '-c', f'''set -euo pipefail
CLI_PATH={str(wrapper)!r}
log_info() {{ :; }}
log_ok() {{ :; }}
{function}
install_cli
'''], check=True)
    home, data = tmp_path / 'opt', tmp_path / 'data'
    home.mkdir(); (data / 'backups').mkdir(parents=True)
    text = wrapper.read_text().replace('/opt/zagros', str(home)).replace('/var/lib/zagros', str(data))
    text = text.replace('[[ "${EUID}" -eq 0 ]] ||', 'true ||'); wrapper.write_text(text)
    for i in range(3):
        d = home / f'.native-update.{i}'; (d / 'previous-bin').mkdir(parents=True)
        (d / 'complete').touch(); (d / 'pre-update-backup').touch()
        os.utime(d, (i + 1, i + 1))
    failed = home / '.native-update.failed'; (failed / 'previous-bin').mkdir(parents=True)
    (failed / 'pre-update-backup').touch()  # no complete marker
    archive = data / 'backups/zagros-binary-pre-update-save.tar.gz'; archive.touch()
    proc = subprocess.run([str(wrapper), 'advanced', 'prune'], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert not (home / '.native-update.0').exists() and not (home / '.native-update.1').exists()
    assert (home / '.native-update.2').exists() and failed.exists() and archive.exists()
