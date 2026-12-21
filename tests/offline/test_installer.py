"""Non-destructive checks for the binary installer's generated CLI."""
from pathlib import Path
import subprocess

INSTALLER = Path(__file__).resolve().parents[2] / 'offline-install.sh'


def test_installer_emits_a_valid_cli_without_expanding_runtime_commands(tmp_path):
    script = INSTALLER.read_text()
    function = script[script.index('install_cli() {'):script.index('\nmain() {')]
    wrapper = tmp_path / 'zagros'
    harness = f'''set -euo pipefail
CLI_PATH={str(wrapper)!r}
log_info() {{ :; }}
log_ok() {{ :; }}
{function}
install_cli
'''
    subprocess.run(['bash', '-c', harness], check=True)
    subprocess.run(['bash', '-n', str(wrapper)], check=True)
    content = wrapper.read_text()
    assert '$(mktemp -d)' in content
    assert '$(basename "${ARCHIVE}")' in content
    assert subprocess.run([str(wrapper), 'help'], capture_output=True, text=True, check=True).stdout.startswith('zagros — Zagros')


def test_secrets_have_requested_length():
    script = INSTALLER.read_text()
    function = script[script.index('gen_secret() {'):script.index('\ninstall_system_packages() {')]
    for length in (24, 48):
        result = subprocess.run(['bash', '-c', f'set -euo pipefail\n{function}\ngen_secret {length}'],
                                check=True, capture_output=True, text=True)
        assert len(result.stdout.strip()) == length


def test_native_cli_routes_core_and_admin_commands(tmp_path):
    script = INSTALLER.read_text()
    function = script[script.index('install_cli() {'):script.index('\nmain() {')]
    wrapper = tmp_path / 'zagros'
    subprocess.run(['bash', '-c', f'''set -euo pipefail
CLI_PATH={str(wrapper)!r}
log_info() {{ :; }}
log_ok() {{ :; }}
{function}
install_cli
'''], check=True)
    calls = tmp_path / 'calls'
    fake_binary = tmp_path / 'panel'
    fake_binary.write_text(f'#!/usr/bin/env bash\nprintf "panel:%s\\n" "$*" >> {str(calls)!r}\n')
    fake_binary.chmod(0o755)
    systemctl = tmp_path / 'systemctl'
    systemctl.write_text(f'#!/usr/bin/env bash\nprintf "systemctl:%s\\n" "$*" >> {str(calls)!r}\n')
    systemctl.chmod(0o755)
    wrapper.write_text(wrapper.read_text().replace('/opt/zagros/bin/zagros', str(fake_binary)))
    import os
    env = {**os.environ, 'PATH': str(tmp_path) + ':' + os.environ['PATH']}
    subprocess.run([str(wrapper), 'cores', 'install', 'xray', '--no-start'], env=env, check=True)
    subprocess.run([str(wrapper), 'cores', 'install', 'xray'], env=env, check=True)
    subprocess.run([str(wrapper), 'advanced', 'reset-admin', '--username', 'alice', '--password', 'example'], env=env, check=True)
    assert calls.read_text().splitlines() == [
        'panel:hostctl cores-install xray',
        'panel:hostctl cores-install xray',
        'systemctl:restart zagros',
        'panel:hostctl admin-reset --username alice --password example',
    ]


def test_import_core_nested_archive_and_rejects_traversal(tmp_path):
    import io
    import os
    import tarfile

    script = INSTALLER.read_text()
    function = script[script.index('install_cli() {'):script.index('\nmain() {')]
    wrapper = tmp_path / 'zagros'
    subprocess.run(['bash', '-c', f'''set -euo pipefail
CLI_PATH={str(wrapper)!r}
log_info() {{ :; }}
log_ok() {{ :; }}
{function}
install_cli
'''], check=True)
    wrapper.write_text(wrapper.read_text().replace('/var/lib/zagros', str(tmp_path / 'data')))
    systemctl = tmp_path / 'systemctl'
    systemctl.write_text('#!/bin/sh\nexit 0\n')
    systemctl.chmod(0o755)
    env = {**os.environ, 'PATH': str(tmp_path) + ':' + os.environ['PATH']}
    archive = tmp_path / 'core.tar.gz'
    with tarfile.open(archive, 'w:gz') as tar:
        content = b'#!/bin/sh\necho test\n'
        info = tarfile.TarInfo('release/xray')
        info.size = len(content)
        tar.addfile(info, io.BytesIO(content))
    subprocess.run([str(wrapper), 'import-core', str(archive), 'xray'], env=env, check=True)
    assert (tmp_path / 'data/cores/xray/bin/xray').read_bytes() == content
    with tarfile.open(archive, 'w:gz') as tar:
        info = tarfile.TarInfo('../escaped')
        info.size = 1
        tar.addfile(info, io.BytesIO(b'x'))
    result = subprocess.run([str(wrapper), 'import-core', str(archive), 'xray'], env=env, capture_output=True)
    assert result.returncode != 0
    assert not (tmp_path / 'escaped').exists()
    result = subprocess.run([str(wrapper), 'import-core', str(archive), '../x'], env=env, capture_output=True)
    assert result.returncode != 0


def test_help_and_env_commands(tmp_path):
    script = INSTALLER.read_text()
    function = script[script.index('install_cli() {'):script.index('\nmain() {')]
    wrapper = tmp_path / 'zagros'
    subprocess.run(['bash', '-c', f'''set -euo pipefail
CLI_PATH={str(wrapper)!r}
log_info() {{ :; }}
log_ok() {{ :; }}
{function}
install_cli
'''], check=True)
    config = tmp_path / 'panel.env'
    config.write_text('UVICORN_PORT=8000\nSECRET_KEY=sensitive\n')
    wrapper.write_text(wrapper.read_text().replace('/opt/zagros/.env', str(config)))
    default = subprocess.run([str(wrapper)], capture_output=True, text=True, check=True).stdout
    assert default == subprocess.run([str(wrapper), 'help'], capture_output=True, text=True, check=True).stdout
    assert 'builder' in default and 'Docker' in default
    shown = subprocess.run([str(wrapper), 'env', 'show'], capture_output=True, text=True, check=True).stdout
    assert 'SECRET_KEY=****' in shown and 'sensitive' not in shown
    subprocess.run([str(wrapper), 'env', 'set', 'UVICORN_PORT', '8001'], check=True)
    assert 'UVICORN_PORT=8001' in config.read_text()


def test_master_secret_rotation_is_blocked_for_server_databases(tmp_path):
    script = INSTALLER.read_text()
    function = script[script.index('install_cli() {'):script.index('\nmain() {')]
    wrapper = tmp_path / 'zagros'
    subprocess.run(['bash', '-c', f'''set -euo pipefail
CLI_PATH={str(wrapper)!r}
log_info() {{ :; }}
log_ok() {{ :; }}
{function}
install_cli
'''], check=True)
    config = tmp_path / 'panel.env'
    config.write_text('ZAGROS_DATABASE_URL=postgresql+psycopg://panel:pass@localhost/panel\nZAGROS_SECRET_KEY=existing-key\n')
    wrapper.write_text(wrapper.read_text().replace('/opt/zagros/.env', str(config)))
    proc = subprocess.run([str(wrapper), 'env', 'set', 'ZAGROS_SECRET_KEY', 'new-key'], capture_output=True, text=True)
    assert proc.returncode != 0 and 'existing-key' in config.read_text()
    assert 'existing-key' not in proc.stdout + proc.stderr
    subprocess.run([str(wrapper), 'env', 'set', 'ZAGROS_SECRET_KEY', 'existing-key'], check=True)
    subprocess.run([str(wrapper), 'env', 'set', 'ZAGROS_SECRET_KEY', 'new-key', '--force'], check=True)
    assert 'ZAGROS_SECRET_KEY=new-key' in config.read_text()


def test_builder_lifecycle_conflicts_and_failure_recovery(tmp_path):
    import os
    script = INSTALLER.read_text()
    function = script[script.index('install_cli() {'):script.index('\nmain() {')]
    wrapper = tmp_path / 'zagros'
    subprocess.run(['bash', '-c', f'''set -euo pipefail
CLI_PATH={str(wrapper)!r}
log_info() {{ :; }}
log_ok() {{ :; }}
{function}
install_cli
'''], check=True)
    home, data, fake = [tmp_path / n for n in ('home', 'data', 'fake')]
    for d in (home / 'bin', data, fake): d.mkdir(parents=True)
    binary = home / 'bin/zagros'; binary.write_text('#!/bin/sh\n'); binary.chmod(0o755)
    config = home / '.env'; config.write_text('EXISTING=kept\n')
    text = wrapper.read_text().replace('/opt/zagros', str(home)).replace('/var/lib/zagros', str(data))
    text = text.replace('[[ "$EUID" -eq 0 ]] ||', 'true ||').replace('[[ "${EUID}" -eq 0 ]] ||', 'true ||'); wrapper.write_text(text)
    docker = fake / 'docker'
    docker.write_text('''#!/bin/bash
printf '%s\\n' "$*" >> "$TEST_LOG"
if [[ "$*" == *"compose version"* || "$1" == info ]]; then exit 0; fi
if [[ "$*" == *"ps -aq"* ]]; then [[ -f "$PROJECT_FLAG" ]] && echo 123; exit 0; fi
if [[ "$*" == *"ps --status running -q worker"* ]]; then [[ -f "$RUNNING_FLAG" ]] && echo running; exit 0; fi
if [[ "$*" == *"up -d worker"* && "${FAIL_WORKER:-0}" == 1 ]]; then exit 7; fi
if [[ "$*" == *"up -d worker"* ]]; then touch "$PROJECT_FLAG" "$RUNNING_FLAG"; fi
if [[ "$*" == *"stop worker"* ]]; then rm -f "$RUNNING_FLAG"; fi
if [[ "$*" == *"down --remove-orphans"* ]]; then rm -f "$PROJECT_FLAG"; fi
exit 0
'''); docker.chmod(0o755)
    systemctl = fake / 'systemctl'; systemctl.write_text('#!/bin/sh\n[ "$1" != is-active ]\n'); systemctl.chmod(0o755)
    ss = fake / 'ss'; ss.write_text('#!/bin/sh\n[ "${PORT_BUSY:-0}" != 1 ] || echo occupied\n'); ss.chmod(0o755)
    env = {**os.environ, 'PATH': str(fake) + ':' + os.environ['PATH'], 'TEST_LOG': str(tmp_path / 'log'), 'PROJECT_FLAG': str(tmp_path / 'project'), 'RUNNING_FLAG': str(tmp_path / 'running')}
    help_result = subprocess.run([str(wrapper), 'builder', 'help'], env=env, capture_output=True, text=True)
    assert help_result.returncode == 0 and 'pickle' in help_result.stdout
    busy = subprocess.run([str(wrapper), 'builder', 'install'], env={**env, 'PORT_BUSY': '1'}, capture_output=True, text=True)
    assert busy.returncode != 0 and '6379' in busy.stderr
    assert config.read_text() == 'EXISTING=kept\n'
    failed = subprocess.run([str(wrapper), 'builder', 'install'], env={**env, 'FAIL_WORKER': '1'}, capture_output=True, text=True)
    assert failed.returncode != 0 and config.read_text() == 'EXISTING=kept\n'
    assert not (home / 'native-builder.yml').exists()
    ok = subprocess.run([str(wrapper), 'builder', 'install'], env=env, capture_output=True, text=True)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    compose = (home / 'native-builder.yml').read_text()
    assert 'ghcr.io/zagrosgm/zagros-build-worker:latest' in compose
    assert '--protected-mode' in compose and '"--bind", "127.0.0.1"' in compose
    import yaml
    stack = yaml.safe_load(compose)['services']
    assert stack['redis']['command'] == ['redis-server', '--save', '', '--appendonly', 'no', '--bind', '127.0.0.1', '--protected-mode', 'yes']
    assert stack['worker']['depends_on']['redis']['condition'] == 'service_healthy'
    assert 'ZAGROS_REDIS_URL=redis://127.0.0.1:6379/0' in config.read_text()
    assert 'ZAGROS_BUILD_STACK=1' in config.read_text()
    assert 'pending' in ok.stdout
    denied = subprocess.run([str(wrapper), 'advanced', 'migrate'], env=env, capture_output=True, text=True)
    assert denied.returncode != 0 and 'builder stop' in denied.stderr
    subprocess.run([str(wrapper), 'builder', 'stop'], env=env, check=True)
    assert not (tmp_path / 'running').exists()
    subprocess.run([str(wrapper), 'builder', 'start'], env=env, check=True)
    assert (tmp_path / 'running').exists()
    subprocess.run([str(wrapper), 'builder', 'logs', 'redis', '--tail', '5', '--no-follow'], env=env, check=True)
    assert 'logs --tail=5 redis' in (tmp_path / 'log').read_text()
    subprocess.run([str(wrapper), 'builder', 'uninstall'], env=env, check=True)
    assert 'ZAGROS_BUILD_STACK=0' in config.read_text()
    assert (data / 'build-worker').is_dir()
