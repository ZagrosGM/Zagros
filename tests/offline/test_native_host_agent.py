import json
import os
from pathlib import Path
import subprocess
import time

ROOT = Path(__file__).resolve().parents[2]
AGENT = ROOT / 'native-agent/zagros-native-host-agent'


def fixture(tmp_path):
    home, data, fake = tmp_path / 'home', tmp_path / 'data', tmp_path / 'fake'
    home.mkdir(); (data / 'host-actions').mkdir(parents=True); fake.mkdir()
    envfile = home / '.env'; envfile.write_text('UVICORN_HOST=127.0.0.1\nUVICORN_PORT=8000\nTLS_MODE=off\n')
    agent = tmp_path / 'agent'
    # Production enforces root; tests replace the guard and use only mock executables.
    agent.write_text(AGENT.read_text().replace('[[ $EUID -eq 0 ]] ||', 'true ||'))
    agent.chmod(0o755)
    programs = {
        'systemctl': '''#!/bin/bash
printf 'systemctl %s\\n' "$*" >> "$TEST_LOG"
if [[ "$1" == show ]]; then echo 999; fi
exit 0
''',
        'ss': '''#!/bin/bash
printf '%s' "${MOCK_SS:-}"
''',
        'curl': '''#!/bin/bash
printf 'curl %s\\n' "$*" >> "$TEST_LOG"
[[ "${MOCK_CURL_FAIL:-0}" != 1 ]]
''',
        'panel-cli': '#!/bin/sh\nexit 0\n',
        'sleep': '#!/bin/sh\nexit 0\n',
    }
    for name, body in programs.items():
        path = fake / name; path.write_text(body); path.chmod(0o755)
    env = {**os.environ, 'PATH': str(fake) + ':' + os.environ['PATH'],
           'ZAGROS_HOME': str(home), 'ZAGROS_DATA': str(data),
           'ZAGROS_PANEL_CLI': str(fake / 'panel-cli'), 'TEST_LOG': str(tmp_path / 'log')}
    return agent, home, data, env


def request(data, **overrides):
    settings = {'port': 8001, 'bind_address': '127.0.0.1', 'scheme': 'http',
                'domain': None, 'tls_certificate_id': None, 'trusted_proxies': [],
                'hsts': False, 'redirect_http_to_https': False}
    settings.update(overrides)
    action = {'version': 1, 'operation_id': 'a' * 32, 'requested_at': int(time.time()), 'settings': settings}
    (data / 'host-actions/panel-network.request.json').write_text(json.dumps(action))


def test_native_agent_applies_network_and_restores_on_failed_probe(tmp_path):
    agent, home, data, env = fixture(tmp_path)
    request(data)
    result = subprocess.run([str(agent)], env=env, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert 'UVICORN_PORT=8001' in (home / '.env').read_text()
    payload = json.loads((data / 'host-actions/panel-network.result.json').read_text())
    assert payload['status'] == 'success' and not payload['rolled_back']
    before = (home / '.env').read_text()
    request(data, port=8002)
    result = subprocess.run([str(agent)], env={**env, 'MOCK_CURL_FAIL': '1'}, capture_output=True, text=True)
    assert result.returncode != 0
    assert (home / '.env').read_text() == before
    payload = json.loads((data / 'host-actions/panel-network.result.json').read_text())
    assert payload['status'] == 'failed' and payload['rolled_back']


def test_native_agent_rejects_foreign_listener_and_invalid_operation(tmp_path):
    agent, home, data, env = fixture(tmp_path)
    before = (home / '.env').read_text()
    request(data, port=8000)
    # Matching port but a process other than systemd's MainPID must be refused.
    env['MOCK_SS'] = 'LISTEN 0 1024 0.0.0.0:8000 users:(("zagros",pid=555,fd=9))'
    result = subprocess.run([str(agent)], env=env, capture_output=True, text=True)
    assert result.returncode != 0 and (home / '.env').read_text() == before
    payload = json.loads((data / 'host-actions/panel-network.result.json').read_text())
    assert payload['status'] == 'failed' and not payload['rolled_back']
    request(data)
    path = data / 'host-actions/panel-network.request.json'
    obj = json.loads(path.read_text()); obj['operation_id'] = '../escape' * 5; path.write_text(json.dumps(obj))
    result = subprocess.run([str(agent)], env=env, capture_output=True, text=True)
    assert result.returncode != 0 and (home / '.env').read_text() == before
    assert not (data / 'escape').exists()


def test_native_agent_restart_request_and_ipv6_probe(tmp_path):
    agent, home, data, env = fixture(tmp_path)
    restart = {'version': 1, 'action': 'restart-panel', 'requested_at': int(time.time()), 'operation_id': 'restart-1'}
    (data / 'host-actions/panel-restart.request.json').write_text(json.dumps(restart))
    result = subprocess.run([str(agent)], env=env, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    payload = json.loads((data / 'host-actions/panel-restart.result.json').read_text())
    assert payload['status'] == 'ok'
    request(data, bind_address='::')
    result = subprocess.run([str(agent)], env=env, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert 'http://[::1]:8001/dashboard/' in Path(env['TEST_LOG']).read_text()


def test_install_host_agent_only_marks_ready_after_heartbeat(tmp_path):
    installer = (ROOT / 'offline-install.sh').read_text()
    function = installer[installer.index('install_cli() {'):installer.index('\nmain() {')]
    wrapper = tmp_path / 'wrapper'
    subprocess.run(['bash', '-c', f'''set -euo pipefail
CLI_PATH={str(wrapper)!r}
log_info() {{ :; }}
log_ok() {{ :; }}
{function}
install_cli
'''], check=True)
    home, data, lib, units, fake = [tmp_path / n for n in ('opt', 'data', 'lib', 'units', 'fake')]
    source = home / 'bin/_internal/native-agent'; source.mkdir(parents=True)
    data.mkdir(); lib.mkdir(); units.mkdir(); fake.mkdir()
    for name in ('zagros-native-host-agent', 'zagros-ssh-accounting-agent'):
        (source / name).write_bytes((ROOT / 'native-agent' / name).read_bytes())
    text = (wrapper.read_text().replace('/opt/zagros', str(home)).replace('/var/lib/zagros', str(data))
            .replace('/usr/local/libexec', str(lib)).replace('/etc/systemd/system', str(units)))
    text = text.replace('[[ "${EUID}" -eq 0 ]] ||', 'true ||')
    wrapper.write_text(text)
    systemctl = fake / 'systemctl'
    systemctl.write_text('''#!/bin/bash
if [[ "${FAIL_SYSTEMCTL:-0}" == 1 ]]; then exit 1; fi
if [[ "$1 $2" == 'restart zagros-ssh-accounting.service' ]]; then
 mkdir -p "$SSH_DATA"
 printf '{"version":1,"totals":{}}\\n' > "$SSH_DATA/host-transport-usage.json"
fi
exit 0
''')
    systemctl.chmod(0o755)
    env = {**os.environ, 'PATH': str(fake) + ':' + os.environ['PATH'], 'SSH_DATA': str(data / 'cores/ssh')}
    proc = subprocess.run([str(wrapper), 'advanced', 'install-host-agent'], capture_output=True, text=True, env=env)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    actions = data / 'host-actions'
    assert (actions / '.agent-ready').is_file()
    assert (actions / '.agent-ready').stat().st_mode & 0o777 == 0o600
    capabilities = json.loads((actions / '.agent-capabilities').read_text())
    assert capabilities['actions'] == ['apply-network', 'restart-panel']
    assert 'Requires=docker.service' not in (units / 'zagros-host-agent.service').read_text()
    assert (lib / 'zagros-native-host-agent').is_file()
    # A failed restart clears stale readiness rather than reporting success.
    proc = subprocess.run([str(wrapper), 'advanced', 'install-host-agent'], capture_output=True, text=True,
                          env={**env, 'FAIL_SYSTEMCTL': '1'})
    assert proc.returncode != 0
    assert not (actions / '.agent-ready').exists()


def test_native_agent_waits_for_maintenance_lock(tmp_path):
    import fcntl
    agent, home, data, env = fixture(tmp_path)
    request(data)
    with open(home / '.native-update.lock', 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        process = subprocess.Popen([str(agent)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(0.2)
        assert process.poll() is None
        fcntl.flock(lock, fcntl.LOCK_UN)
        stdout, stderr = process.communicate(timeout=10)
    assert process.returncode == 0, stdout + stderr
    assert json.loads((data / 'host-actions/panel-network.result.json').read_text())['status'] == 'success'


def test_uninstall_removes_only_native_agent_units(tmp_path):
    installer = (ROOT / 'offline-install.sh').read_text()
    function = installer[installer.index('install_cli() {'):installer.index('\nmain() {')]
    wrapper = tmp_path / 'wrapper'
    subprocess.run(['bash', '-c', f'''set -euo pipefail
CLI_PATH={str(wrapper)!r}
log_info() {{ :; }}
log_ok() {{ :; }}
{function}
install_cli
'''], check=True)
    home, data, lib, units, bins, fake = [tmp_path / n for n in ('opt', 'data', 'lib', 'units', 'bins', 'fake')]
    for d in (home / 'bin', data / 'host-actions', lib, units, bins, fake): d.mkdir(parents=True)
    text = (wrapper.read_text().replace('/opt/zagros', str(home)).replace('/var/lib/zagros', str(data))
            .replace('/usr/local/libexec', str(lib)).replace('/etc/systemd/system', str(units))
            .replace('/usr/local/bin', str(bins)))
    wrapper.write_text(text)
    (home / '.env').write_text('secret')
    (data / 'db.sqlite3').write_text('database')
    (bins / 'zagros').write_text('cli')
    (units / 'zagros.service').write_text('native panel')
    (units / 'zagros-host-agent.service').write_text('ExecStart=' + str(lib / 'zagros-native-host-agent'))
    for name in ('zagros-host-agent.path', 'zagros-host-agent-restart.path', 'zagros-ssh-accounting.service'):
        (units / name).touch()
    for name in ('zagros-native-host-agent', 'zagros-ssh-accounting-agent'): (lib / name).touch()
    for name in ('.agent-ready', '.agent-capabilities'): (data / 'host-actions' / name).touch()
    systemctl = fake / 'systemctl'; systemctl.write_text('#!/bin/sh\nexit 0\n'); systemctl.chmod(0o755)
    env = {**os.environ, 'PATH': str(fake) + ':' + os.environ['PATH']}
    proc = subprocess.run([str(wrapper), 'uninstall'], capture_output=True, text=True, env=env)
    assert proc.returncode == 0, proc.stderr
    assert not (units / 'zagros-host-agent.service').exists()
    assert not (data / 'host-actions/.agent-ready').exists()
    assert not (lib / 'zagros-native-host-agent').exists()
    assert (home / '.env').read_text() == 'secret'
    assert (data / 'db.sqlite3').read_text() == 'database'

    # A Docker agent does not match the native ExecStart and must be preserved.
    (home / 'bin').mkdir()
    (bins / 'zagros').touch(); (units / 'zagros.service').touch()
    docker_unit = units / 'zagros-host-agent.service'; docker_unit.write_text('ExecStart=/usr/local/libexec/zagros-host-agent')
    (units / 'zagros-host-agent.path').touch()
    proc = subprocess.run([str(wrapper), 'uninstall'], capture_output=True, text=True, env=env)
    assert proc.returncode == 0, proc.stderr
    assert docker_unit.exists() and (units / 'zagros-host-agent.path').exists()


def test_doctor_reports_structured_health_without_secrets(tmp_path):
    installer = (ROOT / 'offline-install.sh').read_text()
    function = installer[installer.index('install_cli() {'):installer.index('\nmain() {')]
    wrapper = tmp_path / 'wrapper'
    subprocess.run(['bash', '-c', f'''set -euo pipefail
CLI_PATH={str(wrapper)!r}
log_info() {{ :; }}
log_ok() {{ :; }}
{function}
install_cli
'''], check=True)
    home, data, fake = tmp_path / 'opt', tmp_path / 'data', tmp_path / 'fake'
    (home / 'bin').mkdir(parents=True); data.mkdir(); fake.mkdir()
    envfile = home / '.env'; envfile.write_text('SECRET_KEY=do-not-show\n'); envfile.chmod(0o600)
    binary = home / 'bin/zagros'
    binary.write_text('''#!/bin/sh
printf '%s\\n' '{"ok":true,"healthy":true,"db":{"reachable":true,"up_to_date":true},"cores":{"running":1,"enabled":1,"installed":2}}'
'''); binary.chmod(0o755)
    systemctl = fake / 'systemctl'; systemctl.write_text('#!/bin/sh\nexit 0\n'); systemctl.chmod(0o755)
    text = wrapper.read_text().replace('/opt/zagros', str(home)).replace('/var/lib/zagros', str(data))
    wrapper.write_text(text)
    env = {**os.environ, 'PATH': str(fake) + ':' + os.environ['PATH']}
    proc = subprocess.run([str(wrapper), 'advanced', 'doctor', '--json'], capture_output=True, text=True, env=env)
    assert proc.returncode == 0, proc.stderr
    report = json.loads(proc.stdout)
    assert report['ok'] is True
    assert next(x for x in report['checks'] if x['check'] == 'panel-health')['status'] == 'PASS'
    assert next(x for x in report['checks'] if x['check'] == 'host-agent')['status'] == 'WARN'
    assert 'do-not-show' not in proc.stdout
    systemctl.write_text('#!/bin/sh\nexit 1\n')
    proc = subprocess.run([str(wrapper), 'doctor', '--json'], capture_output=True, text=True, env=env)
    assert proc.returncode == 1 and not json.loads(proc.stdout)['ok']


def test_native_agent_rejects_certificate_path_escape(tmp_path):
    agent, home, data, env = fixture(tmp_path)
    (data / 'certs').mkdir()
    (data / 'outside').mkdir()
    (data / 'outside/fullchain.pem').write_text('not a certificate')
    (data / 'outside/key.pem').write_text('not a key')
    before = (home / '.env').read_text()
    request(data, scheme='https', tls_certificate_id='certs/../outside/fullchain.pem')
    result = subprocess.run([str(agent)], env=env, capture_output=True, text=True)
    assert result.returncode != 0
    assert (home / '.env').read_text() == before
    assert 'outside managed directory' in result.stderr


def test_native_agent_rejects_https_only_flags_on_http(tmp_path):
    agent, home, data, env = fixture(tmp_path)
    before = (home / '.env').read_text()
    request(data, scheme='http', hsts=True)
    proc = subprocess.run([str(agent)], env=env, capture_output=True, text=True)
    assert proc.returncode != 0
    assert 'require HTTPS' in proc.stderr
    assert (home / '.env').read_text() == before
