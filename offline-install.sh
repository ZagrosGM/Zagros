#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Zagros Offline Binary Installer
# Usage:
#   tar zxvf zagros-linux-${ZAGROS_ARCH}.tar.gz
#   sudo bash offline-install.sh
# ==============================================================================

INSTALL_DIR="/opt/zagros"
BIN_DIR="${INSTALL_DIR}/bin"
DATA_DIR="/var/lib/zagros"
CONFIG_DIR="/opt/zagros"
ENV_FILE="${CONFIG_DIR}/.env"
LEGACY_ENV_FILE="/etc/zagros/.env"
SERVICE_FILE="/etc/systemd/system/zagros.service"
CLI_PATH="/usr/local/bin/zagros"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log_info()  { echo -e "${BLUE}[INFO]${NC} $*"; }
log_ok()    { echo -e "${GREEN}[OK]${NC} $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_error() { echo -e "${RED}[ERROR]${NC} $*" >&2; }

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    log_error "Please run this script as root (e.g. sudo bash offline-install.sh)."
    exit 1
  fi
}

detect_source_dir() {
  if [[ -d "${SCRIPT_DIR}/zagros" && -x "${SCRIPT_DIR}/zagros/zagros" ]]; then
    SOURCE_BUNDLE="${SCRIPT_DIR}/zagros"
  elif [[ -x "${SCRIPT_DIR}/zagros" && -f "${SCRIPT_DIR}/alembic.ini" ]]; then
    SOURCE_BUNDLE="${SCRIPT_DIR}"
  else
    log_error "Could not locate extracted Zagros binary directory next to offline-install.sh."
    exit 1
  fi
}

gen_secret() {
  local length="${1:-24}"
  openssl rand -hex "$(( (length + 1) / 2 ))" | cut -c "1-${length}"
}

install_system_packages() {
  if command -v apt-get >/dev/null 2>&1; then
    log_info "Updating package lists and installing base network utilities..."
    DEBIAN_FRONTEND=noninteractive apt-get update -qq || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates curl openssl jq python3 iproute2 iptables nftables procps \
      conntrack wireguard-tools openvpn openssh-client libc6 libgcc-s1 2>/dev/null || \
      log_warn "Some optional system packages could not be installed."
  else
    log_warn "apt-get not found; skipping optional system package installation."
  fi
}

set_env_kv() {
  local key="$1"
  local val="$2"
  mkdir -p "${CONFIG_DIR}"
  touch "${ENV_FILE}"
  if grep -qE "^${key}=" "${ENV_FILE}"; then
    sed -i "s|^${key}=.*|${key}=${val}|" "${ENV_FILE}"
  else
    echo "${key}=${val}" >> "${ENV_FILE}"
  fi
}

setup_database() {
  # Migrate legacy /etc/zagros/.env to /opt/zagros/.env if present
  if [[ ! -f "${ENV_FILE}" && -f "${LEGACY_ENV_FILE}" ]]; then
    mkdir -p "${CONFIG_DIR}"
    cp -a "${LEGACY_ENV_FILE}" "${ENV_FILE}"
    log_ok "Migrated existing .env from ${LEGACY_ENV_FILE} to ${ENV_FILE}."
  fi

  # If updating an existing installation that already has SQLALCHEMY_DATABASE_URL, offer to keep it
  if [[ -f "${ENV_FILE}" ]] && grep -qE "^SQLALCHEMY_DATABASE_URL=" "${ENV_FILE}"; then
    echo ""
    log_info "Existing database configuration found in ${ENV_FILE}."
    read -r -p "Keep existing database configuration? [Y/n]: " KEEP_DB
    KEEP_DB="${KEEP_DB:-Y}"
    if [[ "${KEEP_DB}" =~ ^[Yy]$ ]]; then
      log_ok "Keeping existing database configuration."
      return 0
    fi
  fi

  echo ""
  echo "Select database backend for Zagros:"
  echo "  1) SQLite     (default, lightweight, no extra service)"
  echo "  2) MariaDB    (installs mariadb-server via apt)"
  echo "  3) MySQL      (installs mysql-server via apt)"
  echo "  4) PostgreSQL (installs postgresql via apt)"
  read -r -p "Enter choice [1-4] (default 1): " DB_CHOICE
  DB_CHOICE="${DB_CHOICE:-1}"

  local DB_NAME="zagros" DB_LEGACY_NAME="zagros_legacy"
  local DB_USER="zagros"
  local DB_PASS
  DB_PASS="$(gen_secret 24)"

  case "${DB_CHOICE}" in
    1)
      log_info "Configuring SQLite database..."
      mkdir -p "${DATA_DIR}"
      set_env_kv "SQLALCHEMY_DATABASE_URL" "sqlite:///${DATA_DIR}/db.sqlite3"
      set_env_kv "ZAGROS_DATABASE_URL" "sqlite:///${DATA_DIR}/zagros.db"
      log_ok "SQLite configured (legacy: ${DATA_DIR}/db.sqlite3, platform: ${DATA_DIR}/zagros.db)"
      ;;
    2)
      log_info "Installing and configuring MariaDB..."
      DEBIAN_FRONTEND=noninteractive apt-get update -qq
      DEBIAN_FRONTEND=noninteractive apt-get install -y mariadb-server mariadb-client
      systemctl enable --now mariadb

      mariadb -u root <<EOF
CREATE DATABASE IF NOT EXISTS \`${DB_NAME}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE DATABASE IF NOT EXISTS \`${DB_LEGACY_NAME}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';
ALTER USER '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';
GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${DB_USER}'@'localhost';
GRANT ALL PRIVILEGES ON \`${DB_LEGACY_NAME}\`.* TO '${DB_USER}'@'localhost';
FLUSH PRIVILEGES;
EOF
      set_env_kv "SQLALCHEMY_DATABASE_URL" "mysql+pymysql://${DB_USER}:${DB_PASS}@127.0.0.1:3306/${DB_LEGACY_NAME}"
      set_env_kv "ZAGROS_DATABASE_URL" "mysql+pymysql://${DB_USER}:${DB_PASS}@127.0.0.1:3306/${DB_NAME}"
      log_ok "MariaDB installed and configured (database: ${DB_NAME}, user: ${DB_USER})."
      ;;
    3)
      log_info "Installing and configuring MySQL..."
      DEBIAN_FRONTEND=noninteractive apt-get update -qq
      DEBIAN_FRONTEND=noninteractive apt-get install -y mysql-server mysql-client
      systemctl enable --now mysql

      mysql -u root <<EOF
CREATE DATABASE IF NOT EXISTS \`${DB_NAME}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE DATABASE IF NOT EXISTS \`${DB_LEGACY_NAME}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';
ALTER USER '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';
GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${DB_USER}'@'localhost';
GRANT ALL PRIVILEGES ON \`${DB_LEGACY_NAME}\`.* TO '${DB_USER}'@'localhost';
FLUSH PRIVILEGES;
EOF
      set_env_kv "SQLALCHEMY_DATABASE_URL" "mysql+pymysql://${DB_USER}:${DB_PASS}@127.0.0.1:3306/${DB_LEGACY_NAME}"
      set_env_kv "ZAGROS_DATABASE_URL" "mysql+pymysql://${DB_USER}:${DB_PASS}@127.0.0.1:3306/${DB_NAME}"
      log_ok "MySQL installed and configured (database: ${DB_NAME}, user: ${DB_USER})."
      ;;
    4)
      log_info "Installing and configuring PostgreSQL..."
      DEBIAN_FRONTEND=noninteractive apt-get update -qq
      DEBIAN_FRONTEND=noninteractive apt-get install -y postgresql postgresql-client
      systemctl enable --now postgresql

      su - postgres -c "psql -v ON_ERROR_STOP=1" <<EOF
DO \$\$
BEGIN
   IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = '${DB_USER}') THEN
      CREATE ROLE ${DB_USER} LOGIN PASSWORD '${DB_PASS}';
   ELSE
      ALTER ROLE ${DB_USER} WITH PASSWORD '${DB_PASS}';
   END IF;
END
\$\$;
SELECT 'CREATE DATABASE ${DB_NAME} OWNER ${DB_USER}'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '${DB_NAME}')\gexec
SELECT 'CREATE DATABASE ${DB_LEGACY_NAME} OWNER ${DB_USER}'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '${DB_LEGACY_NAME}')\gexec
GRANT ALL PRIVILEGES ON DATABASE ${DB_NAME} TO ${DB_USER};
GRANT ALL PRIVILEGES ON DATABASE ${DB_LEGACY_NAME} TO ${DB_USER};
EOF
      # PostgreSQL 14 owns public by the cluster admin by default; the panel
      # owner needs schema ownership for migrations and safe update rollback.
      su - postgres -c "psql -v ON_ERROR_STOP=1 -d ${DB_NAME} -c 'ALTER SCHEMA public OWNER TO ${DB_USER}'"
      su - postgres -c "psql -v ON_ERROR_STOP=1 -d ${DB_LEGACY_NAME} -c 'ALTER SCHEMA public OWNER TO ${DB_USER}'"
      set_env_kv "SQLALCHEMY_DATABASE_URL" "postgresql+psycopg://${DB_USER}:${DB_PASS}@127.0.0.1:5432/${DB_LEGACY_NAME}"
      set_env_kv "ZAGROS_DATABASE_URL" "postgresql+psycopg://${DB_USER}:${DB_PASS}@127.0.0.1:5432/${DB_NAME}"
      log_ok "PostgreSQL installed and configured (database: ${DB_NAME}, user: ${DB_USER})."
      ;;
    *)
      log_error "Invalid choice: ${DB_CHOICE}. Exiting."
      exit 1
      ;;
  esac
}

ensure_default_env() {
  mkdir -p "${CONFIG_DIR}" "${DATA_DIR}"
  if [[ ! -f "${ENV_FILE}" && -f "${SOURCE_BUNDLE}/_internal/.env.example" ]]; then
    cp "${SOURCE_BUNDLE}/_internal/.env.example" "${ENV_FILE}"
  fi
  touch "${ENV_FILE}"
  chmod 600 "${ENV_FILE}"

  grep -qE "^UVICORN_HOST=" "${ENV_FILE}"       || set_env_kv "UVICORN_HOST" "0.0.0.0"
  grep -qE "^UVICORN_PORT=" "${ENV_FILE}"       || set_env_kv "UVICORN_PORT" "8000"
  grep -qE "^SECRET_KEY=" "${ENV_FILE}"         || set_env_kv "SECRET_KEY" "$(gen_secret 48)"
  grep -qE "^ZAGROS_SECRET_KEY=" "${ENV_FILE}"  || set_env_kv "ZAGROS_SECRET_KEY" "$(gen_secret 48)"
}

install_binary() {
  if systemctl list-unit-files | grep -q "^zagros.service"; then
    if systemctl is-active --quiet zagros; then
      log_info "Stopping existing Zagros service..."
      systemctl stop zagros || true
    fi
  fi

  if [[ -d "${BIN_DIR}" ]]; then
    log_info "Removing old Zagros binary at ${BIN_DIR} (data and config are preserved)..."
    rm -rf "${BIN_DIR}"
  fi

  mkdir -p "${INSTALL_DIR}" "${DATA_DIR}" "${CONFIG_DIR}"
  log_info "Installing new Zagros binary to ${BIN_DIR}..."
  cp -a "${SOURCE_BUNDLE}" "${BIN_DIR}"
  chmod +x "${BIN_DIR}/zagros"

  # Install bundled accel-ppp if present
  if [[ -d "${BIN_DIR}/accel-ppp" ]]; then
    log_info "Installing bundled accel-ppp runtime..."
    mkdir -p "${INSTALL_DIR}/accel-ppp/1.14.0"
    cp -a "${BIN_DIR}/accel-ppp/." "${INSTALL_DIR}/accel-ppp/1.14.0/"
    chmod +x "${INSTALL_DIR}/accel-ppp/1.14.0/sbin/accel-pppd" 2>/dev/null || true
  fi

  # Ensure relative template path `app/templates` resolves from WorkingDirectory
  if [[ -d "${BIN_DIR}/_internal/app/templates" ]]; then
    mkdir -p "${DATA_DIR}/app"
    ln -sfn "${BIN_DIR}/_internal/app/templates" "${DATA_DIR}/app/templates"
  fi

  log_ok "Binary installed successfully."
}

install_systemd_service() {
  log_info "Creating systemd service at ${SERVICE_FILE}..."
  cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=Zagros Multi-Core VPN Control Panel
After=network-online.target mariadb.service mysql.service postgresql.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${DATA_DIR}
EnvironmentFile=${ENV_FILE}
Environment="LD_LIBRARY_PATH=${INSTALL_DIR}/accel-ppp/1.14.0/lib/accel-ppp"
ExecStart=${BIN_DIR}/zagros
Restart=always
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable zagros
  systemctl restart zagros
  log_ok "zagros.service enabled and started."
}

install_cli() {
  log_info "Installing CLI wrapper at ${CLI_PATH}..."
  cat > "${CLI_PATH}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

ENV_FILE="/opt/zagros/.env"
BIN="/opt/zagros/bin/zagros"
SERVICE="zagros"

# hostctl loads the same dotenv file as the panel; do not source a dotenv as
# shell code (values can contain characters with shell meaning).
hostctl() { ZAGROS_ENV_FILE="$ENV_FILE" "$BIN" hostctl "$@"; }

cores() {
  local action="${1:-list}"
  if (($#)); then shift; fi
  case "$action" in
    list|ls)
      if [[ "${1:-}" == "--json" ]]; then shift; fi
      hostctl cores-list "$@" ;;
    install|add)
      local args=() start=1
      while (($#)); do
        case "$1" in
          --no-start) start=0; shift ;;
          --disabled) start=0; args+=("$1"); shift ;;
          *) args+=("$1"); shift ;;
        esac
      done
      hostctl cores-install "${args[@]}"
      if ((start)); then systemctl restart "$SERVICE"; fi ;;
    update|upgrade|uninstall|remove|rm)
      local op
      case "$action" in update|upgrade) op=cores-update ;; *) op=cores-uninstall ;; esac
      # The panel owns running cores. After a successful modification restart
      # the service, which safely reconciles the runtime with saved state.
      hostctl "$op" "$@"
      systemctl restart "$SERVICE" ;;
    start|stop|reload|restart)
      local verb="$action"
      [[ "$verb" == reload ]] && verb=restart
      # A PANEL_OWNED error must remain an error: restarting the panel does
      # not actually guarantee that an individual core is stopped.
      hostctl "cores-$verb" "$@" ;;
    settings) hostctl cores-settings-get "$@" ;;
    set) hostctl cores-settings-set "$@" ;;
    help|-h|--help)
      echo 'Usage: zagros cores {list|install|update|uninstall|start|stop|reload|settings|set} [options]' ;;
    *) echo "Unknown cores action: $action" >&2; return 2 ;;
  esac
}

# Compact native diagnostics. Health checks use the same bundled hostctl as
# the panel and never print database URLs or secret values.
native_doctor_cli() {
  local format=text
  case "${1:-}" in '') ;; --json) format=json; shift ;; *) echo 'Usage: zagros advanced doctor [--json]' >&2; return 2 ;; esac
  [[ $# -eq 0 ]] || { echo 'Usage: zagros advanced doctor [--json]' >&2; return 2; }
  python3 - "$format" "$BIN" "$ENV_FILE" "$SERVICE" /var/lib/zagros <<'PYDOCTOR'
import json, os, shutil, stat, subprocess, sys
fmt, binary, envfile, service, data = sys.argv[1:]
checks = []
def record(name, status, detail): checks.append({'check':name, 'status':status, 'detail':detail})
def run(args, **kwargs):
    try: return subprocess.run(args, capture_output=True, text=True, timeout=25, **kwargs)
    except (OSError, subprocess.TimeoutExpired): return None
record('binary', 'PASS' if os.path.isfile(binary) and os.access(binary, os.X_OK) else 'FAIL', binary)
if os.path.isfile(envfile):
    mode = stat.S_IMODE(os.stat(envfile).st_mode)
    record('config', 'PASS' if mode & 0o077 == 0 else 'WARN', 'present; mode %04o' % mode)
else: record('config', 'FAIL', 'configuration file missing')
record('data', 'PASS' if os.path.isdir(data) else 'FAIL', data)
status = run(['systemctl', 'is-active', '--quiet', service])
active = status is not None and status.returncode == 0
record('service', 'PASS' if active else 'FAIL', 'active' if active else 'inactive or unavailable')
if active and os.path.isfile(envfile) and os.access(binary, os.X_OK) and os.path.isdir(data):
    environment = os.environ.copy(); environment['ZAGROS_ENV_FILE'] = envfile
    result = run([binary, 'hostctl', 'health'], cwd=data, env=environment)
    try:
        payload = json.loads(result.stdout) if result and result.returncode == 0 else {}
    except ValueError: payload = {}
    ok = payload.get('ok') is True and payload.get('healthy') is True
    db = payload.get('db') or {}; cores = payload.get('cores') or {}
    detail = ('database reachable=%s schema-current=%s; cores=%s/%s/%s running/enabled/installed' %
              (db.get('reachable', '?'), db.get('up_to_date', '?'), cores.get('running', '?'),
               cores.get('enabled', '?'), cores.get('installed', '?'))) if ok else 'internal health probe failed; inspect zagros logs'
    record('panel-health', 'PASS' if ok else 'FAIL', detail)
else: record('panel-health', 'WARN', 'not checked while service/config/binary unavailable')
actions = os.path.join(data, 'host-actions')
if os.path.isfile(os.path.join(actions, '.agent-ready')):
    names = ['zagros-host-agent.path', 'zagros-host-agent-restart.path', 'zagros-ssh-accounting.service']
    states = [run(['systemctl', 'is-active', '--quiet', name]) for name in names]
    good = all(x is not None and x.returncode == 0 for x in states)
    record('host-agent', 'PASS' if good else 'WARN', 'watchers and SSH collector active' if good else 'readiness marker present but at least one unit inactive')
else: record('host-agent', 'WARN', 'not ready; network apply and SSH accounting may be unavailable')
try:
    free = shutil.disk_usage(data).free
    record('disk', 'PASS' if free >= 1024**3 else 'WARN', '%d MiB free' % (free // 1024**2))
except OSError: record('disk', 'WARN', 'disk space unavailable')
failed = sum(x['status'] == 'FAIL' for x in checks)
if fmt == 'json': print(json.dumps({'ok': not failed, 'checks': checks}, ensure_ascii=False))
else:
    print('=== Zagros native doctor ===')
    for x in checks: print('[%s] %s: %s' % (x['status'], x['check'], x['detail']))
    print('%d failed, %d warnings' % (failed, sum(x['status'] == 'WARN' for x in checks)))
sys.exit(1 if failed else 0)
PYDOCTOR
}

# Running builders mutate their workspace and issue panel requests. Refuse
# destructive maintenance until the worker has been explicitly stopped.
native_builder_maintenance_guard() {
  local file=/opt/zagros/native-builder.yml enabled running
  [[ -f "$file" ]] || return 0
  enabled="$(config_cli get ZAGROS_BUILD_STACK | tr -d "'\"")"
  [[ "$enabled" == 1 ]] || return 0
  command -v docker >/dev/null || { echo 'Cannot inspect active builder; install/enable Docker or stop it before maintenance.' >&2; return 1; }
  if ! running="$(docker compose --project-name zagros-native-builder -f "$file" ps --status running -q worker)"; then
    echo 'Cannot inspect builder status; maintenance refused.' >&2; return 1
  fi
  if [[ -n "$running" ]]; then echo 'Stop the build worker first: zagros builder stop' >&2; return 1; fi
}

# Upgrade only bundles that explicitly advertise the transactional updater
# protocol. Older releases cannot report migration errors or snapshot safely.
update_binary() (
  set -euo pipefail
  [[ "${EUID}" -eq 0 ]] || { echo 'Run update as root' >&2; exit 1; }
  local tag="" arch asset d safety="" previous_version="" old_moved=0 changed_cli=0 stopped=0 backed=0 success=0 agent_was_ready=0 was_active=0
  while (($#)); do
    case "$1" in
      --version) [[ $# -ge 2 ]] || { echo '--version requires a tag' >&2; exit 2; }; tag="$2"; shift 2 ;;
      --version=*) tag="${1#*=}"; shift ;;
      *) echo "Unknown update option: $1" >&2; exit 2 ;;
    esac
  done
  case "$(uname -m)" in x86_64|amd64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) echo 'Unsupported CPU architecture' >&2; exit 1 ;; esac
  [[ -x "$BIN" && -f "$ENV_FILE" ]] || { echo 'Native Zagros installation not found' >&2; exit 1; }
  for tool in curl python3 systemctl timeout flock; do command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }; done
  exec 9>/opt/zagros/.native-update.lock
  flock -n 9 || { echo 'Another update is already running' >&2; exit 1; }
  native_builder_maintenance_guard
  [[ -f /var/lib/zagros/host-actions/.agent-ready ]] && agent_was_ready=1
  if systemctl is-active --quiet "$SERVICE"; then was_active=1; fi
  previous_version="$("$BIN" --version 2>/dev/null || echo unknown)"
  if [[ -z "$tag" ]]; then
    tag="$(curl -fsSL --retry 3 https://api.github.com/repos/ZagrosGM/Zagros/releases/latest | python3 -c 'import json,sys; print(json.load(sys.stdin)["tag_name"])')"
  fi
  [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][a-zA-Z0-9.-]+)?$ ]] || { echo 'Invalid release tag' >&2; exit 2; }
  asset="zagros-linux-${arch}.tar.gz"
  d="$(mktemp -d /opt/zagros/.native-update.XXXXXXXX)"
  chmod 700 "$d"
  cleanup() {
    local rc=$?
    trap - EXIT INT TERM
    if (( ! success && stopped )); then
      echo 'Update failed; attempting to restore the previous installation...' >&2
      systemctl stop "$SERVICE" || true
      if (( backed )); then
        if (cd /var/lib/zagros && ZAGROS_ENV_FILE="$ENV_FILE" "$d/release/zagros/zagros" --native-restore-backup "$safety"); then
          native_refresh_agents || true
          touch "$d/restore-ok"
        else
          echo "BACKUP RESTORE FAILED. Safety backup: $safety; service remains stopped." >&2
        fi
      fi
      if (( old_moved )); then
        rm -rf /opt/zagros/bin
        mv "$d/previous-bin" /opt/zagros/bin || echo "BINARY RESTORE FAILED: $d/previous-bin" >&2
      fi
      if (( changed_cli )); then cp -a "$d/previous-cli" /usr/local/bin/zagros || true; fi
      # Never restart the old version against a database we could not restore.
      if (( backed )) && [[ ! -f "$d/restore-ok" ]]; then
        echo "Manual recovery required; files kept at $d" >&2
      elif ((was_active)); then
        systemctl start "$SERVICE" || echo 'Failed to restart previous service' >&2
      fi
    fi
    if (( success )); then
      rm -rf "$d/release"
      echo "Previous binary and database snapshot retained at $d"
    elif (( stopped )); then
      echo "Update working directory retained at $d" >&2
    else
      rm -rf "$d"
    fi
    exit "$rc"
  }
  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  local base="https://github.com/ZagrosGM/Zagros/releases/download/$tag"
  echo "Downloading $tag ($asset)..."
  curl -fL --retry 3 --proto '=https' --tlsv1.2 "$base/$asset" -o "$d/$asset"
  curl -fL --retry 3 --proto '=https' --tlsv1.2 "$base/SHA256SUMS" -o "$d/SHA256SUMS"
  python3 - "$d/$asset" "$d/SHA256SUMS" <<'PYVERIFY'
import hashlib, os, re, sys
archive, sums = sys.argv[1:]
name = os.path.basename(archive)
entries = []
for line in open(sums, encoding='utf-8'):
    m = re.fullmatch(r'([0-9a-fA-F]{64})\s+[*]?(.+?)\s*', line)
    if m and m.group(2).removeprefix('./') == name: entries.append(m.group(1).lower())
if len(entries) != 1: raise SystemExit('Missing or ambiguous SHA256SUMS entry')
h = hashlib.sha256()
with open(archive, 'rb') as f:
    for chunk in iter(lambda: f.read(1024 * 1024), b''): h.update(chunk)
if h.hexdigest() != entries[0]: raise SystemExit('Release SHA-256 mismatch')
PYVERIFY
  mkdir "$d/release"
  python3 - "$d/$asset" "$d/release" <<'PYEXTRACT'
import os, pathlib, sys, tarfile
archive, root = sys.argv[1:]
root = os.path.realpath(root)
def inside(p): return os.path.commonpath((root, os.path.realpath(p))) == root
with tarfile.open(archive, 'r:gz') as f:
    for m in f:
        p = pathlib.PurePosixPath(m.name)
        if p.is_absolute() or '..' in p.parts or not inside(os.path.join(root, m.name)):
            raise SystemExit('Unsafe archive path: ' + m.name)
        if not (m.isfile() or m.isdir() or m.issym() or m.islnk()):
            raise SystemExit('Unsupported archive entry: ' + m.name)
        if m.issym() or m.islnk():
            link = pathlib.PurePosixPath(m.linkname)
            base = os.path.dirname(os.path.join(root, m.name)) if m.issym() else root
            if link.is_absolute() or not inside(os.path.join(base, m.linkname)):
                raise SystemExit('Unsafe archive link: ' + m.name)
        m.mode &= 0o777
        f.extract(m, root, set_attrs=False)
        if not m.issym() and not m.islnk(): os.chmod(os.path.join(root, m.name), m.mode)
PYEXTRACT
  rm "$d/$asset"
  [[ -x "$d/release/zagros/zagros" && -f "$d/release/offline-install.sh" && -f "$d/release/zagros/_internal/zagros-native-update-v1" ]] || { echo 'Release does not support safe native updates; no changes made.' >&2; exit 1; }
  grep -qx native-update-v1 "$d/release/zagros/_internal/zagros-native-update-v1" || { echo 'Invalid native update protocol' >&2; exit 1; }
  bash "$d/release/offline-install.sh" --export-cli "$d/new-cli"
  bash -n "$d/new-cli"
  cp -a /usr/local/bin/zagros "$d/previous-cli"
  # Fail before stopping the service if the database backend is unsupported.
  (cd /var/lib/zagros && ZAGROS_ENV_FILE="$ENV_FILE" "$d/release/zagros/zagros" --native-check-db)
  systemctl stop "$SERVICE"
  stopped=1
  cd /var/lib/zagros
  ZAGROS_ENV_FILE="$ENV_FILE" "$d/release/zagros/zagros" --native-backup-db "$d/databases"
  mkdir -p /var/lib/zagros/backups
  chmod 700 /var/lib/zagros/backups
  safety="/var/lib/zagros/backups/zagros-binary-pre-update-$(date -u +%Y%m%dT%H%M%SZ)-$$.tar.gz"
  ZAGROS_ENV_FILE="$ENV_FILE" "$d/release/zagros/zagros" --native-create-backup "$safety" --logs
  backed=1
  # Keep a stable path to the new launcher for restore after the bundle moves.
  mv /opt/zagros/bin "$d/previous-bin"
  old_moved=1
  cp -a "$d/release/zagros" /opt/zagros/bin
  ZAGROS_ENV_FILE="$ENV_FILE" "$BIN" --native-migrate
  systemctl start "$SERVICE"
  local ready=0
  for _ in {1..90}; do
    if systemctl is-active --quiet "$SERVICE" && ZAGROS_ENV_FILE="$ENV_FILE" "$BIN" hostctl health 2>/dev/null | python3 -c 'import json,sys; p=json.load(sys.stdin); sys.exit(0 if p.get("ok") and p.get("healthy") else 1)' 2>/dev/null; then ready=1; break; fi
    sleep 2
  done
  ((ready)) || { echo 'Updated panel did not become healthy' >&2; exit 1; }
  # The service is started temporarily for validation. Preserve an operator's
  # deliberately stopped state once the new version has passed the check.
  if (( ! was_active )); then systemctl stop "$SERVICE"; fi
  local cli_tmp
  cli_tmp="$(mktemp /usr/local/bin/.zagros-update.XXXXXXXX)"
  install -m 755 "$d/new-cli" "$cli_tmp"
  mv -f "$cli_tmp" /usr/local/bin/zagros
  changed_cli=1
  if ((agent_was_ready)); then
    if ! /usr/local/bin/zagros advanced install-host-agent; then
      echo 'Warning: host agents could not be updated; retry zagros advanced install-host-agent.' >&2
    fi
  fi
  printf '%s\n' "$previous_version" > "$d/previous-version"
  printf '%s\n' "$tag" > "$d/installed-tag"
  printf '%s\n' "$safety" > "$d/pre-update-backup"
  touch "$d/complete"
  success=1
  echo "Updated Zagros to $tag; migrations and CLI update completed."
  echo "Pre-update backup: $safety"
)

health() {
  systemctl is-active --quiet "$SERVICE" || { echo 'Panel service is not active' >&2; return 1; }
  hostctl health | python3 -c 'import json,sys; p=json.load(sys.stdin); print(json.dumps(p, ensure_ascii=False)); sys.exit(0 if p.get("ok") and p.get("healthy") else 1)'
}

# Restoring the data tree replaces the SSH collector's systemd bind-mounted
# directory. Restart its watchers/collector before advertising readiness.
native_refresh_agents() {
  local actions=/var/lib/zagros/host-actions state=/var/lib/zagros/cores/ssh/host-transport-usage.json
  [[ -f "$actions/.agent-ready" ]] || return 0
  rm -f "$actions/.agent-ready" "$actions/.agent-capabilities"
  if ! systemctl restart zagros-ssh-accounting.service zagros-host-agent.path zagros-host-agent-restart.path; then
    echo 'Warning: host agents could not be restarted; readiness was cleared.' >&2; return 1
  fi
  if ! systemctl is-active --quiet zagros-ssh-accounting.service || \
     ! systemctl is-active --quiet zagros-host-agent.path || \
     ! systemctl is-active --quiet zagros-host-agent-restart.path; then
    echo 'Warning: a host-agent unit is inactive; readiness was cleared.' >&2; return 1
  fi
  local ready=0
  for _ in {1..40}; do
    if python3 - "$state" <<'PYREFRESH' 2>/dev/null
import json, os, sys, time
state = json.load(open(sys.argv[1], encoding='utf-8'))
assert state.get('version') == 1 and isinstance(state.get('totals'), dict)
assert time.time() - os.path.getmtime(sys.argv[1]) <= 5
PYREFRESH
    then ready=1; break; fi
    sleep 0.25
  done
  if (( ! ready )); then echo 'Warning: SSH accounting heartbeat is missing; readiness was cleared.' >&2; return 1; fi
  printf '%s\n' '{"version":2,"actions":["apply-network","restart-panel"]}' > "$actions/.agent-capabilities.part"
  chmod 644 "$actions/.agent-capabilities.part"
  mv "$actions/.agent-capabilities.part" "$actions/.agent-capabilities"
  touch "$actions/.agent-ready"; chmod 600 "$actions/.agent-ready"
}

# Native archives contain data/config/core files and consistent DB snapshots.
# Stop the service while producing/restoring them; never overwrite backups.
native_backup_cli() (
  set -euo pipefail
  [[ "${EUID}" -eq 0 ]] || { echo 'Run this command as root' >&2; exit 1; }
  local operation="$1"; shift
  local backup_dir=/var/lib/zagros/backups archive="" safety="" was_active=0
  local stopped=0 mutation=0 success=0 rollback_ok=0 include_logs=0 yes=0
  [[ -x "$BIN" && -f "$ENV_FILE" ]] || { echo 'Native Zagros installation not found' >&2; exit 1; }
  command -v flock >/dev/null || { echo 'Missing flock' >&2; exit 1; }
  exec 9>/opt/zagros/.native-update.lock
  flock -n 9 || { echo 'Another maintenance operation is running' >&2; exit 1; }
  native_builder_maintenance_guard
  mkdir -p "$backup_dir"
  chmod 700 "$backup_dir"
  case "$operation" in
    backup)
      while (($#)); do
        case "$1" in --logs) include_logs=1 ;; --no-logs) include_logs=0 ;; *) echo "Unknown backup option: $1" >&2; exit 2 ;; esac
        shift
      done
      archive="$backup_dir/zagros-binary-$(date -u +%Y%m%dT%H%M%SZ)-$$.tar.gz"
      ;;
    restore)
      while (($#)); do
        case "$1" in --yes|-y) yes=1 ;; -*) echo "Unknown restore option: $1" >&2; exit 2 ;; *) [[ -z "$archive" ]] || { echo 'Specify one backup' >&2; exit 2; }; archive="$1" ;; esac
        shift
      done
      [[ -n "$archive" ]] || { echo 'Usage: zagros restore <file|latest> [--yes]' >&2; exit 2; }
      if [[ "$archive" == latest ]]; then
        archive="$(find "$backup_dir" -maxdepth 1 -type f -name 'zagros-binary-*.tar.gz' -printf '%T@ %p\n' | sort -nr | head -n1 | cut -d' ' -f2-)"
      fi
      [[ -f "$archive" ]] || { echo 'Backup not found' >&2; exit 1; }
      archive="$(realpath "$archive")"
      # Validate the complete archive before stopping or changing anything.
      (cd /var/lib/zagros && ZAGROS_ENV_FILE="$ENV_FILE" "$BIN" --native-validate-backup "$archive")
      if (( ! yes )); then
        [[ -t 0 ]] || { echo 'Use --yes to confirm restore in non-interactive mode' >&2; exit 2; }
        read -r -p "Restore $archive? Current data and configuration will be replaced. [y/N] " reply
        [[ "$reply" =~ ^[Yy]([Ee][Ss])?$ ]] || { echo 'Restore cancelled'; exit 1; }
      fi
      safety="$backup_dir/zagros-binary-pre-restore-$(date -u +%Y%m%dT%H%M%SZ)-$$.tar.gz"
      ;;
    *) echo 'Unknown backup operation' >&2; exit 2 ;;
  esac
  # Check server SQL credentials/tools before stopping an active panel.
  (cd /var/lib/zagros && ZAGROS_ENV_FILE="$ENV_FILE" "$BIN" --native-check-db)
  if systemctl is-active --quiet "$SERVICE"; then was_active=1; fi
  cleanup_backup() {
    local rc=$?
    trap - EXIT INT TERM
    if (( ! success && mutation )); then
      echo "Restore failed; attempting recovery from $safety" >&2
      systemctl stop "$SERVICE" || true
      if (cd /var/lib/zagros && ZAGROS_ENV_FILE="$ENV_FILE" "$BIN" --native-restore-backup "$safety"); then
        native_refresh_agents || true
        rollback_ok=1
      else
        echo "Recovery failed; service remains stopped. Safety backup: $safety" >&2
      fi
    fi
    if (( stopped && was_active )) && { (( success || ! mutation || rollback_ok )); }; then
      systemctl start "$SERVICE" || { echo 'Unable to start panel service' >&2; rc=1; }
    fi
    exit "$rc"
  }
  trap cleanup_backup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  if (( was_active )); then systemctl stop "$SERVICE"; stopped=1; fi
  cd /var/lib/zagros
  if [[ "$operation" == backup ]]; then
    args=(--native-create-backup "$archive")
    ((include_logs)) && args+=(--logs)
    ZAGROS_ENV_FILE="$ENV_FILE" "$BIN" "${args[@]}"
    success=1
    echo "Backup created: $archive"
  else
    # Full safety snapshot is retained regardless of success/failure.
    ZAGROS_ENV_FILE="$ENV_FILE" "$BIN" --native-create-backup "$safety" --logs
    mutation=1
    ZAGROS_ENV_FILE="$ENV_FILE" "$BIN" --native-restore-backup "$archive"
    native_refresh_agents || true
    if (( was_active )); then
      systemctl start "$SERVICE"
      local ready=0
      for _ in {1..90}; do
        if health >/dev/null 2>&1; then ready=1; break; fi
        sleep 2
      done
      ((ready)) || { echo 'Restored panel did not become healthy' >&2; exit 1; }
      # The service is already running; the EXIT trap must not start it twice.
      stopped=0
    fi
    success=1
    echo "Backup restored. Pre-restore safety backup: $safety"
  fi
)

# Run Alembic with an offline safety archive. On failure restore it before
# starting the old panel, rather than continuing with a partially migrated DB.
native_migrate_cli() (
  set -euo pipefail
  [[ "${EUID}" -eq 0 ]] || { echo 'Run this command as root' >&2; exit 1; }
  local mode=migrate
  if [[ "${1:-}" == --repair ]]; then mode=repair; shift; fi
  [[ $# -eq 0 ]] || { echo 'Usage: zagros advanced migrate|repair' >&2; exit 2; }
  [[ -x "$BIN" && -f "$ENV_FILE" && -d /var/lib/zagros ]] || { echo 'Native binary, config or data directory is missing; restore it from backup.' >&2; exit 1; }
  exec 9>/opt/zagros/.native-update.lock
  flock -n 9 || { echo 'Another maintenance operation is running' >&2; exit 1; }
  native_builder_maintenance_guard
  local was_active=0 was_enabled=0 created_unit=0 stopped=0 mutation=0 success=0 rollback_ok=0 safety
  (cd /var/lib/zagros && ZAGROS_ENV_FILE="$ENV_FILE" "$BIN" --native-check-db)
  mkdir -p /var/lib/zagros/backups; chmod 700 /var/lib/zagros/backups
  safety="/var/lib/zagros/backups/zagros-binary-pre-${mode}-$(date -u +%Y%m%dT%H%M%SZ)-$$.tar.gz"
  if systemctl is-active --quiet "$SERVICE"; then was_active=1; fi
  if [[ "$mode" == repair ]] && systemctl is-enabled --quiet "$SERVICE"; then was_enabled=1; fi
  cleanup_migrate() {
    local rc=$?
    trap - EXIT INT TERM
    if (( ! success && mutation )); then
      echo "$mode failed; restoring $safety" >&2
      systemctl stop "$SERVICE" || true
      if (cd /var/lib/zagros && ZAGROS_ENV_FILE="$ENV_FILE" "$BIN" --native-restore-backup "$safety"); then
        native_refresh_agents || true
        rollback_ok=1
      else
        echo "Recovery failed; service remains stopped. Safety backup: $safety" >&2
      fi
      if [[ "$mode" == repair ]]; then
        if (( ! was_enabled )); then systemctl disable "$SERVICE" >/dev/null 2>&1 || true; fi
        if ((created_unit)); then rm -f /etc/systemd/system/zagros.service; systemctl daemon-reload || true; fi
      fi
    fi
    if (( stopped && was_active )) && { (( success || ! mutation || rollback_ok )); }; then
      systemctl start "$SERVICE" || { echo 'Unable to start panel service' >&2; rc=1; }
    fi
    exit "$rc"
  }
  trap cleanup_migrate EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  if ((was_active)); then systemctl stop "$SERVICE"; stopped=1; fi
  cd /var/lib/zagros
  ZAGROS_ENV_FILE="$ENV_FILE" "$BIN" --native-create-backup "$safety" --logs
  mutation=1
  if [[ "$mode" == repair ]]; then
    chmod 600 "$ENV_FILE"
    mkdir -p /var/lib/zagros/cores /var/lib/zagros/logs /var/lib/zagros/cache /var/lib/zagros/app
    if [[ -d /opt/zagros/bin/_internal/app/templates && ! -e /var/lib/zagros/app/templates && ! -L /var/lib/zagros/app/templates ]]; then
      ln -s /opt/zagros/bin/_internal/app/templates /var/lib/zagros/app/templates
    fi
    if [[ ! -e /etc/systemd/system/zagros.service && ! -L /etc/systemd/system/zagros.service ]]; then
      cat > /etc/systemd/system/zagros.service <<'UNITREPAIR'
[Unit]
Description=Zagros Multi-Core VPN Control Panel
After=network-online.target mariadb.service mysql.service postgresql.service
Wants=network-online.target
[Service]
Type=simple
WorkingDirectory=/var/lib/zagros
EnvironmentFile=/opt/zagros/.env
Environment="LD_LIBRARY_PATH=/opt/zagros/accel-ppp/1.14.0/lib/accel-ppp"
ExecStart=/opt/zagros/bin/zagros
Restart=always
RestartSec=5
LimitNOFILE=65536
[Install]
WantedBy=multi-user.target
UNITREPAIR
      created_unit=1
      systemctl daemon-reload
    fi
    systemctl enable "$SERVICE"
  fi
  ZAGROS_ENV_FILE="$ENV_FILE" "$BIN" --native-migrate
  if ((was_active)) || [[ "$mode" == repair ]]; then
    systemctl start "$SERVICE"
    local ready=0
    for _ in {1..90}; do if health >/dev/null 2>&1; then ready=1; break; fi; sleep 2; done
    ((ready)) || { echo "Panel did not become healthy after $mode" >&2; exit 1; }
    stopped=0
  fi
  success=1
  if [[ "$mode" == repair ]]; then
    if [[ -d /opt/zagros/bin/_internal/native-agent ]] && ! native_install_host_agent; then
      echo 'Warning: host-agent repair failed; run zagros advanced install-host-agent.' >&2
    fi
    echo "Basic native repair completed. Safety backup: $safety"
  else
    echo "Alembic migration completed. Safety backup: $safety"
  fi
)

# Roll back a successfully completed native update, including the full
# pre-update archive. Only previous native binaries that implement hostctl
# health checks are accepted; older bundles cannot be verified safely.
native_rollback_cli() (
  set -euo pipefail
  [[ "${EUID}" -eq 0 ]] || { echo 'Run this command as root' >&2; exit 1; }
  local target="" yes=0 dir="" candidate previous archive safety
  local was_active=0 stopped=0 mutation=0 moved_current=0 moved_previous=0 cli_changed=0 success=0 rollback_ok=0
  while (($#)); do
    case "$1" in
      --yes|-y) yes=1; shift ;;
      --to) [[ $# -ge 2 ]] || { echo '--to requires a version' >&2; exit 2; }; target="$2"; shift 2 ;;
      --to=*) target="${1#*=}"; shift ;;
      *) echo "Unknown rollback option: $1" >&2; exit 2 ;;
    esac
  done
  [[ -x "$BIN" && -f "$ENV_FILE" ]] || { echo 'Native Zagros installation not found' >&2; exit 1; }
  exec 9>/opt/zagros/.native-update.lock
  flock -n 9 || { echo 'Another maintenance operation is running' >&2; exit 1; }
  native_builder_maintenance_guard
  while IFS= read -r candidate; do
    candidate="${candidate#* }"
    [[ -f "$candidate/complete" && -d "$candidate/previous-bin" && -f "$candidate/previous-cli" && -f "$candidate/pre-update-backup" && -f "$candidate/previous-version" ]] || continue
    previous="$(cat "$candidate/previous-version")"
    if [[ -n "$target" && "${target#v}" != "${previous#v}" ]]; then continue; fi
    dir="$candidate"; break
  done < <(find /opt/zagros -maxdepth 1 -type d -name '.native-update.*' -printf '%T@ %p\n' | sort -nr)
  [[ -n "$dir" ]] || { echo 'No matching completed native update to roll back' >&2; exit 1; }
  [[ -f "$dir/previous-bin/_internal/zagros-native-update-v1" ]] || { echo 'Previous binary lacks verifiable native health support; manual rollback is required.' >&2; exit 1; }
  grep -qx native-update-v1 "$dir/previous-bin/_internal/zagros-native-update-v1" || { echo 'Invalid previous binary protocol' >&2; exit 1; }
  [[ ! -e "$dir/rollback-current-bin" ]] || { echo "A previous rollback needs manual recovery: $dir" >&2; exit 1; }
  archive="$(cat "$dir/pre-update-backup")"
  case "$archive" in /var/lib/zagros/backups/zagros-binary-pre-update-*.tar.gz) ;; *) echo 'Invalid pre-update backup path' >&2; exit 1 ;; esac
  [[ -f "$archive" ]] || { echo "Pre-update backup missing: $archive" >&2; exit 1; }
  (cd /var/lib/zagros && ZAGROS_ENV_FILE="$ENV_FILE" "$BIN" --native-check-db && ZAGROS_ENV_FILE="$ENV_FILE" "$BIN" --native-validate-backup "$archive")
  if (( ! yes )); then
    [[ -t 0 ]] || { echo 'Use --yes to confirm rollback in non-interactive mode' >&2; exit 2; }
    read -r -p "Roll back to $previous and restore the pre-update data? [y/N] " reply
    [[ "$reply" =~ ^[Yy]([Ee][Ss])?$ ]] || { echo 'Rollback cancelled'; exit 1; }
  fi
  safety="/var/lib/zagros/backups/zagros-binary-pre-rollback-$(date -u +%Y%m%dT%H%M%SZ)-$$.tar.gz"
  cp -a /usr/local/bin/zagros "$dir/rollback-current-cli"
  if systemctl is-active --quiet "$SERVICE"; then was_active=1; fi
  cleanup_rollback() {
    local rc=$? recovery_binary="$BIN" binaries_ok=1
    trap - EXIT INT TERM
    if (( ! success && mutation )); then
      echo "Rollback failed; attempting recovery from $safety" >&2
      systemctl stop "$SERVICE" || true
      if ((moved_current)); then
        if ((moved_previous)); then
          mv /opt/zagros/bin "$dir/previous-bin" || binaries_ok=0
        fi
        if ((binaries_ok)); then
          mv "$dir/rollback-current-bin" /opt/zagros/bin || binaries_ok=0
        fi
      fi
      if ((cli_changed)); then cp -a "$dir/rollback-current-cli" /usr/local/bin/zagros || binaries_ok=0; fi
      if ((binaries_ok)) && (cd /var/lib/zagros && ZAGROS_ENV_FILE="$ENV_FILE" "$recovery_binary" --native-restore-backup "$safety"); then
        native_refresh_agents || true
        rollback_ok=1
      else
        echo "Recovery failed; service remains stopped. Safety backup: $safety; binaries: $dir" >&2
      fi
    fi
    if ((stopped && was_active)) && { ((success || ! mutation || rollback_ok)); }; then
      systemctl start "$SERVICE" || { echo 'Unable to start panel service' >&2; rc=1; }
    fi
    exit "$rc"
  }
  trap cleanup_rollback EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  if ((was_active)); then systemctl stop "$SERVICE"; stopped=1; fi
  cd /var/lib/zagros
  ZAGROS_ENV_FILE="$ENV_FILE" "$BIN" --native-create-backup "$safety" --logs
  mutation=1
  ZAGROS_ENV_FILE="$ENV_FILE" "$BIN" --native-restore-backup "$archive"
  native_refresh_agents || true
  mv /opt/zagros/bin "$dir/rollback-current-bin"; moved_current=1
  mv "$dir/previous-bin" /opt/zagros/bin; moved_previous=1
  if ((was_active)); then
    systemctl start "$SERVICE"
    local ready=0
    for _ in {1..90}; do if health >/dev/null 2>&1; then ready=1; break; fi; sleep 2; done
    ((ready)) || { echo 'Previous panel did not become healthy' >&2; exit 1; }
  fi
  local tmp
  tmp="$(mktemp /usr/local/bin/.zagros-rollback.XXXXXXXX)"
  install -m 755 "$dir/previous-cli" "$tmp"
  mv -f "$tmp" /usr/local/bin/zagros
  cli_changed=1
  mv "$dir/complete" "$dir/rolled-back"
  if ((was_active)); then stopped=0; fi
  success=1
  echo "Rolled back to $previous. Pre-rollback safety backup: $safety"
)

# Install the root-only systemd network-action watcher and the read-only SSH
# accounting collector bundled with this binary release. Never fetch scripts
# from an unpinned branch during an offline installation.
native_install_host_agent() (
  set -euo pipefail
  [[ "${EUID}" -eq 0 ]] || { echo 'Run this command as root' >&2; exit 1; }
  [[ $# -eq 0 ]] || { echo 'Usage: zagros advanced install-host-agent' >&2; exit 2; }
  local source=/opt/zagros/bin/_internal/native-agent
  local libexec=/usr/local/libexec units=/etc/systemd/system actions=/var/lib/zagros/host-actions
  local ssh_data=/var/lib/zagros/cores/ssh state=/var/lib/zagros/cores/ssh/host-transport-usage.json
  for command in systemctl jq python3 curl ss openssl flock; do
    command -v "$command" >/dev/null || { echo "Missing required host-agent dependency: $command" >&2; exit 1; }
  done
  [[ -f "$source/zagros-native-host-agent" && -f "$source/zagros-ssh-accounting-agent" ]] || {
    echo 'Host agents are missing from this binary bundle; rebuild the release.' >&2; exit 1;
  }
  mkdir -p "$libexec" "$units" "$actions" "$ssh_data"
  chmod 700 "$actions"
  rm -f "$actions/.agent-ready" "$actions/.agent-capabilities"
  install -m 755 "$source/zagros-native-host-agent" "$libexec/zagros-native-host-agent"
  install -m 755 "$source/zagros-ssh-accounting-agent" "$libexec/zagros-ssh-accounting-agent"
  cat > "$units/zagros-host-agent.service" <<'UNITAGENT'
[Unit]
Description=Zagros native host network apply agent
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/libexec/zagros-native-host-agent
UNITAGENT
  cat > "$units/zagros-host-agent.path" <<'UNITNETWORK'
[Unit]
Description=Watch Zagros host network requests
[Path]
PathChanged=/var/lib/zagros/host-actions/panel-network.request.json
Unit=zagros-host-agent.service
[Install]
WantedBy=multi-user.target
UNITNETWORK
  cat > "$units/zagros-host-agent-restart.path" <<'UNITRESTART'
[Unit]
Description=Watch Zagros host restart requests
[Path]
PathChanged=/var/lib/zagros/host-actions/panel-restart.request.json
Unit=zagros-host-agent.service
[Install]
WantedBy=multi-user.target
UNITRESTART
  cat > "$units/zagros-ssh-accounting.service" <<'UNITSSH'
[Unit]
Description=Zagros SSH transport accounting collector
After=network-online.target
[Service]
Type=simple
ExecStart=/usr/local/libexec/zagros-ssh-accounting-agent
Restart=always
RestartSec=2
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/zagros/cores/ssh
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE
AmbientCapabilities=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE
RestrictAddressFamilies=AF_NETLINK AF_UNIX
LockPersonality=yes
MemoryDenyWriteExecute=yes
[Install]
WantedBy=multi-user.target
UNITSSH
  chmod 644 "$units/zagros-host-agent.service" "$units/zagros-host-agent.path" \
    "$units/zagros-host-agent-restart.path" "$units/zagros-ssh-accounting.service"
  systemctl daemon-reload
  systemctl enable --now zagros-host-agent.path zagros-host-agent-restart.path zagros-ssh-accounting.service
  # Restart the collector to refresh its namespace if the data directory was
  # replaced by restore; --now alone does not restart an already-active unit.
  systemctl restart zagros-ssh-accounting.service
  systemctl restart zagros-host-agent.path zagros-host-agent-restart.path
  systemctl is-active --quiet zagros-host-agent.path
  systemctl is-active --quiet zagros-host-agent-restart.path
  systemctl is-active --quiet zagros-ssh-accounting.service
  local ready=0
  for _ in {1..40}; do
    if python3 - "$state" <<'PYHEARTBEAT' 2>/dev/null
import json, os, sys, time
state = json.load(open(sys.argv[1], encoding='utf-8'))
assert state.get('version') == 1 and isinstance(state.get('totals'), dict)
assert time.time() - os.path.getmtime(sys.argv[1]) <= 5
PYHEARTBEAT
    then ready=1; break; fi
    sleep 0.25
  done
  ((ready)) || { echo 'SSH accounting heartbeat is missing; host agent remains unavailable.' >&2; exit 1; }
  printf '%s\n' '{"version":2,"actions":["apply-network","restart-panel"]}' > "$actions/.agent-capabilities.part"
  chmod 644 "$actions/.agent-capabilities.part"
  mv "$actions/.agent-capabilities.part" "$actions/.agent-capabilities"
  touch "$actions/.agent-ready"; chmod 600 "$actions/.agent-ready"
  echo 'Native host agent and SSH accounting collector are active.'
)

native_clean_cli() (
  set -euo pipefail
  [[ "${EUID}" -eq 0 ]] || { echo 'Run this command as root' >&2; exit 1; }
  local keep=7 entry path count=0 removed=0
  while (($#)); do
    case "$1" in
      --keep) [[ $# -ge 2 ]] || exit 2; keep="$2"; shift 2 ;;
      --keep=*) keep="${1#*=}"; shift ;;
      *) echo "Unknown clean option: $1" >&2; exit 2 ;;
    esac
  done
  [[ "$keep" =~ ^[0-9]+$ && ${#keep} -le 6 ]] || { echo 'Keep must be a non-negative integer' >&2; exit 2; }
  keep=$((10#$keep))
  [[ -d /var/lib/zagros/backups ]] || { echo 'No backups directory'; return 0; }
  exec 9>/opt/zagros/.native-update.lock
  flock -n 9 || { echo 'Another maintenance operation is running' >&2; exit 1; }
  # Keep pre-update/restore/migration safety archives independently of the
  # ordinary retention count; they can be needed for recovery.
  while IFS= read -r -d '' entry; do
    path="${entry#* }"; count=$((count + 1))
    if (( count > keep )); then rm -f -- "$path"; removed=$((removed + 1)); fi
  done < <(find /var/lib/zagros/backups -maxdepth 1 -type f \
    -name 'zagros-binary-*.tar.gz' ! -name 'zagros-binary-pre-*.tar.gz' \
    -printf '%T@ %p\0' | sort -z -nr)
  echo "Removed $removed old backup(s); safety archives were retained."
)

# Native analogue of image prune: discard only completed, superseded binary
# rollback directories. Never touch failed/in-progress transactions or data
# safety archives; keep the newest rollback by default.
native_prune_cli() (
  set -euo pipefail
  [[ "${EUID}" -eq 0 ]] || { echo 'Run this command as root' >&2; exit 1; }
  local keep=1 entry dir count=0 removed=0
  while (($#)); do
    case "$1" in
      --keep) [[ $# -ge 2 ]] || exit 2; keep="$2"; shift 2 ;;
      --keep=*) keep="${1#*=}"; shift ;;
      *) echo "Unknown prune option: $1" >&2; exit 2 ;;
    esac
  done
  [[ "$keep" =~ ^[0-9]+$ && ${#keep} -le 6 ]] || { echo 'Keep must be a non-negative integer' >&2; exit 2; }
  keep=$((10#$keep))
  [[ -d /opt/zagros ]] || { echo 'No native installation directory'; return 0; }
  exec 9>/opt/zagros/.native-update.lock
  flock -n 9 || { echo 'Another maintenance operation is running' >&2; exit 1; }
  while IFS= read -r -d '' entry; do
    dir="${entry#* }"
    [[ -f "$dir/complete" && -d "$dir/previous-bin" && -f "$dir/pre-update-backup" ]] || continue
    count=$((count + 1))
    if ((count > keep)); then rm -rf -- "$dir"; removed=$((removed + 1)); fi
  done < <(find /opt/zagros -maxdepth 1 -type d -name '.native-update.*' -printf '%T@ %p\0' | sort -z -nr)
  echo "Pruned $removed superseded native binary rollback(s); safety archives were retained."
)

native_backup_service_cli() (
  set -euo pipefail
  [[ "${EUID}" -eq 0 ]] || { echo 'Run this command as root' >&2; exit 1; }
  [[ $# -eq 0 ]] || { echo 'Usage: zagros advanced backup-service' >&2; exit 2; }
  [[ -f "$ENV_FILE" && -f /etc/systemd/system/zagros.service && -f /usr/local/bin/zagros ]] || { echo 'Native service, CLI or config missing' >&2; exit 1; }
  local dir=/var/lib/zagros/backups archive tmp
  mkdir -p "$dir"; chmod 700 "$dir"
  archive="$dir/zagros-service-binary-$(date -u +%Y%m%dT%H%M%SZ)-$$.tar.gz"
  tmp="$(mktemp "$dir/.service-backup.XXXXXXXX")"
  trap 'rm -f "$tmp"' EXIT
  chmod 600 "$tmp"
  tar -czf "$tmp" -C /opt/zagros .env -C /etc/systemd/system zagros.service -C /usr/local/bin zagros
  mv -n "$tmp" "$archive"
  echo "Service backup created: $archive (configuration, systemd unit and CLI; no database)"
)

general_help() {
  cat <<'HELP'
zagros — Zagros multi-core VPN platform, host management CLI (binary)

Usage: zagros <command> [options]   ·   zagros advanced <command> for the rest

main
  up                        start the panel (systemd)
  down                      stop the panel
  restart                   restart the panel — applies .env edits
  status                    service status
  logs [svc] [--tail N]     follow the panel logs
  update [--version <tag>]  download a binary release, migrate and update CLI
  cores                     installed cores: state, version, health
  cores install|update|uninstall|reload <core>
                            manage one core
  import-core <file> [name] import a core executable or release archive
  env [show|edit|get K|set K V]
                            the .env — the single source of truth
  builder [action]          optional app build worker (requires Docker)
  backup [--logs]           native backup: database, config, data and cores
  restore <file|latest>     restore a native backup (creates safety backup)
  version                   panel version
  help                      this help

advanced — zagros advanced <command>   (zagros advanced help lists them)
  uninstall · rollback · start · stop · reload · doctor · health · repair · migrate · sync · create-admin · reset-admin
  shell · install-host-agent · backup-service · clean · prune

The optional builder uses Docker; the panel runs as a native service.
Docs: https://github.com/ZagrosGM/zagros-scripts
HELP
}

advanced_help() {
  cat <<'HELP'
zagros advanced <command> [options]
  start | stop | reload     service control
  doctor [--json]           native service, schema, host-agent and disk checks
  health                    panel health report
  uninstall                 remove native service and CLI; keep data/config
  rollback [--to <tag>]     restore a completed native update and its data
  repair                    basic native repair, backup and health check
  migrate                   backup and run Alembic migrations
  install-host-agent        install host network and SSH accounting agents
  backup-service            archive service config, systemd unit and CLI
  clean [--keep N]          prune old ordinary backups, keep safety archives
  prune [--keep N]          prune old native binaries, keep safety archives
  shell                     open a host shell in the panel data directory
  sync [--core X]           re-apply stored accounts
  create-admin              create an administrator
  reset-admin               reset an administrator password
  cli [arguments]           original panel CLI
HELP
}

config_cli() {
  local action="${1:-show}"
  if (($#)); then shift; fi
  case "$action" in
    path) printf '%s\n' "$ENV_FILE" ;;
    show|list)
      python3 - "$ENV_FILE" <<'PYCONFIG'
import re, sys
for line in open(sys.argv[1], encoding="utf-8"):
    line = line.rstrip("\n")
    if not line or line.lstrip().startswith("#") or "=" not in line: continue
    key, value = line.split("=", 1)
    if re.search(r"SECRET|PASSWORD|KEY|TOKEN", key, re.I) and key != "ZAGROS_DB_KIND":
        value = "****"
    print(key + "=" + value)
PYCONFIG
      ;;
    get)
      [[ $# == 1 && "$1" =~ ^[a-zA-Z_][a-zA-Z0-9_]*$ ]] || { echo 'Usage: zagros env get KEY' >&2; return 2; }
      python3 - "$ENV_FILE" "$1" <<'PYCONFIG'
import sys
value = ""
for line in open(sys.argv[1], encoding="utf-8"):
    if line.startswith(sys.argv[2] + "="): value = line.rstrip("\n").split("=", 1)[1]
print(value)
PYCONFIG
      ;;
    set)
      [[ $# -ge 2 && "$1" =~ ^[a-zA-Z_][a-zA-Z0-9_]*$ ]] || { echo 'Usage: zagros env set KEY VALUE [--force] [--restart]' >&2; return 2; }
      local key="$1" value="$2" force=0 restart=0
      shift 2
      while (($#)); do case "$1" in --force) force=1 ;; --restart) restart=1 ;; *) echo "Unknown option: $1" >&2; return 2 ;; esac; shift; done
      if [[ "$key" == ZAGROS_SECRET_KEY && "$force" == 0 ]]; then
        # The master secret encrypts database contents regardless of backend.
        # Refuse to overwrite any existing non-empty key, even when the DB is
        # remote or its SQLite path is not the installer's default.
        if ! python3 - "$ENV_FILE" "$value" <<'PYSECRET'
import sys
path, candidate = sys.argv[1:]
old = None
with open(path, encoding='utf-8') as f:
    for line in f:
        if line.startswith('ZAGROS_SECRET_KEY='):
            old = line.partition('=')[2].strip().strip('"').strip("'")
if old and old != candidate:
    raise SystemExit(1)
PYSECRET
        then
          echo 'Refusing to rotate an existing ZAGROS_SECRET_KEY; use --force only if you understand the consequences.' >&2; return 1
        fi
      fi
      python3 - "$ENV_FILE" "$key" "$value" <<'PYCONFIG'
import os, sys
path, key, value = sys.argv[1:]
if "\n" in value or "\r" in value or "\x00" in value:
    raise SystemExit("value must be a single line")
with open(path, "r+", encoding="utf-8") as f:
    lines = f.readlines()
    out = []
    found = False
    for line in lines:
        if line.startswith(key + "="):
            if not found: out.append(key + "=" + value + "\n")
            found = True
        else: out.append(line if line.endswith("\n") else line + "\n")
    if not found: out.append(key + "=" + value + "\n")
    f.seek(0); f.writelines(out); f.truncate(); f.flush(); os.fsync(f.fileno())
PYCONFIG
      echo "$key set in $ENV_FILE"
      if ((restart)); then systemctl restart "$SERVICE"; fi
      ;;
    edit) "${EDITOR:-vi}" "$ENV_FILE" ;;
    reload) systemctl restart "$SERVICE" ;;
    help|-h|--help) echo 'Usage: zagros env [show|edit|get KEY|set KEY VALUE [--force] [--restart]|path|reload]' ;;
    *) echo "Unknown env action: $action" >&2; return 2 ;;
  esac
}

# The panel remains native. The optional builder uses the same official
# worker image and a separate, loopback-only Redis, managed as its own
# Compose project so it cannot operate on the panel's Docker installation.
native_builder_cli() (
  set -euo pipefail
  local action="${1:-status}" root=/opt/zagros data=/var/lib/zagros file=/opt/zagros/native-builder.yml
  (($# == 0)) || shift
  case "$action" in
    help|-h|--help)
      cat <<'BUILDERHELP'
zagros builder <action>
  status                  show optional worker and Redis state
  install                 pull and start official worker + loopback Redis
  uninstall               remove these containers; keep worker data
  start | stop            start or stop the worker for maintenance
  restart                 restart both builder containers
  logs [worker|redis] [--tail N] [--no-follow]

The panel stays native; this optional builder requires Docker Compose, network
access and several GB of disk space. Redis is loopback-only but is not an
isolation boundary against other local users. The official image currently
uses RQ pickle serialization: only trusted local users may access the queue.
BUILDERHELP
      return 0 ;;
  esac
  command -v docker >/dev/null || { echo 'Docker is required for the optional builder; the panel itself remains native.' >&2; return 1; }
  docker compose version >/dev/null 2>&1 || { echo 'Docker Compose plugin is required.' >&2; return 1; }
  docker info >/dev/null 2>&1 || { echo 'Docker daemon is unavailable or access was denied.' >&2; return 1; }
  local -a compose=(docker compose --project-name zagros-native-builder -f "$file")
  case "$action" in
    status|show|ls)
      (($# == 0)) || { echo 'Usage: zagros builder status' >&2; return 2; }
      if [[ ! -f "$file" ]]; then echo 'Native builder is not installed.'; return 0; fi
      "${compose[@]}" ps -a
      if "${compose[@]}" exec -T redis redis-cli ping 2>/dev/null | grep -qx PONG; then echo 'Queue: ready'; else echo 'Queue: not ready'; fi
      if [[ -s "$data/build-worker/worker.token" ]]; then echo 'Worker: enrollment token present'; else echo 'Worker: not enrolled yet'; fi ;;
    install|enable|add)
      (($# == 0)) || { echo 'Usage: zagros builder install' >&2; return 2; }
      [[ "$EUID" -eq 0 ]] || { echo 'Run as root' >&2; return 1; }
      [[ -x "$BIN" && -f "$ENV_FILE" && -d "$data" ]] || { echo 'Native Zagros installation not found.' >&2; return 1; }
      command -v ss >/dev/null || { echo 'ss is required to check the Redis port.' >&2; return 1; }
      exec 9>"$root/.native-update.lock"
      flock -n 9 || { echo 'Another maintenance operation is running' >&2; return 1; }
      [[ ! -L "$file" ]] || { echo 'Builder compose path is a symbolic link; refusing.' >&2; return 1; }
      local current tag had_project=0 had_file=0 was_active=0 changed=0 success=0 backup config_tmp compose_backup
      current="$(config_cli get ZAGROS_REDIS_URL | tr -d "'\"")"
      [[ -z "$current" || "$current" == redis://127.0.0.1:6379/0 ]] || { echo 'Builder install requires ZAGROS_REDIS_URL=redis://127.0.0.1:6379/0; existing custom URL was not changed.' >&2; return 1; }
      tag="$(config_cli get ZAGROS_BUILD_WORKER_TAG | tr -d "'\"")"; tag="${tag:-latest}"
      [[ "$tag" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]] || { echo 'Invalid builder image tag.' >&2; return 1; }
      if [[ -f "$file" ]] && [[ -n "$("${compose[@]}" ps -aq 2>/dev/null || true)" ]]; then had_project=1; fi
      if (( ! had_project )) && [[ -n "$(ss -H -ltn 'sport = :6379')" ]]; then
        echo 'Port 6379 already has a listener; refusing to share or replace it.' >&2; return 1
      fi
      if systemctl is-active --quiet "$SERVICE"; then was_active=1; fi
      backup="$(mktemp "$root/.builder-env.XXXXXXXX")"; cp -p "$ENV_FILE" "$backup"; chmod 600 "$backup"
      compose_backup="$(mktemp "$root/.builder-previous.XXXXXXXX")"
      if [[ -f "$file" ]]; then cp -p "$file" "$compose_backup"; had_file=1; fi
      config_tmp="$(mktemp "$root/.builder-compose.XXXXXXXX")"
      cleanup_builder() {
        local rc=$?
        trap - EXIT INT TERM
        rm -f "$config_tmp"
        if (( ! success )); then
          echo 'Builder install failed; restoring the previous configuration.' >&2
          if (( ! had_project )); then "${compose[@]}" down --remove-orphans >/dev/null 2>&1 || true; fi
          if (( changed )); then cat "$backup" > "$ENV_FILE"; chmod 600 "$ENV_FILE"; if ((was_active)); then systemctl restart "$SERVICE" || true; fi; fi
          if (( had_file )); then cp -p "$compose_backup" "$file"; else rm -f "$file"; fi
        fi
        rm -f "$backup" "$compose_backup"
        exit "$rc"
      }
      trap cleanup_builder EXIT
      trap 'exit 130' INT
      trap 'exit 143' TERM
      cat > "$config_tmp" <<BUILDERYAML
services:
  redis:
    image: redis:7-alpine
    restart: unless-stopped
    network_mode: host
    command: ["redis-server", "--save", "", "--appendonly", "no", "--bind", "127.0.0.1", "--protected-mode", "yes"]
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 5s
      timeout: 3s
      retries: 18
  worker:
    image: ghcr.io/zagrosgm/zagros-build-worker:$tag
    restart: unless-stopped
    network_mode: host
    environment:
      ZAGROS_REDIS_URL: redis://127.0.0.1:6379/0
      ZAGROS_WORKER_ID: local-pool-01
      ZAGROS_WORKER_LABELS: linux
      ZAGROS_WORKER_STATE_DIR: /var/lib/zagros/build-worker
    volumes:
      - /var/lib/zagros/build-worker:/var/lib/zagros/build-worker
      - /opt/zagros/.env:/code/.env:ro
    depends_on:
      redis:
        condition: service_healthy
BUILDERYAML
      chmod 600 "$config_tmp"; mv -f "$config_tmp" "$file"
      mkdir -p "$data/build-worker"; chmod 700 "$data/build-worker"
      "${compose[@]}" pull redis worker
      "${compose[@]}" up -d redis
      changed=1
      if [[ -z "$current" ]]; then config_cli set ZAGROS_REDIS_URL redis://127.0.0.1:6379/0; fi
      config_cli set ZAGROS_BUILD_STACK 1
      if ((was_active)) && [[ -z "$current" ]]; then systemctl restart "$SERVICE"; fi
      "${compose[@]}" up -d worker
      success=1
      if [[ -s "$data/build-worker/worker.token" ]]; then echo 'Builder started; worker token is present.'
      else echo 'Builder containers started; worker enrollment is pending. Check zagros builder status and logs.'; fi
      if (( ! was_active )); then echo 'The panel is stopped; start it to allow worker enrollment.'; fi ;;
    uninstall|disable|remove|rm)
      (($# == 0)) || { echo 'Usage: zagros builder uninstall' >&2; return 2; }
      [[ "$EUID" -eq 0 ]] || { echo 'Run as root' >&2; return 1; }
      [[ -f "$file" && ! -L "$file" ]] || { echo 'Native builder is not installed.'; return 0; }
      exec 9>"$root/.native-update.lock"; flock -n 9 || { echo 'Another maintenance operation is running' >&2; return 1; }
      "${compose[@]}" down --remove-orphans
      config_cli set ZAGROS_BUILD_STACK 0
      echo 'Builder containers removed; worker data and Redis URL are retained.' ;;
    start|stop)
      (($# == 0)) || { echo 'Usage: zagros builder start|stop' >&2; return 2; }
      [[ "$EUID" -eq 0 ]] || { echo 'Run as root' >&2; return 1; }
      [[ -f "$file" && ! -L "$file" ]] || { echo 'Native builder is not installed.' >&2; return 1; }
      exec 9>"$root/.native-update.lock"; flock -n 9 || { echo 'Another maintenance operation is running' >&2; return 1; }
      if [[ "$action" == stop ]]; then "${compose[@]}" stop worker; else "${compose[@]}" up -d worker; fi ;;
    restart|reload)
      (($# == 0)) || { echo 'Usage: zagros builder restart' >&2; return 2; }
      [[ "$EUID" -eq 0 ]] || { echo 'Run as root' >&2; return 1; }
      [[ -f "$file" && ! -L "$file" ]] || { echo 'Native builder is not installed.' >&2; return 1; }
      exec 9>"$root/.native-update.lock"; flock -n 9 || { echo 'Another maintenance operation is running' >&2; return 1; }
      "${compose[@]}" restart redis worker ;;
    logs)
      [[ -f "$file" && ! -L "$file" ]] || { echo 'Native builder is not installed.' >&2; return 1; }
      local service=worker follow=1 tail=200
      while (($#)); do
        case "$1" in
          worker|build-worker|zagros-build-worker) service=worker; shift ;;
          redis|zagros-redis) service=redis; shift ;;
          --no-follow|-F) follow=0; shift ;;
          --tail) [[ $# -ge 2 ]] || { echo '--tail requires a number' >&2; return 2; }; tail="$2"; shift 2 ;;
          --tail=*) tail="${1#*=}"; shift ;;
          *) echo 'Usage: zagros builder logs [worker|redis] [--tail N] [--no-follow]' >&2; return 2 ;;
        esac
      done
      [[ "$tail" =~ ^[0-9]+$ ]] || { echo 'Tail must be a non-negative integer.' >&2; return 2; }
      local -a args=(logs "--tail=$tail"); ((follow)) && args+=(-f)
      "${compose[@]}" "${args[@]}" "$service" ;;
    *) echo "Unknown builder action: $action" >&2; return 2 ;;
  esac
)

case "${1:-help}" in
  up|start)  systemctl start "${SERVICE}" ;;
  down|stop) systemctl stop "${SERVICE}" ;;
  reload|restart) systemctl restart "${SERVICE}" ;;
  status)    systemctl status "${SERVICE}" --no-pager ;;
  logs)
    shift
    args=(-u "$SERVICE" -n 200); follow=1
    while (($#)); do
      case "$1" in
        --no-follow|-F) follow=0; shift ;;
        --tail) [[ $# -ge 2 ]] || { echo "--tail requires a value" >&2; exit 2; }; args+=(-n "$2"); shift 2 ;;
        --tail=*) args+=(-n "${1#*=}"); shift ;;
        zagros) shift ;;
        *) echo "Unsupported logs option or service: $1" >&2; exit 2 ;;
      esac
    done
    ((follow)) && args+=(-f)
    journalctl "${args[@]}" ;;
  update) shift; update_binary "$@" ;;
  builder) shift; native_builder_cli "$@" ;;
  backup|restore) action="$1"; shift; native_backup_cli "$action" "$@" ;;
  cores) shift; cores "$@" ;;
  health) health ;;

  version)   "${BIN}" --version ;;
  env|config) shift; config_cli "$@" ;;
  doctor) shift; native_doctor_cli "$@" ;;
  advanced)
    shift
    case "${1:-help}" in
      help|-h|--help) advanced_help ;;
      create-admin|reset-admin)
        action="$1"; shift
        case "$action" in create-admin) action=admin-create ;; *) action=admin-reset ;; esac
        username=""; password=""; sudo_flag=()
        while (($#)); do
          case "$1" in
            --username) [[ $# -ge 2 ]] || exit 2; username="$2"; shift 2 ;;
            --username=*) username="${1#*=}"; shift ;;
            --password) [[ $# -ge 2 ]] || exit 2; password="$2"; shift 2 ;;
            --password=*) password="${1#*=}"; shift ;;
            --sudo) sudo_flag=(--sudo); shift ;;
            --no-sudo) sudo_flag=(); shift ;;
            *) echo "Unknown option: $1" >&2; exit 2 ;;
          esac
        done
        [[ -n "$username" ]] || read -r -p "admin username: " username
        [[ -n "$username" ]] || { echo "username required" >&2; exit 2; }
        generated=0
        if [[ -z "$password" ]]; then password="$(openssl rand -hex 12)"; generated=1; fi
        if [[ "$action" == admin-reset && ${#sudo_flag[@]} -gt 0 ]]; then
          echo "--sudo is only valid for create-admin" >&2; exit 2
        fi
        hostctl "$action" --username "$username" --password "$password" "${sudo_flag[@]}"
        if ((generated)); then printf 'Generated password (shown once): %s\n' "$password"; fi
        ;;
      sync) shift; hostctl sync "$@" ;;
      migrate) shift; native_migrate_cli "$@" ;;
      repair) shift; [[ $# -eq 0 ]] || { echo 'Usage: zagros advanced repair' >&2; exit 2; }; native_migrate_cli --repair ;;
      rollback) shift; native_rollback_cli "$@" ;;
      install-host-agent) shift; native_install_host_agent "$@" ;;
      backup-service) shift; native_backup_service_cli "$@" ;;
      clean) shift; native_clean_cli "$@" ;;
      prune) shift; native_prune_cli "$@" ;;
      shell) shift; [[ $# -eq 0 ]] || { echo 'Usage: zagros advanced shell' >&2; exit 2; }; cd /var/lib/zagros; echo 'Opening a host shell (native installation).'; exec "${SHELL:-/bin/bash}" -i ;;
      health) health ;;
      start|stop|reload|doctor|uninstall) exec "$0" "$@" ;;
      cli) shift; ZAGROS_ENV_FILE="$ENV_FILE" exec "${BIN}" cli "$@" ;;
      *) echo "Unknown or unsupported advanced command: ${1:-}" >&2; exit 2 ;;
    esac
    ;;
  cli)
    shift
    ZAGROS_ENV_FILE="$ENV_FILE" exec "${BIN}" cli "$@"
    ;;
  list-cores) shift; cores list "$@" ;;
  install-core) shift; cores install "$@" ;;
  update-core) shift; cores update "$@" ;;
  uninstall-core) shift; cores uninstall "$@" ;;
  reload-core) shift; cores reload "$@" ;;
  import-core)
    shift
    ARCHIVE="${1:-}"
    CORE_NAME="${2:-}"
    if [[ -z "${ARCHIVE}" || ! -f "${ARCHIVE}" ]]; then
      echo "Usage: zagros import-core /path/to/core.tar.gz [core_name]"
      exit 1
    fi
    if [[ -z "${CORE_NAME}" ]]; then
      BASE="$(basename "${ARCHIVE}")"
      case "${BASE,,}" in
        *xray*) CORE_NAME="xray" ;;
        *sing*box*) CORE_NAME="sing-box" ;;
        *hysteria*) CORE_NAME="hysteria2" ;;
        *tuic*) CORE_NAME="tuic" ;;
        *) CORE_NAME="xray" ;;
      esac
    fi
    if [[ ! "$CORE_NAME" =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]*$ ]]; then
      echo "Invalid core name: $CORE_NAME" >&2; exit 2
    fi
    DEST="/var/lib/zagros/cores/${CORE_NAME}/bin"
    TMPD="$(mktemp -d)"
    trap 'rm -rf "$TMPD"' EXIT
    echo "Importing '${ARCHIVE}' as core '${CORE_NAME}' into ${DEST}..."
    # Unpack only regular files/directories and reject path traversal and links.
    # Older Python versions do not provide tarfile's safe extraction filter.
    python3 - "$ARCHIVE" "$TMPD" "$CORE_NAME" <<'PYIMPORT'
import os, shutil, stat, sys, tarfile, zipfile
from pathlib import Path
archive, target, core = sys.argv[1:]
root = Path(target).resolve()
def safe_path(name):
    path = Path(name)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("unsafe archive path: " + name)
    dest = (root / path).resolve()
    if dest != root and root not in dest.parents:
        raise ValueError("unsafe archive path: " + name)
    return dest
try:
    if tarfile.is_tarfile(archive):
        with tarfile.open(archive) as f:
            for m in f.getmembers():
                dest = safe_path(m.name)
                if m.isdir(): dest.mkdir(parents=True, exist_ok=True)
                elif m.isfile():
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with f.extractfile(m) as src, dest.open("wb") as out: shutil.copyfileobj(src, out)
                else: raise ValueError("unsupported archive entry: " + m.name)
    elif zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as f:
            for m in f.infolist():
                dest = safe_path(m.filename)
                mode = m.external_attr >> 16
                if stat.S_ISLNK(mode): raise ValueError("archive links are not allowed: " + m.filename)
                if m.is_dir(): dest.mkdir(parents=True, exist_ok=True)
                else:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with f.open(m) as src, dest.open("wb") as out: shutil.copyfileobj(src, out)
    else:
        shutil.copyfile(archive, root / core)
    candidates = [p for p in root.rglob(core) if p.is_file()]
    if len(candidates) != 1: raise ValueError(f"expected exactly one {core} executable in archive")
    # Normalize release archives that contain a top-level directory.
    binary = candidates[0]
    if binary.parent != root:
        for child in binary.parent.iterdir():
            dst = root / child.name
            if dst.exists(): raise ValueError("ambiguous archive layout: " + child.name)
            shutil.copytree(child, dst) if child.is_dir() else shutil.copyfile(child, dst)
    (root / core).chmod(0o755)
except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as exc:
    print("Import failed: " + str(exc), file=sys.stderr)
    sys.exit(1)
PYIMPORT
    mkdir -p "${DEST}"
    cp -af "${TMPD}/." "${DEST}/"
    echo "[OK] Core '${CORE_NAME}' imported to ${DEST}"
    systemctl restart "${SERVICE}"

    ;;
  admin|subscription|user)
    ZAGROS_ENV_FILE="$ENV_FILE" exec "${BIN}" cli "$@"
    ;;
  uninstall)
    if [[ -f /opt/zagros/native-builder.yml ]]; then
      native_builder_cli uninstall || { echo 'Builder removal failed; panel uninstall was cancelled.' >&2; exit 1; }
      rm -f /opt/zagros/native-builder.yml
    fi
    systemctl stop "${SERVICE}" || true
    systemctl disable "${SERVICE}" || true
    # Only remove host-agent units if they belong to this native install;
    # do not tear down a separately installed Docker host agent.
    if grep -qF '/usr/local/libexec/zagros-native-host-agent' /etc/systemd/system/zagros-host-agent.service 2>/dev/null; then
      systemctl disable --now zagros-host-agent.path zagros-host-agent-restart.path zagros-ssh-accounting.service || true
      systemctl stop zagros-host-agent.service || true
      rm -f /etc/systemd/system/zagros-host-agent.service /etc/systemd/system/zagros-host-agent.path \
        /etc/systemd/system/zagros-host-agent-restart.path /etc/systemd/system/zagros-ssh-accounting.service \
        /usr/local/libexec/zagros-native-host-agent /usr/local/libexec/zagros-ssh-accounting-agent \
        /var/lib/zagros/host-actions/.agent-ready /var/lib/zagros/host-actions/.agent-capabilities
    fi
    rm -f "/etc/systemd/system/zagros.service" "/usr/local/bin/zagros"
    rm -rf "/opt/zagros/bin"
    systemctl daemon-reload
    echo "Zagros binary & service removed. Data in /var/lib/zagros and config in ${ENV_FILE} were kept."
    ;;
  help|-h|--help) general_help ;;
  *) echo "Unknown or unsupported command: $1" >&2; general_help >&2; exit 2
    ;;
esac
EOF
  chmod +x "${CLI_PATH}"
  log_ok "CLI installed. Run 'zagros status' or 'zagros logs' to monitor."
}

main() {
  require_root
  detect_source_dir
  echo ""
  echo "=========================================="
  echo "   Zagros Offline Binary Installer"
  echo "=========================================="
  install_system_packages
  setup_database
  ensure_default_env
  install_binary
  install_systemd_service
  install_cli
  if ! "$CLI_PATH" advanced install-host-agent; then
    log_warn "Host network/SSH accounting agent was not activated; retry: zagros advanced install-host-agent"
  fi

  echo ""
  log_ok "Zagros installation completed!"
  echo "  Config : ${ENV_FILE}"
  echo "  Data   : ${DATA_DIR}"
  echo "  Binary : ${BIN_DIR}/zagros"
  echo "  CLI    : zagros {start|stop|restart|status|logs|version|config|uninstall}"
  echo ""
}

if [[ "${1:-}" == "--export-cli" ]]; then
  require_root
  [[ $# -eq 2 && -n "$2" ]] || { echo 'Usage: offline-install.sh --export-cli PATH' >&2; exit 2; }
  CLI_PATH="$2"
  install_cli
  exit 0
fi
main "$@"
