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
  tr -dc 'A-Za-z0-9' </dev/urandom | head -c "${1:-24}" || openssl rand -hex 12
}

install_system_packages() {
  if command -v apt-get >/dev/null 2>&1; then
    log_info "Updating package lists and installing base network utilities..."
    DEBIAN_FRONTEND=noninteractive apt-get update -qq || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates curl openssl iproute2 iptables nftables procps \
      conntrack wireguard-tools openvpn openssh-client 2>/dev/null || \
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

  local DB_NAME="zagros"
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
CREATE USER IF NOT EXISTS '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';
ALTER USER '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';
GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${DB_USER}'@'localhost';
FLUSH PRIVILEGES;
EOF
      set_env_kv "SQLALCHEMY_DATABASE_URL" "mysql+pymysql://${DB_USER}:${DB_PASS}@127.0.0.1:3306/${DB_NAME}"
      log_ok "MariaDB installed and configured (database: ${DB_NAME}, user: ${DB_USER})."
      ;;
    3)
      log_info "Installing and configuring MySQL..."
      DEBIAN_FRONTEND=noninteractive apt-get update -qq
      DEBIAN_FRONTEND=noninteractive apt-get install -y mysql-server mysql-client
      systemctl enable --now mysql

      mysql -u root <<EOF
CREATE DATABASE IF NOT EXISTS \`${DB_NAME}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';
ALTER USER '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';
GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${DB_USER}'@'localhost';
FLUSH PRIVILEGES;
EOF
      set_env_kv "SQLALCHEMY_DATABASE_URL" "mysql+pymysql://${DB_USER}:${DB_PASS}@127.0.0.1:3306/${DB_NAME}"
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
GRANT ALL PRIVILEGES ON DATABASE ${DB_NAME} TO ${DB_USER};
EOF
      set_env_kv "SQLALCHEMY_DATABASE_URL" "postgresql+psycopg2://${DB_USER}:${DB_PASS}@127.0.0.1:5432/${DB_NAME}"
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
  cat > "${CLI_PATH}" <<EOF
#!/usr/bin/env bash
set -euo pipefail

ENV_FILE="${ENV_FILE}"
BIN="${BIN_DIR}/zagros"
SERVICE="zagros"

case "\${1:-help}" in
  start)     systemctl start "\${SERVICE}" ;;
  stop)      systemctl stop "\${SERVICE}" ;;
  restart)   systemctl restart "\${SERVICE}" ;;
  status)    systemctl status "\${SERVICE}" --no-pager ;;
  logs)      journalctl -u "\${SERVICE}" -f -n 100 ;;
  version)   "\${BIN}" --version ;;
  config)    \${EDITOR:-nano} "\${ENV_FILE}" ;;
  doctor)
    echo "=== Zagros Doctor ==="
    systemctl is-active --quiet "\${SERVICE}" && echo "[OK] service: active" || echo "[FAIL] service: not active"
    [[ -f "\${ENV_FILE}" ]] && echo "[OK] env: \${ENV_FILE}" || echo "[FAIL] env missing: \${ENV_FILE}"
    [[ -x "\${BIN}" ]] && echo "[OK] binary: \${BIN}" || echo "[FAIL] binary missing: \${BIN}"
    [[ -d "${DATA_DIR}" ]] && echo "[OK] data dir: ${DATA_DIR}" || echo "[FAIL] data dir missing: ${DATA_DIR}"
    curl -sS -o /dev/null -w "[HTTP] GET / -> %{http_code}\n" http://127.0.0.1:8000/ || echo "[FAIL] HTTP / unreachable"
    curl -sS -o /dev/null -w "[HTTP] GET /dashboard/ -> %{http_code}\n" http://127.0.0.1:8000/dashboard/ || echo "[FAIL] HTTP /dashboard/ unreachable"
    ;;
  advanced)
    shift
    set -a; source "\${ENV_FILE}"; set +a
    case "\${1:-help}" in
      create-admin)
        shift
        exec "\${BIN}" cli admin create "\$@"
        ;;
      *)
        exec "\${BIN}" cli "\$@"
        ;;
    esac
    ;;
  cli)
    shift
    set -a; source "\${ENV_FILE}"; set +a
    exec "\${BIN}" cli "\$@"
    ;;
  install-core)
    shift
    CORE_NAME="\${1:-xray}"
    echo "Installing core '\${CORE_NAME}' into /var/lib/zagros/cores/\${CORE_NAME}/bin/..."
    set -a; source "\${ENV_FILE}"; set +a
    mkdir -p "/var/lib/zagros/cores/\${CORE_NAME}/bin"
    case "\${CORE_NAME}" in
      xray)
        ARCH="$(uname -m)"
        case "\${ARCH}" in
          x86_64|amd64) XARCH="64" ;;
          aarch64|arm64) XARCH="arm64-v8a" ;;
          *) echo "Unsupported arch: \${ARCH}"; exit 1 ;;
        esac
        TMPD="$(mktemp -d)"
        curl -fL "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-\${XARCH}.zip" -o "\${TMPD}/xray.zip"
        python3 -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" "\${TMPD}/xray.zip" "/var/lib/zagros/cores/xray/bin"
        chmod +x /var/lib/zagros/cores/xray/bin/xray
        rm -rf "\${TMPD}"
        echo "[OK] xray installed to /var/lib/zagros/cores/xray/bin/xray"
        ;;
      sing-box|singbox)
        echo "Downloading latest sing-box release..."
        ARCH="$(uname -m)"
        case "\${ARCH}" in
          x86_64|amd64) SARCH="amd64" ;;
          aarch64|arm64) SARCH="arm64" ;;
          *) echo "Unsupported arch: \${ARCH}"; exit 1 ;;
        esac
        URL="$(curl -fsSL https://api.github.com/repos/SagerNet/sing-box/releases/latest | grep -oE "https://[^\"]+linux-\${SARCH}\\.tar\\.gz" | head -n1)"
        TMPD="$(mktemp -d)"
        curl -fL "\${URL}" -o "\${TMPD}/sb.tar.gz"
        tar -xzf "\${TMPD}/sb.tar.gz" -C "\${TMPD}" --strip-components=1
        mv "\${TMPD}/sing-box" /var/lib/zagros/cores/sing-box/bin/sing-box
        chmod +x /var/lib/zagros/cores/sing-box/bin/sing-box
        rm -rf "\${TMPD}"
        echo "[OK] sing-box installed to /var/lib/zagros/cores/sing-box/bin/sing-box"
        ;;
      *)
        echo "Unknown core: \${CORE_NAME}. Supported: xray, sing-box"
        echo "For other cores, install via Dashboard -> Cores, or use: zagros import-core <file.tar.gz> <core_name>"
        exit 1
        ;;
    esac
    systemctl restart "\${SERVICE}" || true
    ;;
  import-core)
    shift
    ARCHIVE="\${1:-}"
    CORE_NAME="\${2:-}"
    if [[ -z "\${ARCHIVE}" || ! -f "\${ARCHIVE}" ]]; then
      echo "Usage: zagros import-core /path/to/core.tar.gz [core_name]"
      exit 1
    fi
    if [[ -z "\${CORE_NAME}" ]]; then
      BASE="$(basename "\${ARCHIVE}")"
      case "\${BASE,,}" in
        *xray*) CORE_NAME="xray" ;;
        *sing*box*) CORE_NAME="sing-box" ;;
        *hysteria*) CORE_NAME="hysteria2" ;;
        *tuic*) CORE_NAME="tuic" ;;
        *) CORE_NAME="xray" ;;
      esac
    fi
    DEST="/var/lib/zagros/cores/\${CORE_NAME}/bin"
    TMPD="$(mktemp -d)"
    echo "Importing '\${ARCHIVE}' as core '\${CORE_NAME}' into \${DEST}..."
    case "\${ARCHIVE}" in
      *.tar.gz|*.tgz) tar -xzf "\${ARCHIVE}" -C "\${TMPD}" ;;
      *.tar.xz)       tar -xJf "\${ARCHIVE}" -C "\${TMPD}" ;;
      *.zip)          python3 -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" "\${ARCHIVE}" "\${TMPD}" ;;
      *)              cp "\${ARCHIVE}" "\${TMPD}/\${CORE_NAME}" ;;
    esac
    mkdir -p "\${DEST}"
    cp -af "\${TMPD}/." "\${DEST}/"
    find "\${DEST}" -maxdepth 2 -type f -exec chmod +x {} + 2>/dev/null || true
    rm -rf "\${TMPD}"
    echo "[OK] Core '\${CORE_NAME}' imported to \${DEST}"
    systemctl restart "\${SERVICE}" || true
    ;;
  admin|subscription|user)
    set -a; source "\${ENV_FILE}"; set +a
    exec "\${BIN}" cli "\$@"
    ;;
  uninstall)
    systemctl stop "\${SERVICE}" || true
    systemctl disable "\${SERVICE}" || true
    rm -f "${SERVICE_FILE}" "${CLI_PATH}"
    rm -rf "${BIN_DIR}"
    systemctl daemon-reload
    echo "Zagros binary & service removed. Data in ${DATA_DIR} and config in ${ENV_FILE} were kept."
    ;;
  *)
    echo "Usage: zagros {start|stop|restart|status|logs|version|config|doctor|advanced|cli|admin|subscription|user|uninstall}"
    echo "  Examples:"
    echo "    zagros doctor"
    echo "    zagros advanced create-admin --username admin --password admin --sudo"
    echo "    zagros cli admin create --username admin --password admin --sudo"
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

  echo ""
  log_ok "Zagros installation completed!"
  echo "  Config : ${ENV_FILE}"
  echo "  Data   : ${DATA_DIR}"
  echo "  Binary : ${BIN_DIR}/zagros"
  echo "  CLI    : zagros {start|stop|restart|status|logs|version|config|uninstall}"
  echo ""
}

main "$@"
