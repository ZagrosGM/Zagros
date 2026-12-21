#!/usr/bin/env bash
# Frozen update transaction with the real binary, isolated /var/lib, a local
# release fixture and mocked curl/systemctl. No external server is modified.
set -euo pipefail
[[ $# == 1 ]] || { echo 'Usage: frozen-update-e2e.sh BINARY_BUNDLE_DIR' >&2; exit 2; }
[[ "$(uname -m)" == x86_64 ]] || { echo 'This local release fixture currently requires x86_64.' >&2; exit 2; }
bundle="$(realpath "$1")"; root="$(realpath "$(dirname "$0")/../..")"
[[ -x "$bundle/zagros" && -f "$root/offline-install.sh" ]] || exit 1
d="$(mktemp -d /home/user/zagros-update-e2e.XXXXXXXX)"
trap 'rm -rf "$d"' EXIT
mkdir -p "$d/release" "$d/assets" "$d/home" "$d/cli" "$d/fake"
cp -al "$bundle" "$d/release/zagros"
rm -f "$d/release/zagros/_internal/zagros-native-update-v1"
printf '%s\n' native-update-v1 > "$d/release/zagros/_internal/zagros-native-update-v1"
cp "$root/offline-install.sh" "$d/release/offline-install.sh"
tar -czf "$d/assets/zagros-linux-amd64.tar.gz" -C "$d/release" zagros offline-install.sh
(cd "$d/assets"; sha256sum zagros-linux-amd64.tar.gz > SHA256SUMS)
cp -al "$bundle" "$d/home/bin"
rm -f "$d/home/bin/_internal/zagros-native-update-v1"
printf '%s\n' native-update-v1 > "$d/home/bin/_internal/zagros-native-update-v1"
printf '%s\n' 'placeholder old cli' > "$d/cli/zagros"
unshare -Ur bash "$root/offline-install.sh" --export-cli "$d/wrapper"
python3 - "$d/wrapper" "$d" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1]);d=sys.argv[2]
s=p.read_text().replace('/opt/zagros',d+'/home').replace('/usr/local/bin',d+'/cli')
p.write_text(s);p.chmod(0o755)
PY
cat > "$d/fake/curl" <<'FAKECURL'
#!/bin/bash
set -eu
out=""; url=""
while (($#)); do case "$1" in -o) out="$2"; shift 2 ;; http*) url="$1"; shift ;; *) shift ;; esac; done
case "$url" in
 */SHA256SUMS) if [[ "${BAD_SUM:-0}" == 1 ]]; then printf '%064d  zagros-linux-amd64.tar.gz\n' 0 > "$out"; else cp "$E2E_DIR/assets/SHA256SUMS" "$out"; fi ;;
 */zagros-linux-amd64.tar.gz) cp "$E2E_DIR/assets/zagros-linux-amd64.tar.gz" "$out" ;;
 *) echo "Unexpected fixture URL" >&2; exit 1 ;;
esac
FAKECURL
cat > "$d/fake/systemctl" <<'FAKESYSTEMD'
#!/bin/bash
set -eu
p="$E2E_DIR/service.pid"
case "$1" in
 is-active) [[ -s "$p" ]] && kill -0 "$(cat "$p")" 2>/dev/null ;;
 start)
   if [[ -s "$p" ]] && kill -0 "$(cat "$p")" 2>/dev/null; then exit 0; fi
   cd /var/lib/zagros
   nohup "$E2E_DIR/home/bin/zagros" >> "$E2E_DIR/panel.log" 2>&1 </dev/null 9>&- &
   echo $! > "$p" ;;
 stop)
   if [[ -s "$p" ]]; then
     pid="$(cat "$p")"; kill "$pid" 2>/dev/null || true
     for _ in {1..100}; do
       [[ ! -e "/proc/$pid/stat" ]] && break
       state="$(awk '{print $3}' "/proc/$pid/stat" 2>/dev/null || echo Z)"
       [[ "$state" == Z ]] && break
       sleep .1
     done
     rm -f "$p"
   fi ;;
 *) exit 0 ;;
esac
FAKESYSTEMD
chmod +x "$d/fake/curl" "$d/fake/systemctl"
export E2E_DIR="$d" PATH="$d/fake:$PATH"
unshare -Ur -m bash -c '
  set -euo pipefail
  mount -t tmpfs -o size=128M tmpfs /var/lib
  mkdir -p /var/lib/zagros
  port="$(python3 -c "import socket;s=socket.socket();s.bind((\"127.0.0.1\",0));print(s.getsockname()[1])")"
  cat > "$E2E_DIR/home/.env" <<EOF
ZAGROS_DATABASE_URL=sqlite:////var/lib/zagros/platform.db
SQLALCHEMY_DATABASE_URL=sqlite:////var/lib/zagros/legacy.db
ZAGROS_SECRET_KEY=update-e2e-secret-not-production-123456789
UVICORN_HOST=127.0.0.1
UVICORN_PORT=$port
TLS_MODE=off
EOF
  chmod 600 "$E2E_DIR/home/.env"
  export ZAGROS_ENV_FILE="$E2E_DIR/home/.env" LC_ALL=C.UTF-8
  trap '\''systemctl stop zagros || true'\'' EXIT
  (cd /var/lib/zagros; "$E2E_DIR/home/bin/zagros" --native-migrate > "$E2E_DIR/initial-migration.log" 2>&1)
  systemctl start zagros
  python3 - "$port" <<"PY"
import sys,time,urllib.request
url="http://127.0.0.1:"+sys.argv[1]+"/dashboard/"
for _ in range(180):
 try:
  with urllib.request.urlopen(url,timeout=1) as r:
   if r.status==200: break
 except Exception: time.sleep(.5)
else: raise SystemExit("Old panel did not start")
print("Real frozen panel started with dashboard HTTP 200")
PY
  if BAD_SUM=1 "$E2E_DIR/wrapper" update --version v1.2.3 > "$E2E_DIR/bad.log" 2>&1; then echo "Invalid checksum accepted" >&2; exit 1; fi
  grep -q "SHA-256 mismatch" "$E2E_DIR/bad.log"
  systemctl is-active --quiet zagros
  echo "Corrupt release refused with the original panel still active"
  "$E2E_DIR/wrapper" update --version v1.2.3 > "$E2E_DIR/update.log" 2>&1 || { tail -40 "$E2E_DIR/update.log"; exit 1; }
  systemctl is-active --quiet zagros
  test -f "$E2E_DIR/home/bin/_internal/zagros-native-update-v1"
  test -f "$E2E_DIR/cli/zagros"
  python3 - "$port" <<"PY"
import glob,sys,time,urllib.request
assert glob.glob("/var/lib/zagros/backups/zagros-binary-pre-update-*.tar.gz")
url="http://127.0.0.1:"+sys.argv[1]+"/dashboard/"
for _ in range(180):
 try:
  with urllib.request.urlopen(url,timeout=1) as r:
   if r.status==200: break
 except Exception: time.sleep(.5)
else: raise SystemExit("Updated panel did not start")
print("Frozen update, real migration, safety backup, CLI replacement and HTTP dashboard passed")
PY
  "$E2E_DIR/wrapper" advanced rollback --yes > "$E2E_DIR/rollback.log" 2>&1 || { tail -40 "$E2E_DIR/rollback.log"; exit 1; }
  systemctl is-active --quiet zagros
  grep -qx "placeholder old cli" "$E2E_DIR/cli/zagros"
  python3 - "$port" <<"PY"
import glob,sys,time,urllib.request
assert glob.glob("/var/lib/zagros/backups/zagros-binary-pre-rollback-*.tar.gz")
url="http://127.0.0.1:"+sys.argv[1]+"/dashboard/"
for _ in range(180):
 try:
  with urllib.request.urlopen(url,timeout=1) as r:
   if r.status==200: break
 except Exception: time.sleep(.5)
else: raise SystemExit("Rolled back panel did not start")
print("Frozen rollback restored previous binary, CLI and healthy HTTP dashboard")
PY
'
