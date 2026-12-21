#!/usr/bin/env bash
# Isolated integration test: user + mount namespace hides host /var/lib.
# Usage: PYTHON=/path/to/python ./tests/offline/builder-e2e.sh BINARY WORKER_SOURCE REDIS_SERVER
set -euo pipefail
[[ $# == 3 ]] || { echo 'Usage: builder-e2e.sh BINARY WORKER_SOURCE REDIS_SERVER' >&2; exit 2; }
binary="$(realpath "$1")"; worker="$(realpath "$2")"; redis="$(realpath "$3")"
python="${PYTHON:-$(command -v python3)}"
script="$(realpath "$(dirname "$0")/builder-e2e.py")"
[[ -x "$binary" && -f "$worker/zagros_builder/cli.py" && -x "$redis" ]] || { echo 'Missing binary, worker source or Redis executable' >&2; exit 1; }
d="$(mktemp -d)"; trap 'rm -rf "$d"' EXIT
unshare -Ur -m bash -c '
  set -euo pipefail
  mount -t tmpfs -o size=128M tmpfs /var/lib
  mkdir -p /var/lib/zagros
  exec "$1" "$2" "$3" "$4" "$5" "$6"
' -- "$python" "$script" "$d" "$binary" "$worker" "$redis"
