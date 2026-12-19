#!/usr/bin/env bash
set -euo pipefail
if ((EUID == 0)); then
  printf 'Start SENTINEL as an ordinary user.\n' >&2
  exit 1
fi
source "$(dirname -- "${BASH_SOURCE[0]}")/scripts/processes.sh"

api_port=${SENTINEL_API_PORT:-8000}
ui_port=${SENTINEL_UI_PORT:-5173}
for port in "$api_port" "$ui_port"; do
  if ! [[ $port =~ ^[1-9][0-9]{3,4}$ ]] || ((port < 1024 || port > 65535)); then
    printf 'Use ports from 1024 to 65535.\n' >&2
    exit 1
  fi
done
if [[ $api_port == "$ui_port" ]]; then
  printf 'The API and dashboard require different ports.\n' >&2
  exit 1
fi
node_bin=$(command -v node || true)
if [[ -z $node_bin ]]; then
  node_bin="$HOME/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node"
fi
python="$root/.venv/bin/python"
vite="$root/frontend/node_modules/vite/bin/vite.js"
if [[ ! -x $node_bin || ! -x $python || ! -f $vite ]]; then
  printf 'Install the Python and frontend dependencies listed in PROJECT_STATE.md.\n' >&2
  exit 1
fi

for service in api ui; do
  if read -r pid stamp 2>/dev/null < "$state/$service.pid" && is_ours "$pid" "$stamp"; then
    printf 'A SENTINEL service is already running. Use ./stop.sh before restarting.\n' >&2
    exit 1
  fi
done

cleanup() {
  stop_service ui || true
  stop_service api || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cd "$root"
export SENTINEL_INSTANCE="$state" SENTINEL_API_PORT="$api_port" SENTINEL_UI_PORT="$ui_port"
start_service() {
  local service=$1 pid stamp
  shift
  nohup "$@" 9>&- </dev/null >"$state/$service.log" 2>&1 &
  pid=$!
  if ! stamp=$(process_stamp "$pid"); then
    printf 'Could not launch %s. Check %s/%s.log.\n' "$service" "$state" "$service" >&2
    exit 1
  fi
  printf '%s %s\n' "$pid" "$stamp" > "$state/$service.pid"
}
wait_for() {
  local service=$1 url=$2 pid stamp actual
  read -r pid stamp < "$state/$service.pid"
  for ((attempt=0; attempt<100; attempt++)); do
    curl --noproxy '*' -fsS --max-time 1 "$url" >/dev/null 2>&1 && is_ours "$pid" "$stamp" && return 0
    actual=$(process_stamp "$pid") && [[ $actual == "$stamp" ]] || break
    sleep .1
  done
  printf 'SENTINEL %s failed to start. Check %s/%s.log.\n' "$service" "$state" "$service" >&2
  return 1
}
# Avoid mistaking a response from another local service for our own startup.
for port in "$api_port" "$ui_port"; do
  if curl --noproxy '*' -s --max-time 1 "http://127.0.0.1:$port/" >/dev/null 2>&1; then
    printf 'Local port %s is already serving HTTP.\n' "$port" >&2
    exit 1
  fi
done
start_service api "$python" -m sentinel_ids --database "${SENTINEL_DATABASE:-$root/sentinel.sqlite3}" --port "$api_port"
wait_for api "http://127.0.0.1:$api_port/api/health"
start_service ui "$node_bin" "$vite" "$root/frontend" --host 127.0.0.1 --port "$ui_port" --strictPort
wait_for ui "http://127.0.0.1:$ui_port/"
trap - EXIT INT TERM
printf 'Dashboard http://127.0.0.1:%s\nAPI docs http://127.0.0.1:%s/docs\n' "$ui_port" "$api_port"
