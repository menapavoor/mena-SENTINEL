# Sourced by the Linux service scripts.
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
state="$root/.sentinel-run"
mkdir -p "$state"
exec 9>"$state/lock"
flock 9

process_stamp() {
  local stat
  IFS= read -r stat 2>/dev/null < "/proc/$1/stat" || return 1
  set -- ${stat##*) }
  [[ $1 != Z ]] || return 1
  printf '%s\n' "${20}"
}

is_ours() {
  local pid=$1 stamp=$2 actual
  [[ $pid =~ ^[1-9][0-9]*$ && $stamp =~ ^[1-9][0-9]*$ ]] || return 1
  actual=$(process_stamp "$pid") && [[ $actual == "$stamp" ]] || return 1
  grep -zFxq "SENTINEL_INSTANCE=$state" "/proc/$pid/environ" 2>/dev/null
}

stop_service() {
  local service=$1 pid stamp
  if read -r pid stamp 2>/dev/null < "$state/$service.pid" && is_ours "$pid" "$stamp"; then
    kill -TERM "$pid"
    for ((attempt=0; attempt<60; attempt++)); do
      is_ours "$pid" "$stamp" || break
      sleep .1
    done
    if is_ours "$pid" "$stamp"; then
      printf 'SENTINEL %s did not stop. Check %s/%s.log.\n' "$service" "$state" "$service" >&2
      return 1
    fi
  fi
  rm -f "$state/$service.pid"
}
