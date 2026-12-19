#!/usr/bin/env bash
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/scripts/processes.sh"
result=0
stop_service ui || result=1
stop_service api || result=1
if ((result == 0)); then
  printf 'SENTINEL services stopped.\n'
fi
exit "$result"
