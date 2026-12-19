#!/usr/bin/env bash
set -euo pipefail
if [[ $# != 3 || ! $1 =~ ^[a-zA-Z0-9_.:-]{1,15}$ || ! $2 =~ ^(0|[1-9][0-9]{0,9})$ ]]; then
  printf 'Usage: %s INTERFACE NUMERIC_UID OUTPUT\n' "$0" >&2
  exit 2
fi
source_dir=$(cd -- "$(dirname -- "$0")" && pwd)
cc -std=c11 -O2 -Wall -Wextra -Werror -fstack-protector-strong -fPIE -pie \
  -Wl,-z,relro,-z,now "-DLAB_INTERFACE=\"$1\"" "-DLAB_UID=$2" \
  "$source_dir/sentinel-capture.c" -o "$3"
