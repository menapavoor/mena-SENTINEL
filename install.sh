#!/usr/bin/env bash
set -euo pipefail

if ((EUID == 0)); then
  printf 'Run this installer as an ordinary user.\n' >&2
  exit 1
fi
if [[ $# -gt 1 || (${1:-} != "" && $1 != "--with-tests") ]]; then
  printf 'Usage: %s [--with-tests]\n' "$0" >&2
  exit 2
fi

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$root"
for tool in python3 node npm curl flock; do
  command -v "$tool" >/dev/null || { printf 'Missing prerequisite: %s\n' "$tool" >&2; exit 1; }
done
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || {
  printf 'Python 3.11 or newer is required.\n' >&2
  exit 1
}
node -e 'const [major, minor] = process.versions.node.split(".").map(Number); process.exit(major > 22 || major === 22 && minor >= 12 ? 0 : 1)' || {
  printf 'Node.js 22.12 or newer is required.\n' >&2
  exit 1
}

if [[ ! -x .venv/bin/python ]]; then
  python3 -m venv .venv
fi
requirements=requirements.txt
if [[ ${1:-} == "--with-tests" ]]; then
  requirements=requirements-test.txt
fi
.venv/bin/python -m pip install -r "$requirements"
npm --prefix frontend ci --no-fund --no-audit
printf 'SENTINEL installed. Start with ./start.sh\n'
