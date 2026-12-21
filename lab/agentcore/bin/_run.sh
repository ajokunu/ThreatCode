#!/usr/bin/env bash
# Start one command of the lab with a Python that is new enough.
# Not meant to be called directly: the scripts beside this one, and the ones
# in proofs/, call it with a fixed command name and their own arguments.
#
# Python runs isolated (-I): no PYTHONPATH, no user site-packages. The lab
# scripts read no environment variable for their settings; everything is on
# the command line.
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "REFUSED: use the scripts in bin/ and proofs/; see RUNBOOK.md" >&2
  exit 2
fi

kit="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

python=""
for candidate in python3.13 python3.12 python3.11 python3.10 python3; do
  if command -v "$candidate" >/dev/null 2>&1; then
    python="$candidate"
    break
  fi
done
if [ -z "$python" ]; then
  echo "REFUSED: the lab scripts need Python 3.10 or newer on PATH" >&2
  exit 2
fi

exec "$python" -I "$kit/labctl.py" "$@"
