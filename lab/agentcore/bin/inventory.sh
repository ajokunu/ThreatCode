#!/usr/bin/env bash
# List every lab resource of one run. Read-only. Exit 0 only if nothing remains.
# Usage and options: inventory.sh --help. Read RUNBOOK.md first.
set -euo pipefail
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_run.sh" inventory "$@"
