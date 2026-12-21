#!/usr/bin/env bash
# List every run this machine has a record of that is not recorded as torn down. Asks AWS nothing.
# Usage and options: overdue.sh --help. Read RUNBOOK.md first.
set -euo pipefail
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_run.sh" overdue "$@"
