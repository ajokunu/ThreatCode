#!/usr/bin/env bash
# Delete everything of one run by name and tag, without local state, then list what remains.
# Usage and options: panic-teardown.sh --help. Read RUNBOOK.md first.
set -euo pipefail
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_run.sh" panic-teardown "$@"
