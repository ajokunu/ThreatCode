#!/usr/bin/env bash
# Delete the CloudFormation lab of one run, then list what remains.
# Usage and options: teardown-cloudformation.sh --help. Read RUNBOOK.md first.
set -euo pipefail
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_run.sh" teardown-cloudformation "$@"
