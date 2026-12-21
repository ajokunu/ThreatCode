#!/usr/bin/env bash
# Record scrubbed read-only API answers about the deployed lab. Read-only.
# Usage and options: record-collector.sh --help. Read RUNBOOK.md first.
set -euo pipefail
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_run.sh" record-collector "$@"
