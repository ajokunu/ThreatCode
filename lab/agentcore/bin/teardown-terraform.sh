#!/usr/bin/env bash
# Destroy the Terraform lab of one run, then list what remains.
# Usage and options: teardown-terraform.sh --help. Read RUNBOOK.md first.
set -euo pipefail
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_run.sh" teardown-terraform "$@"
