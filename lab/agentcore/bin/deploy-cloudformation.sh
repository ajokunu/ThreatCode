#!/usr/bin/env bash
# Deploy one lab stack (vulnerable or fixed) with CloudFormation. Creates billable resources.
# Usage and options: deploy-cloudformation.sh --help. Read RUNBOOK.md first.
set -euo pipefail
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_run.sh" deploy-cloudformation "$@"
