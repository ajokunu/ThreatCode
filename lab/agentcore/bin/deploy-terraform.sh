#!/usr/bin/env bash
# Deploy one lab stack (vulnerable or fixed) with Terraform. Creates billable resources.
# Usage and options: deploy-terraform.sh --help. Read RUNBOOK.md first.
set -euo pipefail
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_run.sh" deploy-terraform "$@"
