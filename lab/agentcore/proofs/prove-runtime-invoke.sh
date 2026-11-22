#!/usr/bin/env bash
# Proof driver for the runtime-invoke path. Prompts a proof agent; writes a scrubbed transcript.
# Usage and options: prove-runtime-invoke.sh --help. Read RUNBOOK.md first.
set -euo pipefail
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../bin/_run.sh" prove-runtime-invoke "$@"
