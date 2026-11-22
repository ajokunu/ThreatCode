#!/usr/bin/env bash
# Proof driver for the interpreter-session path. Prompts a proof agent; writes a scrubbed transcript.
# Usage and options: prove-interpreter-session.sh --help. Read RUNBOOK.md first.
set -euo pipefail
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../bin/_run.sh" prove-interpreter-session "$@"
