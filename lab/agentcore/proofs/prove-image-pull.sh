#!/usr/bin/env bash
# Proof driver for the image-pull path. Prompts a proof agent; writes a scrubbed transcript.
# Usage and options: prove-image-pull.sh --help. Read RUNBOOK.md first.
set -euo pipefail
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../bin/_run.sh" prove-image-pull "$@"
