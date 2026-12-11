#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
exec python3 run.py --host "${PYEXEC2_HOST:-0.0.0.0}" --port "${PYEXEC2_PORT:-61324}"
