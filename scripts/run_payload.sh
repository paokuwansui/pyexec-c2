#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
exec python3 -m server_core.payload_server --host "${PYEXEC2_PAYLOAD_HOST:-0.0.0.0}" --port "${PYEXEC2_PAYLOAD_PORT:-61325}" --runtime-dir "${PYEXEC2_RUNTIME_DIR:-runtime}"
