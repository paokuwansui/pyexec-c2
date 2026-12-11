#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
exec python3 clients/web_backend.py --config config/web.json --host "${PYEXEC2_WEB_HOST:-127.0.0.1}" --port "${PYEXEC2_WEB_PORT:-61323}"
