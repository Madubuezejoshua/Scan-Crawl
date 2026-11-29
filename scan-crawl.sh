#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VENV_PY="${SCRIPT_DIR}/.venv/bin/python"
START_PY="${SCRIPT_DIR}/start.py"

if [ -x "$VENV_PY" ]; then
    exec "$VENV_PY" "$START_PY" "$@"
fi

if command -v python3 >/dev/null 2>&1; then
    exec python3 "$START_PY" "$@"
fi

if command -v python >/dev/null 2>&1; then
    exec python "$START_PY" "$@"
fi

echo "Error: Python 3.10+ was not found." >&2
if [ -n "${TERMUX_VERSION:-}" ] || [[ "${PREFIX:-}" == /data/data/com.termux* ]]; then
    echo "Run 'bash install-termux.sh' first." >&2
else
    echo "Run './install.sh' first." >&2
fi
exit 1
