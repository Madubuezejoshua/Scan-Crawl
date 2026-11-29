#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${SCRIPT_DIR}/.venv"
REQ_FILE="${SCRIPT_DIR}/requirements.txt"
WITH_ACTIVE_TOOLS=0

# Delegate automatically if invoked inside Android Termux.
if [ -n "${TERMUX_VERSION:-}" ] || [[ "${PREFIX:-}" == /data/data/com.termux* ]]; then
    exec bash "${SCRIPT_DIR}/install-termux.sh" "$@"
fi

for arg in "$@"; do
    case "$arg" in
        --with-active-tools)
            WITH_ACTIVE_TOOLS=1
            ;;
        -h|--help)
            echo "Usage: ./install.sh [--with-active-tools]"
            echo ""
            echo "Creates an isolated Python virtual environment (.venv) and installs"
            echo "core SCAN CRAWL dependencies (PEP 668 compliant on Ubuntu and Kali)."
            echo ""
            echo "Options:"
            echo "  --with-active-tools  Also install optional external active-check tools (nmap, sqlmap)."
            echo "  -h, --help           Show this help message."
            exit 0
            ;;
        *)
            echo "Unknown option: $arg" >&2
            echo "Run './install.sh --help' for usage." >&2
            exit 1
            ;;
    esac
done

DISTRO_ID="linux"
DISTRO_NAME="Linux"
if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    DISTRO_ID="${ID:-linux}"
    DISTRO_NAME="${PRETTY_NAME:-Linux}"
fi

echo "SCAN CRAWL — Installer (${DISTRO_NAME})"
echo "Project directory: ${SCRIPT_DIR}"

if ! command -v python3 >/dev/null 2>&1; then
    echo "Error: python3 is required (Python 3.10 or newer)." >&2
    if command -v apt-get >/dev/null 2>&1; then
        echo "Install on Ubuntu/Kali/Debian: sudo apt-get update && sudo apt-get install -y python3 python3-venv python3-pip" >&2
    fi
    exit 1
fi

python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' || {
    echo "Error: Python 3.10 or newer is required (found $(python3 --version 2>&1))." >&2
    exit 1
}

run_privileged() {
    if [ "${EUID:-$(id -u)}" -eq 0 ]; then
        "$@"
    elif command -v sudo >/dev/null 2>&1; then
        sudo "$@"
    else
        echo "Warning: Root privileges or sudo are required to run: $*" >&2
        return 1
    fi
}

if [ "$WITH_ACTIVE_TOOLS" -eq 1 ]; then
    MISSING_TOOLS=()
    for tool in nmap sqlmap; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            MISSING_TOOLS+=("$tool")
        fi
    done

    if [ "${#MISSING_TOOLS[@]}" -eq 0 ]; then
        echo "Optional active-check tools already installed: nmap, sqlmap."
    else
        echo "Installing missing optional active-check tool(s): ${MISSING_TOOLS[*]}..."
        if command -v apt-get >/dev/null 2>&1; then
            run_privileged apt-get update
            run_privileged apt-get install -y "${MISSING_TOOLS[@]}"
        elif command -v dnf >/dev/null 2>&1; then
            run_privileged dnf install -y "${MISSING_TOOLS[@]}"
        elif command -v pacman >/dev/null 2>&1; then
            run_privileged pacman -S --noconfirm "${MISSING_TOOLS[@]}"
        elif command -v brew >/dev/null 2>&1; then
            brew install "${MISSING_TOOLS[@]}"
        else
            echo "Warning: Could not detect package manager. Install ${MISSING_TOOLS[*]} manually if needed for --active." >&2
        fi
    fi
else
    echo "Skipping optional external active-check tool installation (pass --with-active-tools to install nmap/sqlmap)."
fi

# Note: Dirb is deliberately NOT installed or used; --active runs a bounded same-origin built-in path list.
# Always use an isolated virtual environment to comply with PEP 668 on Ubuntu 24.04+ and Kali Linux.
if [ ! -x "${VENV_DIR}/bin/python" ] || ! "${VENV_DIR}/bin/python" -m pip --version >/dev/null 2>&1; then
    rm -rf "$VENV_DIR"
    echo "Creating isolated Python virtual environment in ${VENV_DIR}..."
    if ! python3 -m venv "$VENV_DIR"; then
        rm -rf "$VENV_DIR"
        echo "Error: Failed to create virtual environment with 'python3 -m venv'." >&2
        if command -v apt-get >/dev/null 2>&1; then
            echo "On Ubuntu/Kali/Debian, install venv support first:" >&2
            echo "  sudo apt-get update && sudo apt-get install -y python3-venv" >&2
        fi
        exit 1
    fi
fi

echo "Installing core Python packages from requirements.txt into ${VENV_DIR}..."
"${VENV_DIR}/bin/python" -m pip install --disable-pip-version-check --upgrade pip || echo "Warning: Could not upgrade pip; continuing with installed pip version."
"${VENV_DIR}/bin/python" -m pip install --disable-pip-version-check -r "$REQ_FILE"

echo ""
echo "Optional external tool status (only needed for --active):"
for tool in nmap sqlmap; do
    if command -v "$tool" >/dev/null 2>&1; then
        echo "  - ${tool}: available ($(command -v "$tool"))"
    else
        echo "  - ${tool}: not installed (core passive checks work without it; nmap falls back to Python sockets)"
    fi
done

echo ""
echo "Installation complete! (${DISTRO_ID})"
echo "Check environment:  ./scan-crawl.sh --check-env"
echo "Run passive scan:   ./scan-crawl.sh https://your-authorized-host.example --authorized"
echo "Run active scan:    ./scan-crawl.sh https://your-authorized-host.example --authorized --active"
