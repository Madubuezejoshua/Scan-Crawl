#!/usr/bin/env bash
set -euo pipefail

WITH_ACTIVE_TOOLS=0
VENV_DIR=".venv"

for arg in "$@"; do
    case "$arg" in
        --with-active-tools)
            WITH_ACTIVE_TOOLS=1
            ;;
        -h|--help)
            echo "Usage: ./install.sh [--with-active-tools]"
            echo ""
            echo "  --with-active-tools  Also install optional external active-check tools (nmap, sqlmap)."
            exit 0
            ;;
        *)
            echo "Unknown option: $arg" >&2
            echo "Run './install.sh --help' for usage." >&2
            exit 1
            ;;
    esac
done

echo "Installing Pentestee Authorized Website Security Scanner dependencies..."

if ! command -v python3 >/dev/null 2>&1; then
    echo "Error: python3 is required (Python 3.10 or newer)." >&2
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
    echo "Installing optional external active-check tools (nmap, sqlmap)..."
    if command -v apt-get >/dev/null 2>&1; then
        run_privileged apt-get update
        run_privileged apt-get install -y nmap sqlmap
    elif command -v dnf >/dev/null 2>&1; then
        run_privileged dnf install -y nmap sqlmap
    elif command -v pacman >/dev/null 2>&1; then
        run_privileged pacman -S --noconfirm nmap sqlmap
    elif command -v brew >/dev/null 2>&1; then
        brew install nmap sqlmap
    else
        echo "Warning: Could not detect package manager. Install nmap and sqlmap manually if needed for --active." >&2
    fi
else
    echo "Skipping optional external active-check tools (nmap, sqlmap). Pass --with-active-tools to install them."
fi

# Note: Dirb is deliberately NOT installed or used; the scanner runs a bounded, same-origin built-in path list.
# Use an isolated virtual environment to comply with PEP 668 on modern Debian/Ubuntu/Fedora systems.
if [ ! -d "$VENV_DIR" ]; then
    echo "Creating Python virtual environment in ${VENV_DIR}..."
    python3 -m venv "$VENV_DIR"
fi

echo "Installing Python packages into ${VENV_DIR}..."
"${VENV_DIR}/bin/python" -m pip install --upgrade pip
"${VENV_DIR}/bin/python" -m pip install -r requirements.txt

echo ""
echo "Installation complete!"
echo "Activate the environment: source ${VENV_DIR}/bin/activate"
echo "Run passive checks:       ${VENV_DIR}/bin/python start.py https://your-authorized-host.example --authorized"
echo "Run with active checks:   ${VENV_DIR}/bin/python start.py https://your-authorized-host.example --authorized --active"
