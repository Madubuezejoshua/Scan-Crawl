#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${SCRIPT_DIR}/.venv"
REQ_FILE="${SCRIPT_DIR}/requirements.txt"
WITH_NMAP=0
WITH_BANNER_TOOLS=0

for arg in "$@"; do
    case "$arg" in
        --with-nmap|--with-active-tools)
            WITH_NMAP=1
            ;;
        --with-banner-tools)
            WITH_BANNER_TOOLS=1
            ;;
        -h|--help)
            echo "Usage: bash install-termux.sh [--with-nmap] [--with-banner-tools]"
            echo ""
            echo "Installs SCAN CRAWL on Android Termux using pure-Python dependencies"
            echo "inside an isolated virtual environment (.venv). No root or sudo required."
            echo ""
            echo "Options:"
            echo "  --with-nmap, --with-active-tools  Install optional Termux nmap package via pkg."
            echo "  --with-banner-tools               Install optional banner utilities (toilet, figlet, lolcat)."
            echo "  -h, --help                        Show this help message."
            exit 0
            ;;
        *)
            echo "Unknown option: $arg" >&2
            echo "Run 'bash install-termux.sh --help' for usage." >&2
            exit 1
            ;;
    esac
done

IS_TERMUX=0
if [ -n "${TERMUX_VERSION:-}" ] || [[ "${PREFIX:-}" == /data/data/com.termux* ]]; then
    IS_TERMUX=1
fi

echo "SCAN CRAWL — Android Termux Installer"
echo "Project directory: ${SCRIPT_DIR}"

if [ "$IS_TERMUX" -eq 0 ]; then
    echo "Note: Termux environment variables (TERMUX_VERSION / PREFIX) were not detected."
    echo "Continuing with user-space Python venv installation (no sudo)."
fi

PYTHON_BIN=""
if command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN="python3"
elif command -v python >/dev/null 2>&1; then
    PYTHON_BIN="python"
elif [ "$IS_TERMUX" -eq 1 ] && command -v pkg >/dev/null 2>&1; then
    echo "Installing Python via Termux pkg..."
    pkg update -y
    pkg install -y python
    if command -v python3 >/dev/null 2>&1; then
        PYTHON_BIN="python3"
    elif command -v python >/dev/null 2>&1; then
        PYTHON_BIN="python"
    fi
fi

if [ -z "$PYTHON_BIN" ]; then
    echo "Error: Python 3.10+ is required. On Termux run: pkg update && pkg install python" >&2
    exit 1
fi

"$PYTHON_BIN" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' || {
    echo "Error: Python 3.10 or newer is required (found $("$PYTHON_BIN" --version 2>&1))." >&2
    exit 1
}

if [ "$WITH_NMAP" -eq 1 ]; then
    if command -v nmap >/dev/null 2>&1; then
        echo "Optional tool nmap is already installed ($(command -v nmap))."
    elif command -v pkg >/dev/null 2>&1; then
        echo "Installing optional Termux package: nmap..."
        pkg install -y nmap
    else
        echo "Warning: Termux 'pkg' command not found; skipping nmap. Built-in Python socket fallback works without nmap." >&2
    fi
    echo "Note: sqlmap is not packaged in default Termux pkg repositories; core passive checks and --active socket/path checks work natively without sqlmap."
else
    echo "Skipping optional nmap installation (pass --with-nmap if needed for --active)."
fi

if [ "$WITH_BANNER_TOOLS" -eq 1 ]; then
    if command -v pkg >/dev/null 2>&1; then
        echo "Installing optional banner utilities (toilet, figlet)..."
        pkg install -y toilet figlet || echo "Warning: Could not install toilet/figlet via pkg; built-in Python ASCII banner fallback will be used." >&2
        if ! command -v lolcat >/dev/null 2>&1; then
            pkg install -y lolcat 2>/dev/null || echo "Note: lolcat is optional; install via Termux pkg/gem/pip if desired, or use the built-in Python gradient banner."
        fi
    else
        echo "Warning: Termux 'pkg' command not found; skipping optional banner utilities. Built-in Python ASCII banner works automatically." >&2
    fi
fi

if [ "$IS_TERMUX" -eq 1 ] && command -v pkg >/dev/null 2>&1; then
    echo "Installing prebuilt Termux cryptography package (avoids Rust/maturin source builds)..."
    pkg install -y python-cryptography || echo "Note: python-cryptography pkg unavailable; CredentialVault will use pure-Python CTR-HMAC-SHA256 fallback if needed."
    if [ -z "${ANDROID_API_LEVEL:-}" ] && command -v getprop >/dev/null 2>&1; then
        ANDROID_API_LEVEL="$(getprop ro.build.version.sdk 2>/dev/null || true)"
        export ANDROID_API_LEVEL
    fi
fi

VENV_FLAGS=()
if [ "$IS_TERMUX" -eq 1 ]; then
    VENV_FLAGS+=(--system-site-packages)
fi

if [ ! -x "${VENV_DIR}/bin/python" ] || ! "${VENV_DIR}/bin/python" -m pip --version >/dev/null 2>&1; then
    rm -rf "$VENV_DIR"
    echo "Creating isolated Python virtual environment in ${VENV_DIR}..."
    if ! "$PYTHON_BIN" -m venv "${VENV_FLAGS[@]}" "$VENV_DIR"; then
        rm -rf "$VENV_DIR"
        echo "Error: Failed to create virtual environment in ${VENV_DIR}." >&2
        exit 1
    fi
fi

echo "Installing core pure-Python packages (requests, beautifulsoup4) into ${VENV_DIR}..."
"${VENV_DIR}/bin/python" -m pip install --disable-pip-version-check --upgrade pip || echo "Warning: Could not upgrade pip; continuing with installed pip version."
"${VENV_DIR}/bin/python" -m pip install --disable-pip-version-check "requests>=2.32.2" "beautifulsoup4>=4.12.0"

echo "Checking optional native crypto wheels (argon2-cffi, cryptography)..."
if [ "$IS_TERMUX" -eq 1 ]; then
    "${VENV_DIR}/bin/python" -m pip install --disable-pip-version-check --only-binary :all: "argon2-cffi>=23.1.0" "cryptography>=42.0.0" 2>/dev/null || \
        echo "Note: Using Termux prebuilt cryptography (if installed) and built-in pure-Python RFC 9106 Argon2id / CTR-HMAC-SHA256 fallbacks."
else
    "${VENV_DIR}/bin/python" -m pip install --disable-pip-version-check -r "$REQ_FILE"
fi

echo ""
echo "Termux installation complete!"
echo "Launch interactive: ./scan-crawl.sh"
echo "Check environment:  ./scan-crawl.sh --check-env"
echo "Direct CLI scan:    ./scan-crawl.sh https://your-authorized-host.example --authorized"
echo ""
echo "Note: Core scans do not require root, Nmap, SQLMap, toilet, figlet, or lolcat."
echo "      Optional Termux banner extras: bash install-termux.sh --with-banner-tools"
