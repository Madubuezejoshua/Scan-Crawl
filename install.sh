#!/usr/bin/env bash
set -euo pipefail

echo "Installing Pentestee Authorized Website Security Scanner dependencies..."

# Install optional external active-check tools when available
if command -v apt-get &> /dev/null; then
    echo "Updating apt packages..."
    sudo apt-get update
    echo "Installing optional active tools (nmap, sqlmap) and python3-pip..."
    sudo apt-get install -y nmap sqlmap python3-pip
elif command -v pacman &> /dev/null; then
    sudo pacman -S --noconfirm nmap sqlmap python-pip
elif command -v brew &> /dev/null; then
    brew install nmap sqlmap
else
    echo "Warning: Could not detect package manager. Install nmap and sqlmap manually only if you need --active checks."
fi

# Note: Dirb is deliberately NOT installed or used; the scanner runs a bounded, same-origin built-in path list.
echo "Installing Python packages..."
pip3 install -r requirements.txt

echo "Installation complete!"
echo "Run passive checks: python3 start.py https://your-authorized-host.example --authorized"
echo "Run with active checks (authorized only): python3 start.py https://your-authorized-host.example --authorized --active"
