#!/usr/bin/env bash
# Build script for the GRC Audit Tool Linux executable.
set -euo pipefail

echo "=== GRC Audit Tool - Linux build ==="

if ! command -v python3 &>/dev/null; then
    echo "ERROR: python3 not found. Install it with your package manager (apt/dnf/pacman)."
    exit 1
fi

echo "Installing PyInstaller..."
python3 -m pip install --upgrade pip --break-system-packages >/dev/null 2>&1 || python3 -m pip install --upgrade pip
python3 -m pip install pyinstaller --break-system-packages 2>/dev/null || python3 -m pip install pyinstaller

echo "Building grc-audit-linux ..."
python3 -m PyInstaller --onefile --name grc-audit-linux \
    --distpath dist/linux --workpath build/linux --specpath build \
    src/grc_audit.py

chmod +x dist/linux/grc-audit-linux

echo
echo "Build complete. Find the executable at dist/linux/grc-audit-linux"
echo "Run it with: ./dist/linux/grc-audit-linux"
