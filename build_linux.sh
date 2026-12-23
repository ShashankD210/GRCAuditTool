#!/usr/bin/env bash
# Build script for the GRC Audit Tool Linux executable.
set -euo pipefail

echo "=== GRC Audit Tool - Linux build ==="

if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: python3 not found. Install it with your package manager."
    exit 1
fi

echo "Creating isolated build environment..."
python3 -m venv .venv-build
.venv-build/bin/python -m pip install --upgrade pip
.venv-build/bin/python -m pip install pyinstaller

echo "Building grc-audit-linux ..."
.venv-build/bin/python -m PyInstaller --clean --onefile --name grc-audit-linux \
    --distpath dist/linux --workpath build/linux --specpath build \
    src/grc_audit.py

chmod +x dist/linux/grc-audit-linux

echo
echo "Build complete. Find the executable at dist/linux/grc-audit-linux"
echo "Run it with: ./dist/linux/grc-audit-linux"
