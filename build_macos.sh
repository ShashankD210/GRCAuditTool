#!/usr/bin/env bash
# Build script for the GRC Audit Tool macOS executable.
# Run this ON A MAC (PyInstaller cannot cross-compile).
set -euo pipefail

echo "=== GRC Audit Tool - macOS build ==="

if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: python3 not found. Install it with 'brew install python' or from python.org."
    exit 1
fi

echo "Creating isolated build environment..."
python3 -m venv .venv-build
.venv-build/bin/python -m pip install --upgrade pip
.venv-build/bin/python -m pip install pyinstaller

echo "Building grc-audit-macos ..."
.venv-build/bin/python -m PyInstaller --clean --onefile --name grc-audit-macos \
    --distpath dist/macos --workpath build/macos --specpath build \
    src/grc_audit.py

chmod +x dist/macos/grc-audit-macos

echo
echo "Build complete. Find the executable at dist/macos/grc-audit-macos"
echo "Run it with: ./dist/macos/grc-audit-macos"
echo "Note: macOS Gatekeeper may block the first run since the binary is unsigned."
echo "For distribution outside your own machine, sign and notarize the application."
