#!/usr/bin/env bash
# Build script for the GRC Audit Tool macOS executable.
# Run this ON A MAC (PyInstaller cannot cross-compile).
#
# Requirements: Python 3.9+ (via python.org installer or `brew install python`)
set -euo pipefail

echo "=== GRC Audit Tool - macOS build ==="

if ! command -v python3 &>/dev/null; then
    echo "ERROR: python3 not found. Install it with 'brew install python' or from https://python.org"
    exit 1
fi

echo "Installing PyInstaller..."
python3 -m pip install --upgrade pip >/dev/null
python3 -m pip install pyinstaller

echo "Building grc-audit-macos ..."
python3 -m PyInstaller --onefile --name grc-audit-macos \
    --distpath dist/macos --workpath build/macos --specpath build \
    src/grc_audit.py

chmod +x dist/macos/grc-audit-macos

echo
echo "Build complete. Find the executable at dist/macos/grc-audit-macos"
echo "Run it with: ./dist/macos/grc-audit-macos"
echo "Note: macOS Gatekeeper may block the first run since the binary is unsigned."
echo "If blocked, right-click the file -> Open, or run:"
echo "  xattr -d com.apple.quarantine dist/macos/grc-audit-macos"
