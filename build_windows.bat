@echo off
REM Build script for the GRC Audit Tool Windows executable.
REM Run this ON A WINDOWS MACHINE (PyInstaller cannot cross-compile).
REM
REM Requirements: Python 3.9+ installed and on PATH (https://python.org)
REM
setlocal

echo === GRC Audit Tool - Windows build ===

python --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Python was not found on PATH. Install Python 3.9+ from https://python.org and re-run.
    exit /b 1
)

echo Installing PyInstaller...
python -m pip install --upgrade pip >nul
python -m pip install pyinstaller

echo Building grc-audit-windows.exe ...
python -m PyInstaller --onefile --console --name grc-audit-windows ^
    --distpath dist\windows --workpath build\windows --specpath build ^
    src\grc_audit.py

echo.
echo Build complete. Find the executable at dist\windows\grc-audit-windows.exe
echo Run it by double-clicking, or from a terminal: dist\windows\grc-audit-windows.exe
pause
