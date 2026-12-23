@echo off
REM Build script for the GRC Audit Tool Windows executable.
REM Run this ON A WINDOWS MACHINE (PyInstaller cannot cross-compile).
setlocal

echo === GRC Audit Tool - Windows build ===

python --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Python was not found on PATH. Install Python 3.10+ from https://python.org and re-run.
    exit /b 1
)

echo Creating isolated build environment...
python -m venv .venv-build
if errorlevel 1 (
    echo ERROR: Could not create the virtual environment.
    exit /b 1
)

.venv-build\Scripts\python.exe -m pip install --upgrade pip
if errorlevel 1 exit /b 1
.venv-build\Scripts\python.exe -m pip install pyinstaller
if errorlevel 1 exit /b 1

echo Building grc-audit-windows.exe ...
.venv-build\Scripts\python.exe -m PyInstaller --clean --onefile --console --name grc-audit-windows ^
    --distpath dist\windows --workpath build\windows --specpath build ^
    src\grc_audit.py
if errorlevel 1 exit /b 1

echo.
echo Build complete. Find the executable at dist\windows\grc-audit-windows.exe
echo Run it from a terminal or by double-clicking it.
