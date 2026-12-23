# GRC Audit Tool (Open Source)

A free, cross-platform (Linux / Windows / macOS) command-line utility that runs
a lightweight, CIS-Benchmark-aligned technical audit of the local machine and
produces a self-contained **HTML report** and a machine-readable **JSON report**.

- 100% local — no network calls, no telemetry, nothing leaves the machine.
- Pure Python standard library — reads status from native OS tools already on
  the system (e.g. `ufw`/`firewalld`, `manage-bde`, `fdesetup`, `auditctl`,
  Windows Defender via PowerShell, etc.).
- Ships as a **single standalone executable per OS** — the person running the
  audit does not need Python installed.

## What it checks

| Category | Linux | Windows | macOS |
|---|---|---|---|
| Network Security | Firewall (ufw/firewalld), open ports | Windows Firewall, open ports | Application Firewall, open ports |
| Encryption | LUKS disk encryption | BitLocker | FileVault |
| Endpoint Protection | — | Windows Defender | Gatekeeper, SIP |
| Logging & Auditing | auditd | — | — |
| Patch Management | apt/dnf/yum pending updates | Recent hotfix history | Pending software updates |
| Access Control | SSH root login, password aging, sudo/wheel members | Guest account, Administrators group, screen-lock | Guest account, screen-lock password |
| System Information | OS/host identification, privilege level of the audit run | (same) | (same) |

Each check returns one of: **PASS**, **WARN**, **FAIL** (scored), or **INFO** /
**MANUAL** (contextual — not scored, because they need human judgement or
could not be determined, e.g. due to missing permissions).

The HTML report includes an overall compliance score (% of scored checks that
PASS) plus full detail per control, organized by category.

## Running from source

If you have Python 3.9+ installed, run the tool directly without building:

```bash
python3 src/grc_audit.py
```

## Running the pre-built executable

After building (see below) or if you have a pre-built binary, the
executables are located in `dist/<os>/`:

- **Linux:** `./dist/linux/grc-audit-linux`
- **macOS:** `./dist/macos/grc-audit-macos`
- **Windows:** `dist\windows\grc-audit-windows.exe`

Run from the project root:

```bash
# Linux
chmod +x dist/linux/grc-audit-linux
./dist/linux/grc-audit-linux

# macOS
chmod +x dist/macos/grc-audit-macos
./dist/macos/grc-audit-macos
```

```bat
:: Windows
dist\windows\grc-audit-windows.exe
```

Alternatively, `cd` into the OS folder and run the binary directly:

```bash
cd dist/linux   # or dist/macos
chmod +x grc-audit-linux   # Linux/macOS only
./grc-audit-linux           # or ./grc-audit-macos
```

```bat
cd dist\windows
grc-audit-windows.exe
```

Reports are written to the **current working directory** by default. Use
`--out PATH` to choose a different output folder, or `--json-only` to skip
the HTML report:

```bash
python3 src/grc_audit.py --out /tmp/reports --json-only
./dist/linux/grc-audit-linux --out ./reports
```

Some checks (disk encryption, BitLocker, auditd, etc.) return more complete
results when run with elevated privileges (`sudo` on Linux/macOS, "Run as
Administrator" on Windows). The tool works fine without elevation — those
specific checks will simply report `MANUAL` and ask you to verify by hand.

### macOS Gatekeeper note
Because this executable isn't signed with an Apple Developer certificate,
first launch may be blocked. Right-click the file → **Open**, or run:
```bash
xattr -d com.apple.quarantine dist/macos/grc-audit-macos
```

## Building the executable yourself

PyInstaller cannot cross-compile — **you must build on the target OS**. Three
build scripts are provided, each installing PyInstaller and producing a
single-file executable in `dist/<os>/`:

```bash
# On Linux
./build_linux.sh

# On macOS
./build_macos.sh
```

```bat
:: On Windows (double-click, or run from cmd/PowerShell)
build_windows.bat
```

Requirements to build: Python 3.9+ on the build machine only (not needed to
*run* the resulting executable).

## Safety and audit limitations

The tool is read-only: it inspects system state and writes reports, but does not enable
firewalls, start services, or otherwise change host configuration. Review findings
before making changes manually. Running with elevated privileges can improve the
coverage of some checks, but should be done only when appropriate.

The compliance percentage is a lightweight indicator, not a certification. INFO and
MANUAL results are excluded from the score; WARN and FAIL results are included.
Some platform checks are best-effort and must be validated against your actual policy
and benchmark version.

Generated HTML/JSON reports can contain hostnames and system configuration details.
Keep them out of public repositories and share them only with authorized recipients.

## Tests and continuous integration

Run the unit tests with:

```bash
python -m unittest discover -s tests -v
```

GitHub Actions runs the test suite on Linux, Windows, and macOS with Python 3.9 and
3.13, and builds a platform-specific executable for each operating system. Build
artifacts are available from the corresponding workflow run for 14 days.

## Source

The full source is in `src/grc_audit.py` — a single, readable file with no
third-party dependencies. Feel free to extend the `LINUX_CHECKS`,
`WINDOWS_CHECKS`, and `MACOS_CHECKS` lists with additional controls specific
to your compliance framework (e.g. CIS, NIST 800-53, ISO 27001 Annex A).

## Disclaimer

This tool provides a lightweight technical indicator, not a certified audit.
It is intended to support — not replace — a full compliance assessment
against your chosen framework, ideally performed or reviewed by a qualified
auditor.
