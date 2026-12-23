# GRC Audit Tool (Open Source)

A free, cross-platform (Linux / Windows / macOS) command-line utility that runs
a lightweight technical audit of the local machine with indicative CIS Controls v8.1 and NIST CSF 2.0 crosswalks, and produces a self-contained **HTML report** and a machine-readable **JSON report**.

- Local-first — no telemetry or report uploads. Package-update checks may contact configured OS update repositories; no audit report data is transmitted.
- Pure Python standard library — reads status from native OS tools already on
  the system (e.g. `ufw`/`firewalld`, `manage-bde`, `fdesetup`, `auditctl`,
  Windows Defender via PowerShell, etc.).
- Ships as a **single standalone executable per OS** — the person running the
  audit does not need Python installed.

## What it checks

| Category | Linux | Windows | macOS |
|---|---|---|---|
| Network Security | Firewall (ufw/firewalld), common TCP ports on IPv4 loopback | Windows Firewall, common TCP ports on IPv4 loopback | Application Firewall, common TCP ports on IPv4 loopback |
| Encryption | LUKS backing for the root filesystem (other volumes not assessed) | BitLocker on all enumerated fixed OS/data volumes | FileVault status |
| Endpoint Protection | — | Windows Defender | Gatekeeper, SIP |
| Logging & Auditing | auditd | — | — |
| Patch Management | apt/dnf/yum pending updates | Recent hotfix history | Pending software updates |
| Access Control | SSH root login, password aging, sudo/wheel members | Guest account, Administrators group, screen-lock | Guest account, screen-lock password |
| System Information | OS/host identification, privilege level of the audit run | (same) | (same) |

Each check returns one of: **PASS**, **WARN**, **FAIL** (scored), or **INFO** /
**MANUAL** (contextual — not scored, because they need human judgement or
could not be determined, e.g. due to missing permissions).

The report includes a heuristic technical check score (PASS divided by PASS + WARN + FAIL), a separate assessment-coverage percentage, status counts, framework crosswalk metadata, and full detail per control. The score is not a compliance percentage or certification.

## Running from source

If you have Python 3.10+ installed, run the tool directly without building:

```bash
python3 src/grc_audit.py
```

## Downloading a pre-built executable

Platform-specific executables are built by GitHub Actions. For permanent downloads,
use the **Releases** page and select the asset matching your operating system.
Release assets are produced when a version tag (for example, `v1.1.1`) is pushed. The macOS release asset is a Developer ID-signed and notarized ZIP; the release workflow deliberately fails if signing/notarization credentials are not configured. Releases include a `SHA256SUMS` manifest, and each built executable is smoke-tested before publication.

The earlier `GRCAuditTool` release entry currently has no binary assets; use a future versioned release with verified assets rather than that legacy entry.

For a development build, open the latest successful
[CI workflow run](https://github.com/ShashankD210/GRCAuditTool/actions/workflows/ci.yml)
and download the platform-specific artifact. CI artifacts are retained for 14 days.

## CIS Benchmark assessment scope

Windows 11 and Windows Server 2022 have separate benchmark mappings. The Windows Server 2022 assessment selects the Level 1 Member Server or Domain Controller profile based on the detected domain role; standalone servers are not assessed against the domain-joined benchmark. Current implemented coverage and limitations are documented in [CIS Windows Server 2022 Level 1](docs/CIS-WINDOWS-SERVER-2022-LEVEL1.md). This is partial recommendation coverage, not a CIS compliance claim.

## CIS Apple macOS Level 1 (partial implementation)

The macOS assessor currently targets CIS Apple macOS 26 Tahoe Benchmark v2.0.0 Level 1 and evaluates recommendations 1.1–1.5 for Apple software updates, 2.2.1 (firewall), 2.2.2 (stealth mode), 2.3.3.1 (Screen Sharing), 2.3.3.2 (File Sharing), 2.3.3.3 (Printer Sharing), 2.3.3.4 (Remote Login), 2.3.3.6 (Remote Apple Events), 2.3.3.7 (Internet Sharing), 2.3.3.10 (Bluetooth Sharing), and 2.6.5 (Gatekeeper), 2.11.1 (screen saver interval), and 2.11.2 (screen-lock password delay), 2.11.3 (custom login banner, manual text review), 2.11.4 (username/password login window), 2.11.5 (password hints disabled), and 2.12.1 (no account password hints), 2.3.1.1 (AirDrop), 2.3.1.2 (AirPlay Receiver), 2.3.2.1–2.3.2.2 (network time/time service), 2.6.6 (FileVault plus disable lock), and 2.10.3 (Wake for Network Access); recommendation 1.6 (update deferment) is represented as MANUAL pending effective MDM/DDM evidence. Other macOS releases and all remaining Level 1 recommendations require manual assessment.
See [CIS Apple macOS Level 1](docs/CIS-APPLE-MACOS-LEVEL1.md) for exact scope
and limitations. This is not a CIS compliance claim.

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

Requirements to build: Python 3.10+ on the build machine only (not needed to
*run* the resulting executable). A locally built macOS binary is unsigned; only the
release workflow signs and notarizes the public macOS ZIP.

## Safety and audit limitations

The tool is read-only: it inspects system state and writes reports, but does not enable
firewalls, start services, or otherwise change host configuration. Review findings
before making changes manually. Running with elevated privileges can improve the
coverage of some checks, but should be done only when appropriate.

The heuristic technical check score is a lightweight indicator, not a compliance percentage or certification. INFO and
MANUAL results are excluded from the score; WARN and FAIL results are included.
Some platform checks are best-effort and must be validated against your actual policy and benchmark version. The CIS Controls v8.1 and NIST CSF 2.0 references are indicative crosswalks only, not official certification mappings, a full CIS Benchmark mapping, or evidence of framework conformance. See [Framework Crosswalk Methodology](docs/FRAMEWORK-MAPPINGS.md) for the control-by-control rationale and evidence limitations. Reports label crosswalks as conditional, partial, indicative, or unmapped where appropriate; review the evidence limitation and select the correct asset profile before relying on a reference. Exact CIS Benchmark references require a selected operating-system benchmark, version, profile, and verified test procedure.

The common-port check probes IPv4 loopback only; it is not a full listener inventory or network scan and does not verify services bound only to other interfaces or IPv6.

Generated HTML/JSON reports can contain hostnames and system configuration details.
Keep them out of public repositories and share them only with authorized recipients.

See the [Release Readiness Checklist](docs/RELEASE-CHECKLIST.md) before creating a version tag.

## Tests and continuous integration

Run the unit tests with:

```bash
python -m unittest discover -s tests -v
```

GitHub Actions runs the test suite on Linux, Windows, and macOS with Python 3.10 and
3.13, and builds a platform-specific executable for each operating system. Release builds
run the same test matrix first. macOS release publication additionally requires the
following repository Actions secrets: `MACOS_DEVELOPER_ID_CERTIFICATE_P12_BASE64`,
`MACOS_DEVELOPER_ID_CERTIFICATE_PASSWORD`, `MACOS_DEVELOPER_ID_APPLICATION`,
`MACOS_KEYCHAIN_PASSWORD`, `MACOS_NOTARY_APPLE_ID`, `MACOS_NOTARY_APP_PASSWORD`, and
`MACOS_NOTARY_TEAM_ID`. These secrets must belong to the project owner and must never
be committed to the repository. CI artifacts are available for 14 days.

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
