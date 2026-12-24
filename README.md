# GRC Audit Tool

A free, local-first, cross-platform technical audit utility for **Linux, Windows, and macOS**. It collects read-only evidence from the host, evaluates supported security checks, and generates self-contained HTML and machine-readable JSON reports.

The project provides indicative crosswalks to CIS Controls v8.1 and NIST Cybersecurity Framework (CSF) 2.0, plus explicitly scoped CIS Benchmark assessment coverage on supported platforms. These mappings are guidance for review—not a certification or a claim of complete framework compliance.

## Highlights

- **Cross-platform:** Linux, Windows, and macOS.
- **Local-first:** no telemetry and no report uploads. Selected package-update checks may contact the operating system's configured update repositories.
- **Read-only assessment:** checks inspect host state; they do not enable firewalls, change policies, or remediate findings.
- **Two report formats:** self-contained HTML and machine-readable JSON; JSON-only mode is available.
- **No third-party runtime dependencies:** the source uses Python's standard library and native operating-system utilities.
- **Standalone builds:** GitHub Actions builds a platform-specific executable, so end users do not need Python installed.

## What it checks

The exact checks depend on the operating system and the evidence available to the process.

| Area | Linux | Windows | macOS |
|---|---|---|---|
| Network security | UFW/firewalld status; common TCP ports on IPv4 loopback | Windows Firewall; common TCP ports on IPv4 loopback | Application Firewall; common TCP ports on IPv4 loopback |
| Encryption | LUKS backing for the root filesystem | BitLocker on enumerated fixed OS/data volumes | FileVault status |
| Endpoint protection | — | Windows Defender | Gatekeeper and System Integrity Protection (SIP) |
| Logging and auditing | auditd | — | — |
| Patch management | Pending updates via supported package managers (apt/dnf/yum) | Pending updates via Windows Update Agent | Pending software updates |
| Access control | SSH root-login policy, password aging, sudo/wheel membership | Guest account, Administrators group, screen-lock settings | Guest account and screen-lock password |
| System information | OS/host identification and audit privilege context | OS/host identification and audit privilege context | OS/host identification and audit privilege context |

A check can return:

- **PASS** — the observed state meets the check's criterion.
- **WARN** or **FAIL** — a scored finding requiring review.
- **INFO** — contextual information, not included in the score.
- **MANUAL** — evidence is unavailable or human validation is required; not included in the score.

The report's heuristic technical check score is:

`PASS / (PASS + WARN + FAIL)`

INFO and MANUAL results are excluded. Assessment coverage is reported separately. Neither figure is a compliance percentage, certification, or substitute for a scoped audit.

## Requirements

- **Running from source:** Python 3.10 or newer.
- **Building an executable:** Python 3.10 or newer on the target build operating system. PyInstaller does not cross-compile.
- Some checks depend on native commands and permissions available on the host. Missing permissions or unavailable evidence should result in a MANUAL/unknown outcome rather than being interpreted as a passing control.

## Quick start

Clone the repository and run the audit:

```bash
git clone https://github.com/ShashankD210/GRCAuditTool.git
cd GRCAuditTool
python3 src/grc_audit.py
```

On Windows, use an installed Python 3.10+ interpreter:

```powershell
py -3 src/grc_audit.py
```

### Command-line options

```text
usage: grc_audit.py [-h] [--out DIR] [--json-only]

Run a read-only local GRC technical audit and write reports.

options:
  -h, --help     show this help message and exit
  --out DIR      directory for generated reports (default: current directory)
  --json-only    write JSON only; do not generate an HTML report
```

Examples:

```bash
# Write HTML and JSON reports to ./audit-output
python3 src/grc_audit.py --out ./audit-output

# Write only the JSON report
python3 src/grc_audit.py --out ./audit-output --json-only
```

The output directory is created when it does not exist. Unknown options and missing option values are rejected with a command-line error. Reports are written as UTF-8; JSON preserves Unicode characters.

Generated files use timestamped names:

- `grc_audit_report_YYYYMMDD_HHMMSS.json`
- `grc_audit_report_YYYYMMDD_HHMMSS.html` (unless `--json-only` is selected)

Avoid running multiple audits into the same directory within the same second if preserving every report is important, as filenames have one-second timestamp precision.

## Framework and benchmark scope

### Indicative framework crosswalks

The tool includes indicative mappings to CIS Controls v8.1 and NIST CSF 2.0. Mapping status, rationale, and evidence limitations are included in the reports. These crosswalks are not official certification mappings and do not establish implementation or conformance.

See [Framework Crosswalk Methodology](docs/FRAMEWORK-MAPPINGS.md) for the control-level rationale and limitations.

### CIS Benchmarks

Benchmark assessment is deliberately profile- and version-specific. Only the recommendations implemented by the project are assessed; unimplemented recommendations must not be treated as passing.

- **Windows 11:** edition-aware benchmark selection with explicit handling for unsupported or unknown editions.
- **Windows Server 2022:** separate Level 1 Member Server and Domain Controller profiles selected using detected domain-role evidence. Standalone servers are not assessed against a domain-joined benchmark.
- **macOS 26 Tahoe:** CIS Apple macOS 26 Tahoe Benchmark v2.0.0 Level 1 partial implementation, currently representing an estimated 53 of 93 Level 1 items (29 automated checks and 24 manual assessments).
- **macOS 27 Golden Gate:** the tool recognizes the separate CIS Apple macOS 27 Golden Gate Benchmark v1.0.0 Level 1 profile, but no recommendation checks are implemented yet. Its assessed coverage is **0 of 92** recommendations; results must be treated as unassessed/manual, not as passing controls.

For scope, recommendation IDs, evidence sources, and limitations, see:
- [CIS Windows Server 2022 Level 1](docs/CIS-WINDOWS-SERVER-2022-LEVEL1.md)
- [CIS Apple macOS Level 1](docs/CIS-APPLE-MACOS-LEVEL1.md)
- [macOS MDM evidence boundaries](docs/MACOS-MDM-EVIDENCE.md)

## Download a pre-built executable

Platform-specific executables are built by GitHub Actions. For permanent downloads, use the repository's [Releases](https://github.com/ShashankD210/GRCAuditTool/releases) page and choose the asset matching your operating system.

Release assets are produced when a version tag (for example, `v1.1.1`) is pushed. The macOS release asset is a Developer ID-signed and notarized ZIP; the release workflow intentionally fails if signing/notarization credentials are not configured. Releases include a `SHA256SUMS` manifest, and each executable is smoke-tested before publication.

The earlier `GRCAuditTool` release entry has no binary assets. Use a future versioned release with verified assets rather than assuming that legacy entry contains a download.

For development builds, open the latest successful [CI workflow run](https://github.com/ShashankD210/GRCAuditTool/actions/workflows/ci.yml) and download the platform-specific artifact. CI artifacts are retained for 14 days.

## Build locally

Build on the operating system for which you want an executable:

```bash
# Linux
./build_linux.sh

# macOS
./build_macos.sh
```

On Windows, run:

```bat
build_windows.bat
```

Build outputs are placed under `dist/<os>/`. Locally built macOS binaries are unsigned; only the configured release workflow signs and notarizes the public macOS ZIP.

## Development and tests

The application has no third-party runtime dependencies. Development quality tools are pinned in `requirements-dev.txt`.

```bash
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
ruff check src tests
bandit -r src -ll -c .bandit
```

CI runs tests on Ubuntu, Windows, and macOS with Python 3.10 and 3.13. It also runs linting, Bandit security scanning, a Windows Server profile-safety smoke test, and platform-specific executable builds and smoke tests.

## Security and privacy considerations

- The tool is designed to inspect local system state and write reports; it does not automatically remediate findings.
- Running with elevated privileges can improve evidence coverage, but use elevated permissions only when appropriate and authorized.
- The common-port check probes **IPv4 loopback only**. It is not a network scan or a complete listener inventory and does not verify services bound only to other interfaces or IPv6.
- Package-update checks may contact configured OS update repositories. Audit reports themselves are not uploaded.
- HTML and JSON reports can contain hostnames and security configuration details. Store them securely, do not commit them to public repositories, and share them only with authorized recipients.
- Validate results against the actual asset role, organizational policy, and applicable benchmark version. A MANUAL result is not a pass.

For deployment, distribution, and signing guidance, see the [deployment guide](docs/DEPLOYMENT.md). Before publishing a version, review the [Release Readiness Checklist](docs/RELEASE-CHECKLIST.md).

## Contributing

Issues and pull requests are welcome. When proposing a new check:

1. Keep evidence collection read-only and avoid shell execution.
2. Treat missing, ambiguous, or inaccessible evidence as MANUAL/unknown—not PASS.
3. Document the operating-system scope, evidence source, and limitations.
4. Add regression tests, including failure and unavailable-evidence cases.
5. Keep framework mappings traceable to a rationale and avoid overstating compliance coverage.

The primary audit implementation currently lives in `src/grc_audit.py`. The platform check collections are organized as `LINUX_CHECKS`, `WINDOWS_CHECKS`, and `MACOS_CHECKS`.

## License and disclaimer

This project is licensed under the [Apache License 2.0](LICENSE).

This tool provides a lightweight technical indicator to support security and GRC work. It is not a certified audit, legal opinion, or guarantee of security. It does not replace a full assessment performed or reviewed by a qualified auditor using the authoritative framework and benchmark materials.
