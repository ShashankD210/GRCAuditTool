# Deployment and distribution guide

GRCAuditTool is a local command-line audit utility, not a hosted web service. Deploy it to an endpoint by distributing a platform-specific executable or running the Python source on that endpoint. Audit reports are written locally and should be handled as sensitive operational data.

## Recommended deployment path

1. Review the target operating system, supported version, benchmark profile, and audit limitations.
2. Use a successful GitHub Actions CI artifact for evaluation only. CI artifacts expire after 14 days and are not a permanent distribution channel.
3. For production distribution, use a versioned GitHub Release only after every gate in [the release checklist](RELEASE-CHECKLIST.md) passes.
4. Download only the asset matching the endpoint operating system and architecture.
5. Verify the downloaded asset against the published SHA-256 manifest.
6. On macOS, verify Developer ID signature, notarization, and Gatekeeper assessment before first launch.
7. Run the audit with the least privilege needed for the checks in scope. Elevated execution may expose additional evidence but should be approved by the endpoint owner.
8. Store generated JSON/HTML reports in an access-controlled location and apply the organization's retention policy.

## Build from source

Python 3.10 or later is required on the build host. PyInstaller builds are OS-specific; build on the target operating system:

- Linux: `bash build_linux.sh`
- macOS: `bash build_macos.sh`
- Windows: `build_windows.bat`

The build scripts create `dist/` and `build/` output. These files are generated artifacts and must not be committed.

## GitHub Actions artifacts

The CI workflow builds Linux, Windows, and macOS executables and runs a JSON-report smoke test on each platform. Downloading an artifact from a successful workflow run is useful for testing a candidate build. CI artifacts are temporary and expire; do not use them as a permanent software distribution channel.

## GitHub Releases

The release workflow is tag-triggered and runs the complete OS/Python test matrix before packaging. Linux and Windows artifacts are smoke-tested. The macOS release requires owner-provided Developer ID and Apple notarization credentials; it must fail closed if any credential is absent.

A release should include the platform binaries, SPDX SBOM, SHA256SUMS, and build/SBOM attestations. Verify checksums and attestations after download. The release Environment must have required reviewers and tag restrictions configured in repository settings; defining an Environment in YAML alone does not enable approval protection.

## Running an audit

Example:

```bash
./grc-audit-linux --out ./audit-output
```

On Windows, use the `.exe` build. On macOS, use the signed/notarized ZIP from a verified release. Use `--json-only` when only machine-readable output is needed.

## Rollback and incident handling

- Retain the previously approved executable and its checksum for rollback.
- If a release artifact fails signature, notarization, checksum, or provenance verification, do not deploy it.
- If an exposed credential is suspected, revoke/rotate it and follow the organization's incident-response process.
- If a report is shared outside the endpoint team, review it for hostnames, account names, configuration details, and other sensitive information first.
