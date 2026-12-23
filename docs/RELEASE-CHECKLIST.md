# Release Readiness Checklist

Do not create or push a version tag until every applicable item below is complete.

## Automated gates

- [ ] CI unit tests pass on Ubuntu, Windows, and macOS for Python 3.10 and 3.13.
- [ ] Linux, Windows, and macOS PyInstaller builds complete.
- [ ] Each built executable passes its JSON-report smoke test.
- [ ] Tagged-release test matrix passes before release builds begin.
- [ ] Linux and Windows release artifacts are present and non-empty.
- [ ] macOS executable is Developer ID signed, signature-verified, notarized, and passes Gatekeeper assessment.
- [ ] Release contains the three platform assets and a generated `SHA256SUMS` manifest.
- [ ] The GitHub `release` Environment has required reviewers / deployment protection configured and is tested before a production tag is pushed.
- [ ] The publish job is the only job with `contents: write`; all other release jobs use read-only permissions.

## Required macOS repository secrets

Configure these under repository **Settings → Secrets and variables → Actions**. Values must come from the repository owner / Apple Developer account and must never be committed:

- `MACOS_DEVELOPER_ID_CERTIFICATE_P12_BASE64`: base64-encoded Developer ID Application certificate exported as a password-protected PKCS#12 file.
- `MACOS_DEVELOPER_ID_CERTIFICATE_PASSWORD`: password for that PKCS#12 file.
- `MACOS_DEVELOPER_ID_APPLICATION`: exact codesign identity string, for example `Developer ID Application: Legal Entity (TEAMID)`.
- `MACOS_KEYCHAIN_PASSWORD`: one-time password used for the temporary CI keychain.
- `MACOS_NOTARY_APPLE_ID`: Apple ID authorized for notarization.
- `MACOS_NOTARY_APP_PASSWORD`: Apple app-specific password.
- `MACOS_NOTARY_TEAM_ID`: Apple Developer Team ID.

The release workflow intentionally fails the macOS job when any required secret is absent. The repository connection cannot create or inspect these secret values; the owner must configure them.

## GitHub release Environment

The workflow now targets an Environment named `release` and scopes `contents: write` to the publish job only. In **Settings → Environments → release**, configure required reviewers, prevent self-review where available, and restrict deployment branches/tags to the intended version-tag pattern. An Environment name alone does not enforce approval: the owner must configure its protection rules in repository settings.

## Manual release inspection

- [ ] Run the application on a clean supported Linux host and verify JSON/HTML reports.
- [ ] Run the application on a clean supported Windows host and verify JSON/HTML reports.
- [ ] On macOS, download the signed ZIP on a separate machine, extract it, verify the signature, and test first launch / Gatekeeper behaviour.
- [ ] Confirm the generated reports contain no unexpected secrets or unintended host data before sharing any sample.
- [ ] Review release notes, supported Python/runtime versions, and known assessment limitations.
- [ ] Verify SHA-256 values against downloaded assets.

## Framework mapping review

- [ ] Confirm the selected CIS Controls v8.1 Safeguards are applicable to the asset class and implementation group.
- [ ] Confirm NIST CSF 2.0 subcategory references against the NIST Reference Tool.
- [ ] Do not claim CIS Benchmark conformance until a specific OS benchmark version, profile, recommendation ID, applicability test, and evidence procedure are implemented and reviewed.
- [ ] Treat INFO and MANUAL findings as unresolved evidence gaps, not passes.

## Current repository note

The historical `GRCAuditTool` release entry has no binary assets. Do not direct users to it for executable downloads. A future versioned release should supersede it with verified artifacts and checksums.


## Repository-level security controls

- [ ] Complete [REPOSITORY-SECURITY-SETUP.md](REPOSITORY-SECURITY-SETUP.md): main-branch PR/review/required-check rules, SHA-pinned Actions enforcement, CodeQL, Dependabot, secret scanning, and release Environment protections.


## SBOM and provenance

- [ ] Release includes the SPDX SBOM generated from the staged release artifacts.
- [ ] SLSA build provenance and SPDX SBOM attestations are present and verifiable with GitHub CLI.
- [ ] SHA256SUMS covers the SBOM and all platform assets; verify it after download.
- [ ] Review SBOM coverage limitations for PyInstaller-bundled components; do not assume the SBOM is exhaustive.
- [ ] Follow [ARTIFACT-ATTESTATIONS.md](ARTIFACT-ATTESTATIONS.md) to verify provenance and SBOM attestations.
