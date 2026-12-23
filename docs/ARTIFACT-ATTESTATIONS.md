# Release SBOM and artifact attestations

The release workflow generates an SPDX JSON SBOM from the downloaded platform release artifacts using Anchore Syft, includes it in the release assets, and generates two GitHub artifact attestations for the three platform binaries:

1. SLSA build provenance, which binds the release binaries to the GitHub Actions build workflow.
2. An SPDX SBOM attestation, which binds the SBOM to the release binaries.

The SBOM is generated from the files in the release staging directory (`dist`), not from an abstract source dependency manifest. PyInstaller bundles may not expose every embedded component to automated scanners; treat the SBOM as an inventory aid and review it rather than assuming it is complete.

## Release assets

A successful release publication should contain:

- Linux executable
- Windows executable
- macOS signed and notarized ZIP
- `SBOM.spdx.json`
- `SHA256SUMS`

The checksum manifest is generated after the SBOM, so it covers the SBOM as well as the platform binaries. The checksum manifest itself is intentionally excluded from its own checksum list.

## Verify provenance and SBOM attestations

Install a current GitHub CLI with artifact-attestation support, download the release assets, then run:

```bash
gh attestation verify grc-audit-linux -R ShashankD210/GRCAuditTool
gh attestation verify grc-audit-windows.exe -R ShashankD210/GRCAuditTool
gh attestation verify grc-audit-macos.zip -R ShashankD210/GRCAuditTool
```

To verify the SPDX SBOM attestation for a binary:

```bash
gh attestation verify grc-audit-linux \
  -R ShashankD210/GRCAuditTool \
  --predicate-type https://spdx.dev/Document/v2.3
```

Verify the checksums independently:

```bash
sha256sum --check SHA256SUMS
```

The release Environment approval and all other items in [RELEASE-CHECKLIST.md](RELEASE-CHECKLIST.md) remain mandatory. Adding SBOMs and attestations does not replace code review, platform testing, signing, notarization, or manual release inspection.
