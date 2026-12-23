# Dependency and vulnerability reporting

## Current dependency boundary

The application runtime uses the Python standard library. The pinned packages in `requirements-dev.txt` are development/test tools and are not included in the runtime executable by design.

## Automated controls

- Dependabot checks the `pip` and `github-actions` ecosystems weekly and opens update pull requests.
- The Dependency vulnerability audit workflow runs on relevant pushes and pull requests, weekly, and on manual dispatch.
- The workflow runs `pip-audit` against the pinned development requirements, writes a JSON report, and uploads the report as a 14-day workflow artifact.
- A vulnerability finding or audit execution failure fails the workflow. Review findings and upgrade through a separate pull request; do not suppress advisories without a documented risk acceptance.

## Limitations

The current audit covers `requirements-dev.txt`. The application has no third-party runtime requirements. If a runtime dependency is introduced, add a pinned runtime manifest and include it in the audit workflow and release SBOM before merging the dependency change.

The uploaded JSON is a temporary CI artifact, not a permanent vulnerability database. Review Dependabot alerts and the repository Security tab as separate sources of findings.
