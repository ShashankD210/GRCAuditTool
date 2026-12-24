# Repository security configuration

This document records GitHub repository settings that cannot be safely enforced by committed workflow files alone. The repository owner must configure and periodically review these settings in GitHub.

## Current ruleset observation

The repository currently has an active ruleset named `DGTS`. Its visible rules prevent branch deletion and non-fast-forward updates. It does **not** currently require pull requests, approving reviews, code-owner approval, or successful status checks. The connected GitHub integration cannot read the branch-protection endpoint or change repository administration settings from this workflow.

## Protect the `main` branch

In **Settings → Rules → Rulesets**, create or update a ruleset targeting `refs/heads/main`:

- [ ] Require a pull request before merging.
- [ ] Require at least one approving review (two for security-sensitive changes where practical).
- [ ] Dismiss stale approvals when new commits are pushed.
- [ ] Require review from Code Owners for `.github/**`, release workflows, and security-sensitive audit logic.
- [ ] Require status checks before merging: CI matrix/build and CodeQL analysis.
- [ ] Require branches to be up to date before merging, or use a merge queue with equivalent required checks.
- [ ] Block force pushes and branch deletion.
- [ ] Restrict bypass actors; avoid routine administrator bypass.

A `.github/CODEOWNERS` file is added in this change to route review of workflow, audit-source, and benchmark-document changes to the repository owner. This only requests ownership review; it does not enforce approval until the main-branch ruleset requires Code Owner review. A ruleset must name the exact status-check contexts produced by the workflows; verify the context names in a successful run before requiring them.

## Actions and supply-chain security

- [ ] Enforce the repository policy **Require actions to be pinned to a full-length commit SHA** after the SHA-pinning PR is merged.
- [ ] Keep Dependabot GitHub Actions and pip updates enabled; review each update PR and preserve immutable SHA pins. The pip update group covers the pinned Ruff, Bandit, and coverage development tools.
- [ ] Keep `GITHUB_TOKEN` permissions read-only by default. Grant write access only to the job that requires it.
- [ ] Review third-party action ownership, release provenance, and permissions before adoption.

## Code and secret scanning

- [ ] Keep GitHub CodeQL default setup enabled for Python and GitHub Actions, and require its generated code-scanning status checks where GitHub exposes them. Do not enable an advanced CodeQL workflow at the same time: GitHub rejects advanced SARIF uploads while default setup is enabled. If switching to advanced setup later, disable default setup first and verify the workflow end-to-end.
- [ ] In **Settings → Code security and analysis**, enable the dependency graph, Dependabot alerts, and Dependabot security updates where available.
- [ ] Enable secret scanning and push protection where available for this repository/plan.
- [ ] Review alerts and rotate any credential that may have been committed; removing a secret from the current tree does not revoke it.

## Release Environment

In **Settings → Environments → release**:

- [ ] Require at least one reviewer and prevent self-review where supported.
- [ ] Restrict deployment branches/tags to intended version tags (for example, `v*`).
- [ ] Keep all seven Apple Developer signing/notarization secrets in Actions secrets; never commit credentials.
- [ ] Confirm the release Environment gate is exercised before a production release.

An Environment name in a workflow does not enforce approval until its protection rules are configured in repository settings.

## Release rule

Do not create a version tag while any required setting above or any item in [RELEASE-CHECKLIST.md](RELEASE-CHECKLIST.md) remains incomplete. No workflow or documentation change substitutes for the owner's review of repository-level controls.


## Automation and CodeQL configuration

GitHub CodeQL default setup is already enabled for this repository. The separate advanced CodeQL workflow was removed because GitHub rejects its SARIF uploads while default setup is active. Keep one configuration mode enabled at a time.

## Automation added in this change

- `.github/CODEOWNERS` routes review of `.github/**`, `src/grc_audit.py`,
  and CIS benchmark documentation to `@ShashankD210`.
- Dependabot now checks both GitHub Actions and the pinned pip development
  tools weekly. The three development tools are grouped to keep update PR
  volume manageable.

These files prepare the repository for stronger review and dependency hygiene,
but they do not enable repository settings such as required reviews, required
status checks, secret scanning, push protection, or release-environment
approvals. Those settings still require owner action in GitHub Settings.

## Recommended required status-check contexts

After a successful run on the current workflow revision, configure the `main` ruleset to require the following checks. GitHub displays check contexts in the ruleset editor; select the exact matching names from a completed run rather than typing guessed variants.

**CI workflow (`.github/workflows/ci.yml`):**

- `Unit tests (ubuntu-latest, Python 3.10)`
- `Unit tests (ubuntu-latest, Python 3.13)`
- `Unit tests (windows-latest, Python 3.10)`
- `Unit tests (windows-latest, Python 3.13)`
- `Unit tests (macos-latest, Python 3.10)`
- `Unit tests (macos-latest, Python 3.13)`
- `Build executable (ubuntu-latest)`
- `Build executable (windows-latest)`
- `Build executable (macos-latest)`
- `Windows Server 2022 profile safety smoke test`
- `Lint GitHub Actions workflows`

**GitHub CodeQL default setup:**

- `Analyze (python)`
- `Analyze (actions)`

Require all of these checks for changes to `main` so that a green Linux/Windows subset cannot stand in for missing macOS validation. If GitHub presents a different context name after a workflow or CodeQL configuration change, verify that check's identity and purpose in a successful run before replacing the configured context. Do not mark a queued or absent check as successful.

The GitHub Actions workflow can be pending before jobs are assigned. A missing job list is not a passing result; wait for the run to complete and confirm each required context is reported successful before treating the commit as validated.
