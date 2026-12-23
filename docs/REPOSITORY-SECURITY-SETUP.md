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

Add a `CODEOWNERS` file if ownership-based review is desired. A ruleset must name the exact status-check contexts produced by the workflows; verify the context names in a successful run before requiring them.

## Actions and supply-chain security

- [ ] Enforce the repository policy **Require actions to be pinned to a full-length commit SHA** after the SHA-pinning PR is merged.
- [ ] Keep Dependabot GitHub Actions updates enabled; review each update PR and preserve immutable SHA pins.
- [ ] Keep `GITHUB_TOKEN` permissions read-only by default. Grant write access only to the job that requires it.
- [ ] Review third-party action ownership, release provenance, and permissions before adoption.

## Code and secret scanning

- [ ] Confirm CodeQL analysis for Python and GitHub Actions is enabled and required for pull requests.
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
