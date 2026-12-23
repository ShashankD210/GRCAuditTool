# macOS MDM and effective-configuration evidence

## Purpose

A configuration value visible in a local preference domain is not, by itself, proof that the value is the effective setting enforced by an organization's MDM or Declarative Device Management (DDM) service. Profiles may be scoped, superseded, unavailable to the current user, or represented by managed state that a local preference query does not expose.

This document defines the evidence boundary for GRCAuditTool's macOS checks. It does not claim to replace an MDM compliance export or the organization's device-management console.

## Evidence levels

| Evidence | What it can establish | What it cannot establish |
|---|---|---|
| `defaults read` of a preference domain | The value returned by that local preference query at audit time | That the value is the final effective MDM/DDM policy, its assignment scope, or whether a later policy will override it |
| `profiles status -type enrollment` | Enrollment status reported by macOS | That a particular payload is installed, scoped to this device, or effective |
| `profiles show -type configuration` | Configuration profile information exposed by the local macOS profile subsystem | That every DDM declaration or managed setting is represented in the output |
| MDM/DDM administrator export with device identity, payload/declaration, scope and evaluation status | Stronger evidence of intended and evaluated management state | That the local device has successfully applied every setting unless device-side state is also corroborated |

## Declarative management channel requirements

On macOS, device-channel and user-channel management are distinct. A DDM declaration can be enabled and evaluated for one channel without establishing the corresponding state for the other. For each recommendation, the evidence record must therefore identify the relevant channel (device, user, or both), declaration identifier, device/user assignment, and the status reported for that channel. A device-level status response must not be generalized to every user, and a user-channel result must not be treated as device-wide enforcement.

Apple's declarative-management protocol uses declaration synchronization and status reporting. The MDM service enables DDM through a `DeclarativeManagementCommand`; the device then synchronizes declarations and reports status. On macOS, the service must manage the device and user channels separately where both are in scope. See Apple's [Integrating declarative management](https://developer.apple.com/documentation/devicemanagement/integrating-declarative-management) documentation.

### Collection safety

Apple documents rate limits on `profiles show`, `profiles validate`, and `profiles renew` for certain organization-owned Macs running macOS 13 or later. Do not make frequent or fleet-wide polling of these commands the primary evidence collection strategy. Prefer timestamped MDM/DDM administrator exports and use local profile inspection as a corroborating, controlled diagnostic.

## Required fail-closed behavior

- Missing, unreadable, ambiguous, or conflicting policy evidence must produce `MANUAL`, not `PASS`.
- Enrollment alone must never be treated as proof that a required restriction is effective.
- A local preference must be described as local preference evidence unless its effective managed status has been independently established.
- For DDM-managed settings, retain the declaration identifier, device assignment, evaluation status, and collection timestamp when the management platform exposes them.
- Do not collect or export enrollment credentials, certificates, private keys, user passwords, or unrelated profile payload data.
- Do not change configuration during an audit.

## Current implementation boundary

The current Tahoe Level 1 implementation uses read-only native commands and local preference queries. Some checks consult managed preference domains, but the tool does not yet correlate those values with MDM profile scope or DDM declaration evaluation. Therefore, these checks cannot prove end-to-end effective MDM configuration. Recommendations requiring that proof remain `MANUAL` or carry an explicit limitation.

Before promoting any such check to automated `PASS`, add fixture-backed parsing for the exact supported macOS versions, prove the evidence is device-scoped and effective, and test missing, denied, stale, duplicate, and conflicting policy states.

## Operator evidence checklist

For a manual review, record outside the generated report:

1. Device identifier and macOS product version.
2. MDM enrollment state and management platform export timestamp.
3. Profile or declaration identifier and payload key relevant to the recommendation.
4. Device assignment/scope and reported installation/evaluation state.
5. Device-side corroboration, where available.
6. Reviewer and evidence collection time.

Treat the evidence as sensitive operational data and store it under the organization's retention and access-control policy.
