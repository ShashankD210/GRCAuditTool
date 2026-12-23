# CIS Apple macOS 26 Tahoe Level 1 assessment (partial)

## Benchmark selection

This implementation targets the current, independently verified profile:
**CIS Apple macOS 26 Tahoe Benchmark v2.0.0, Level 1**.

The OS release is read from `/usr/bin/sw_vers -productVersion`. Only major
version 26 selects this profile. Other releases (including macOS 27 Golden
Gate, macOS 15 Sequoia, and macOS 14 Sonoma) receive a MANUAL result until
their exact benchmark versions and recommendation procedures are separately
reviewed and tested.

CIS benchmark catalogue:
https://www.cisecurity.org/benchmark/apple_os

Tenable's public audit index for the selected profile lists 93 estimated
Level 1 items:
https://www.tenable.com/audits/CIS_Apple_macOS_26_Tahoe_v2.0.0_L1

## Implemented recommendations

The first increment assesses only five recommendations, using read-only native
commands:

| Recommendation | Requirement | Evidence | Limitation |
|---|---|---|---|
| 2.2.1 | Ensure Firewall Is Enabled | `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate` | Does not assess stealth mode (2.2.2), individual firewall rules, or MDM policy provenance. |
| 2.6.5 | Ensure Gatekeeper Is Enabled | `spctl --status` | Does not assess all Gatekeeper policy, notarization, or managed-policy details. |
| 2.2.2 | Ensure Firewall Stealth Mode Is Enabled | `socketfilterfw --getstealthmode` | Does not inspect MDM policy provenance. |
| 2.3.3.1 | Ensure Screen Sharing Is Disabled | `launchctl print-disabled system` | Missing or unrecognized launchd policy is MANUAL; does not infer disabled state from an absent service. |
| 2.3.3.4 | Ensure Remote Login Is Disabled | `systemsetup -getremotelogin` | Query failures (including permission restrictions) are MANUAL; this is an endpoint-client recommendation.

Tenable's current Level 1 audit index identifies these exact recommendation
IDs for macOS 26 Tahoe v2.0.0. See:
https://www.tenable.com/audits/CIS_Apple_macOS_26_Tahoe_v2.0.0_L1

These are five automated recommendation checks, not the full Level 1 profile.
The existing FileVault check does not prove the additional requirement that
FileVault cannot be disabled, so it is not counted as recommendation 2.6.6.
Likewise, the existing generic update check is not treated as proof of the
separate automatic-update settings in section 1.

## Explicitly not assessed

The remaining Level 1 recommendations are not assessed in this increment.
In particular, the tool does not yet claim coverage for automatic update
configuration, sharing services other than Screen Sharing and Remote Login, AirDrop/AirPlay, time settings,
MDM-enforced FileVault, user/password policy, audit configuration, logging
retention, or privacy and Apple Intelligence settings.

The current macOS CI runner is not a representative managed enterprise Mac.
CI verifies parsing, profile selection, and command-result handling with
fixtures; it does not prove the configuration of a customer device or its MDM
profiles.

No remediation is performed. The audit is read-only. A PASS for either
implemented recommendation is not a CIS compliance determination.
