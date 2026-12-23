# CIS Apple macOS Level 1 assessment (partial)

## Benchmark selection

The assessor selects a benchmark by the macOS major version reported by
`/usr/bin/sw_vers -productVersion`. The supported profile inventory is:

| macOS release | CIS benchmark | Version | Profile |
|---|---|---:|---|
| macOS 27 Golden Gate | CIS Apple macOS 27 Golden Gate | 1.0.0 | Level 1 |
| macOS 26 Tahoe | CIS Apple macOS 26 Tahoe | 2.0.0 | Level 1 |
| macOS 15 Sequoia | CIS Apple macOS 15.0 Sequoia | 3.0.0 | Level 1 |
| macOS 14 Sonoma | CIS Apple macOS 14.0 Sonoma | 4.0.0 | Level 1 |

The benchmark catalogue is maintained by CIS:
https://www.cisecurity.org/benchmark/apple_os

Unknown or unsupported macOS versions receive a MANUAL profile-selection result.
The tool does not infer a benchmark version from an OS name it does not recognize.

## Implemented recommendations

The current first increment assesses only two recommendations, using read-only
native commands:

| Recommendation | Requirement | Evidence | Limitation |
|---|---|---|---|
| 2.2.1 | Ensure Firewall Is Enabled | `socketfilterfw --getglobalstate` | Does not assess stealth mode (2.2.2), individual firewall rules, or MDM policy provenance. |
| 2.6.5 | Ensure Gatekeeper Is Enabled | `spctl --status` | Does not assess all Gatekeeper policy, notarization, or managed-policy details. |

These are two automated recommendation checks, not the full Level 1 profile.
The existing FileVault check does not prove the additional requirement that
FileVault cannot be disabled, so it is not counted as recommendation 2.6.6.
Likewise, the existing generic update check is not treated as proof of the
separate automatic-update settings in section 1.

## Explicitly not assessed

The remaining Level 1 recommendations are not assessed in this increment.
In particular, the tool does not yet claim coverage for automatic update
configuration, stealth mode, sharing services, AirDrop/AirPlay, time settings,
MDM-enforced FileVault, user/password policy, audit configuration, logging
retention, or privacy and Apple Intelligence settings.

The current macOS CI runner is not a representative managed enterprise Mac.
CI verifies parsing, profile selection, and command-result handling with
fixtures; it does not prove the configuration of a customer device or its MDM
profiles.

No remediation is performed. The audit is read-only. A PASS for either
implemented recommendation is not a CIS compliance determination.
