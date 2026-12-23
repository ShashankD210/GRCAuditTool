# CIS Apple macOS 26 Tahoe Level 1 assessment (partial)

## Benchmark selection

This implementation targets **CIS Apple macOS 26 Tahoe Benchmark v2.0.0,
Level 1**. The OS release is read from `/usr/bin/sw_vers -productVersion`.
Only major version 26 selects this profile. Other releases receive MANUAL
until their exact benchmark versions and recommendation procedures are reviewed.

CIS catalogue: https://www.cisecurity.org/benchmark/apple_os

Tenable's current audit index lists 93 estimated Level 1 items:
https://www.tenable.com/audits/CIS_Apple_macOS_26_Tahoe_v2.0.0_L1

## Implemented recommendations

The current implementation represents fifty-three recommendations: twenty-nine automated
checks and twenty-four manual reviews. All automated checks are read-only.

| ID | Requirement | Evidence | Limitation |
|---|---|---|---|
| 1.1 | Ensure Apple-provided Software Updates Are Installed | `softwareupdate -l` | Requires Apple update service/network access; query failure is MANUAL; available updates are FAIL. |
| 1.2 | Ensure Download New Updates When Available Is Enabled | `defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticDownload` | Missing/unreadable preference is MANUAL; managed/DDM state may require manual review. |
| 1.3 | Ensure Install of macOS Updates Is Enabled | `defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticallyInstallMacOSUpdates` | Missing/unreadable preference is MANUAL. |
| 1.4 | Ensure Install Application Updates from the App Store Is Enabled | `defaults read /Library/Preferences/com.apple.commerce AutoUpdate` | Missing/unreadable preference is MANUAL. |
| 1.5 | Ensure Install Security Responses and System Files Is Enabled | `ConfigDataInstall` and `CriticalUpdateInstall` preferences | Both values must be enabled; missing/unreadable values are MANUAL. |
| 1.6 | Ensure Software Update Deferment Is 30 Days Or Less | Effective MDM/DDM `enforcedSoftwareUpdateDelay` | Manual review only; no automated PASS is emitted without reliable effective-profile evidence. |
| 2.2.1 | Ensure Firewall Is Enabled | `socketfilterfw --getglobalstate` | Does not inspect individual firewall rules or MDM policy provenance. |
| 2.2.2 | Ensure Firewall Stealth Mode Is Enabled | `socketfilterfw --getstealthmode` | Does not inspect MDM policy provenance. |
| 2.3.3.1 | Ensure Screen Sharing Is Disabled | `launchctl print-disabled system` | Missing/unrecognized policy is MANUAL; absent service is not inferred as disabled. |
| 2.3.3.4 | Ensure Remote Login Is Disabled | `systemsetup -getremotelogin` | Query failures (including permission restrictions) are MANUAL; endpoint-client recommendation. |
| 2.3.3.2 | Ensure File Sharing Is Disabled | `launchctl print-disabled system` (`com.apple.smbd`) | Missing launchd policy is MANUAL. |
| 2.3.3.3 | Ensure Printer Sharing Is Disabled | `cupsctl` read-only configuration output | Missing/unrecognized `share_printers` setting is MANUAL. |
| 2.3.3.6 | Ensure Remote Apple Events Is Disabled | `systemsetup -getremoteappleevents` | Query failures (including permission restrictions) are MANUAL. |
| 2.3.3.7 | Ensure Internet Sharing Is Disabled | `defaults read com.apple.nat NAT` | Missing/unrecognized NAT Enabled value is MANUAL. |
| 2.3.3.10 | Ensure Bluetooth Sharing Is Disabled | `defaults -currentHost read com.apple.Bluetooth PrefKeyServicesEnabled` | Current-user preference only; missing/unreadable value is MANUAL. |
| 2.6.5 | Ensure Gatekeeper Is Enabled | `spctl --status` | Does not assess all Gatekeeper policy, notarization, or managed-policy details. |
| 2.11.1 | Ensure Screen Saver Inactivity Interval Is 15 Minutes Or Less | `defaults -currentHost read com.apple.screensaver idleTime` | Current-user preference; missing or unparseable value is MANUAL; zero (disabled) fails. |
| 2.11.2 | Ensure Password Is Required Within 5 Seconds After Screen Saver or Display Off | `askForPassword` and `askForPasswordDelay` current-host preferences | Both must be readable; password required and delay 0–5 seconds. |
| 2.11.3 | Ensure a Custom Message for the Login Screen Is Enabled | `LoginwindowText` system preference | MANUAL: message must match the organization's approved legal/security text. |
| 2.11.4 | Ensure Login Window Displays as Name and Password | `SHOWFULLNAME` system preference | Missing/unreadable preference is MANUAL. |
| 2.11.5 | Ensure Show Password Hints Is Disabled | `RetriesUntilHint` system preference | Value must be zero; missing/unreadable value is MANUAL. |
| 2.12.1 | Ensure Users' Accounts Do Not Have a Password Hint | `dscl . -list /Users hint` | Query failure is MANUAL; returned user hint attributes are FAIL. |
| 2.3.1.1 | Ensure AirDrop Is Disabled When Not Actively Transferring Files | `allowAirDrop` effective application-access policy | Missing/unreadable managed preference is MANUAL. |
| 2.3.1.2 | Ensure AirPlay Receiver Is Disabled | `allowAirPlayIncomingRequests` effective application-access policy | Missing/unreadable managed preference is MANUAL. |
| 2.3.2.1 | Ensure Set Time and Date Automatically Is Enabled | `systemsetup -getusingnetworktime` | Query failures (including permission restrictions) are MANUAL. |
| 2.3.2.2 | Ensure the Time Service Is Enabled | `launchctl print system/com.apple.timed` | If service cannot be queried and no explicit disabled state is found, MANUAL. |
| 2.6.6 | Ensure FileVault Is Enabled and Cannot Be Disabled | `fdesetup status` plus effective `dontAllowFDEDisable` policy | FileVault must be on and effective policy must prevent disabling; missing policy is MANUAL. |

| 2.10.2 | Ensure Power Nap Is Disabled for Intel Macs | Intel CPU identification plus `pmset -g custom` (`powernap` across profiles) | MANUAL on non-Intel hardware or missing power-profile evidence; any enabled Intel profile is FAIL. |
| 2.13.1 | Ensure Guest Account Is Disabled | `defaults read /Library/Preferences/com.apple.loginwindow GuestEnabled` | Uses the existing native GuestEnabled evidence check. |
| 2.13.2 | Ensure Guest Access to Shared Folders Is Disabled | Guest User shared-folder access setting | MANUAL: verify in Users & Groups; no configuration-changing command is used. |
| 2.13.3 | Ensure Automatic Login Is Disabled | `defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser` | Configured user is FAIL; missing key is PASS; other query failures are MANUAL. |
| 2.10.3 | Ensure Wake for Network Access Is Disabled | `pmset -g custom` (`womp` across reported power profiles) | Missing power-profile data is MANUAL; any enabled profile is FAIL. |
| 2.3.3.5 | Ensure Remote Management Is Disabled | Apple Remote Desktop / Remote Management Sharing state | MANUAL: verify in System Settings; do not infer from Screen Sharing. |
| 2.3.4.2 | Ensure Time Machine Backup Volumes Are Encrypted When Enabled | Configured Time Machine destinations and each destination volume | MANUAL: inventory destinations; if Time Machine is disabled, record applicability evidence. |
| 2.6.8 | Ensure Administrator Password Is Required for System-Wide Preferences | Authorization database rights for `system.preferences` | MANUAL: review effective authorization database; admin-group membership alone is insufficient. |
| 2.4.1 | Audit Menu Bar and Control Center Icons | Current menu bar and Control Center configuration | MANUAL: compare against the organization's approved icon/visibility baseline. |
| 2.7.1 | Ensure Screen Saver Hot Corners Are Secure for the Current User | Four current-user hot-corner assignments | MANUAL: review each action against the organization's approved policy. |
| 2.8.1 | Audit Universal Control Settings | Universal Control and cross-device sharing settings | MANUAL: compare device discovery and sharing with organizational policy. |
| 2.9.1 | Ensure Help Apple Improve Search Is Disabled | Effective privacy/search setting | MANUAL: missing preferences are not treated as disabled. |
| 2.5.1.2 | Ensure External Intelligence Extensions Are Disabled | Effective Apple Intelligence / MDM restrictions | MANUAL: verify the current OS-specific managed payload and organization policy. |
| 2.5.1.3 | Ensure Writing Tools Are Disabled | Effective Apple Intelligence / MDM restrictions | MANUAL: verify the current OS-specific managed payload and organization policy. |
| 2.5.1.4 | Ensure Mail Summarization Is Disabled | Effective Apple Intelligence / MDM restrictions | MANUAL: verify the current OS-specific managed payload and organization policy. |
| 2.5.1.5 | Ensure Notes Summarization Is Disabled | Effective Apple Intelligence / MDM restrictions | MANUAL: verify the current OS-specific managed payload and organization policy. |
| 2.5.1.6 | Ensure Safari Reader Summarization Is Disabled | Effective Apple Intelligence / MDM restrictions | MANUAL: verify the current OS-specific managed payload and organization policy. |
| 2.5.1.7 | Ensure Mail Smart Replies Are Disabled | Effective Apple Intelligence / MDM restrictions | MANUAL: verify the current OS-specific managed payload and organization policy. |
| 2.5.2.1 | Ensure Siri Is Disabled | Effective user and MDM settings | MANUAL: missing local preference is not treated as disabled. |
| 2.5.2.2 | Ensure Listen for Siri Is Disabled | Effective user and MDM settings | MANUAL: verify voice activation settings and policy. |
| 2.6.3.1 | Ensure Share Mac Analytics Is Disabled | Effective analytics and MDM privacy settings | MANUAL: verify the effective system policy. |
| 2.6.3.2 | Ensure Improve Siri & Dictation Is Disabled | Effective Siri and Dictation analytics settings | MANUAL: verify the effective user and managed settings. |
| 2.6.3.3 | Ensure Improve Assistive Voice Features Is Disabled | Effective accessibility analytics settings | MANUAL: verify the effective user and managed settings. |
| 2.6.3.4 | Ensure Share with App Developers Is Disabled | Effective analytics privacy setting | MANUAL: verify the effective setting and policy. |
| 2.6.3.5 | Ensure Share iCloud Analytics Is Disabled | Effective iCloud analytics setting | MANUAL: verify the effective Apple account / managed setting. |
| 2.6.4 | Ensure Limit Ad Tracking Is Enabled | Per-user `allowApplePersonalizedAdvertising` setting and effective profile | MANUAL: all local users must be reviewed; this implementation does not enumerate every user profile. |

The exact recommendation IDs and procedures are based on the current Tahoe
v2.0.0 audit index and item pages:
https://www.tenable.com/audits/CIS_Apple_macOS_26_Tahoe_v2.0.0_L1

## Explicitly not assessed

The implementation represents 53 recommendations (29 automated and 24 manual) out of the benchmark index's estimated 93 Level 1 items. The other 40 items are not represented in the assessment registry and must not be inferred as compliant. Their exact IDs and procedures should be taken from the current benchmark source before implementation.

Recommendation 2.6.6 now combines the FileVault encryption status with the
effective `dontAllowFDEDisable` policy. It returns PASS only when both are
verified; if the policy is not visible through the local preference query, it
returns MANUAL rather than assuming that FileVault cannot be disabled. The
generic update indicator is not treated as proof of the distinct automatic-
update recommendations.

The current macOS CI runner is not a representative managed enterprise Mac.
CI verifies parsing, profile selection, and command-result handling with
fixtures; it does not prove a customer's MDM/DDM state or actual device
configuration.

No remediation is performed. A PASS on an implemented recommendation is not
a CIS compliance determination.
