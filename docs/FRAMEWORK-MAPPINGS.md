# Framework Crosswalk Methodology

## Scope and authority

This project emits **indicative crosswalks** to CIS Controls v8.1 Safeguards and NIST Cybersecurity Framework (CSF) 2.0 Subcategories. The references are intended to help an assessor orient a technical finding; they are not an official certification mapping, a complete CIS Benchmark implementation, or evidence that an organization conforms to either framework.

- CIS Controls v8.1: https://www.cisecurity.org/controls/v8-1
- CIS Controls Navigator: https://www.cisecurity.org/controls/cis-controls-navigator/v8
- NIST CSF 2.0: https://www.nist.gov/cyberframework
- NIST CSF 2.0 Reference Tool: https://csrc.nist.gov/Projects/cybersecurity-framework/Filters

NIST CSF describes cybersecurity outcomes. A technical setting or a single host observation can support an outcome without proving that the outcome is achieved organization-wide. CIS Safeguards also have scope and asset-class conditions. Assessors must confirm applicability and implementation evidence.

## Mapping status

| Status | Meaning |
|---|---|
| conditional | A mapping candidate depends on an asset role, data classification, or other applicability decision not discovered by this tool. |
| partial | The check observes one technical indicator but does not test all requirements of the safeguard/subcategory. |
| indicative | The relationship is conceptually relevant, but the check alone is not proof of the full outcome. |
| none | No direct mapping is assigned because the available evidence is too narrow. |

Mapping status is separate from check status (PASS/WARN/FAIL/INFO/MANUAL). A PASS never means the framework safeguard is fully implemented.

## Current control crosswalk

| Tool control | Technical evidence observed | CIS Controls v8.1 | NIST CSF 2.0 | Main evidence limitation |
|---|---|---|---|---|
| NET-01 | Native host firewall state | 4.4 (servers) or 4.5 (end-user devices), conditional | PR.IR-01 | Does not identify server/workstation role or validate the complete default-deny ruleset. |
| ENC-01 | Linux root filesystem LUKS ancestry; Windows fixed-volume BitLocker state; macOS FileVault state | 3.6, conditional on end-user-device and sensitive-data scope | PR.DS-01 | Platform coverage differs; Linux currently assesses the root filesystem only; device role and data classification are not known. |
| LOG-01 | Linux Audit subsystem status | 8.2, partial | PR.PS-04 | Does not validate rule coverage, forwarding, monitoring, or retention. |
| PATCH-01 | Linux pending package updates; Windows Windows Update Agent pending-update query; macOS pending updates | 7.3, partial | PR.PS-02 | Does not establish patch-age thresholds, all-software coverage, or deployment SLAs; Windows query reports pending updates, not organization-wide deployment compliance. |
| ACC-03 | Local privileged-group membership enumeration | No direct CIS mapping assigned | PR.AA-05, partial | Enumeration is evidence input only; it does not verify enterprise inventory, approval, role design, or periodic review. |
| ACC-04 | Current-user screen-lock settings | 4.3, partial | PR.PS-01 | Does not consistently verify effective policy or inactivity timeout on every platform. |
| ACC-05 | Built-in guest-account state | 4.7, partial | PR.AA-01 | Does not inventory every vendor/default account. |
| ACC-06 | SSH root-login setting | No direct CIS mapping assigned | PR.AA-05, indicative | One remote access restriction does not prove organization-wide authorization review. |
| ACC-07 | Local password-aging configuration | No direct CIS mapping assigned | PR.AA-01, indicative | Does not assess MFA, password uniqueness, or identity lifecycle. |
| EPP-01 | Platform-native anti-malware status | 10.1, partial | PR.PS-01 | Does not establish enterprise-wide deployment, central management, or update health. |
| EPP-02 | Gatekeeper/SIP status on macOS | 10.5, partial | PR.PS-01 | Does not evaluate every applicable exploit-mitigation feature. |
| NET-02 | Common TCP ports reachable on IPv4 loopback | None | None | Diagnostic-only; does not assess external interfaces, IPv6, or a framework outcome. |

## CIS Benchmark requirements

CIS Controls Safeguards are not the same thing as the detailed CIS Benchmarks for specific operating systems. A defensible benchmark assessment must select:

1. The exact operating system and release.
2. The CIS Benchmark title and version.
3. The benchmark profile (for example, Level 1 or Level 2, and applicable server/workstation profile).
4. The benchmark recommendation identifier and text.
5. A deterministic test procedure, expected state, evidence source, and applicability/exception handling.
6. Regression fixtures for compliant, non-compliant, not-applicable, and indeterminate states.

The platform-specific implementations below are deliberately partial. Until every applicable recommendation has been assessed with validated evidence, the tool must not label itself CIS Benchmark compliant or calculate a CIS Benchmark compliance percentage.

## Windows 11 CIS Benchmark Level 1 (partial implementation)

The Windows 11-specific recommendation assessment is documented in [CIS-WINDOWS11-LEVEL1.md](CIS-WINDOWS11-LEVEL1.md). The tool selects CIS Windows 11 Enterprise v5.1.1 or Stand-alone v5.0.1 where supported. It emits fourteen recommendation records across account policy and local-account controls: twelve automated and two MANUAL. All other Level 1 recommendations remain unassessed. This partial evidence is not a CIS compliance determination and is excluded from the separate heuristic technical score.

## Windows Server 2022 CIS Benchmark Level 1 (partial implementation)

The role-aware assessment is documented in [CIS-WINDOWS-SERVER-2022-LEVEL1.md](CIS-WINDOWS-SERVER-2022-LEVEL1.md). The implementation selects the domain-joined Member Server or Domain Controller profile for CIS Microsoft Windows Server 2022 Benchmark v5.1.0. It assesses shared account-policy recommendations and a limited Member Server local-account subset; the standalone benchmark and most Level 1 recommendations remain out of scope. See the platform document for exact counts and role-specific omissions.

## Apple macOS CIS Benchmark Level 1 (partial implementation)

The macOS benchmark selection and coverage are documented in [CIS-APPLE-MACOS-LEVEL1.md](CIS-APPLE-MACOS-LEVEL1.md). The current Tahoe 26 v2.0.0 implementation represents 53 recommendations: 29 automated checks and 24 MANUAL reviews, out of the benchmark index's estimated 93 Level 1 items. Only 40 recommendations are not represented by the assessment registry; they remain unassessed, not implicitly passed. Other macOS releases receive MANUAL until their exact benchmark versions and procedures are reviewed.

The separate generic framework crosswalk above remains intentionally narrower than the platform-specific benchmark registry. A CIS Benchmark recommendation result does not automatically create a CIS Controls Safeguard mapping, and neither is proof of organization-wide implementation.
