# CIS Microsoft Windows Server 2022 — Level 1 assessment

## Benchmark and profile selection

The current CIS catalogue lists **CIS Microsoft Windows Server 2022 Benchmark v5.1.0** and a separate **Windows Server 2022 Stand-alone Benchmark v2.0.1**. The v5.1.0 benchmark is role-specific. Its Level 1 profiles are:

- **Level 1 - Member Server** — Windows Server 2022 domain member that is not a domain controller.
- **Level 1 - Domain Controller** — Windows Server 2022 domain controller.

The tool reads the Windows product/build from the version registry and Win32_ComputerSystem.DomainRole to select the role. DomainRole 3 selects Member Server; 4 or 5 selects Domain Controller. A standalone/workgroup Server 2022 host (DomainRole 2) is reported as MANUAL and is not silently evaluated against the domain-joined benchmark. The separate Stand-alone benchmark requires its own implementation and is not covered here.

Official benchmark catalogue: https://www.cisecurity.org/benchmark/microsoft_windows_server

## Implemented recommendation coverage

This implementation assesses shared account-policy recommendations in sections 1.1 and 1.2, plus a small Member Server local-account subset in section 2.3.1. It is a partial technical assessment, not a full Level 1 assessment.

| Recommendation | Requirement | Evidence | Member Server | Domain Controller |
|---|---|---|---|---|
| 1.1.1 | Enforce password history: 24 or more | Effective security policy export | Automated | Automated |
| 1.1.2 | Maximum password age: 1–365 days | Effective security policy export | Automated | Automated |
| 1.1.3 | Minimum password age: at least 1 day | Effective security policy export | Automated | Automated |
| 1.1.4 | Minimum password length: at least 14 | Effective security policy export | Automated | Automated |
| 1.1.5 | Password complexity enabled | Effective security policy export | Automated | Automated |
| 1.1.6 | Relax minimum password length limits enabled | SAM policy registry value | Automated | Automated |
| 1.1.7 | Reversible password encryption disabled | Effective security policy export | Automated | Automated |
| 1.2.1 | Account lockout duration: at least 15 minutes | Effective security policy export | Automated | Automated |
| 1.2.2 | Account lockout threshold: 1–5 invalid attempts | Effective security policy export | Automated | Automated |
| 1.2.3 | Allow Administrator account lockout enabled | Manual effective policy review | MANUAL (Member Server only) | Not applicable |
| 1.2.4 | Reset account lockout counter after at least 15 minutes | Effective security policy export | Automated | Automated |
| 2.3.1.1 | Guest account status disabled | Read-only local Guest account query | Automated (Member Server only) | Not assessed |
| 2.3.1.2 | Limit local account use of blank passwords to console logon only enabled | LSA registry value | Automated (Member Server only) | Not assessed |
| 2.3.1.3 | Configure Accounts: Rename administrator account | Manual effective policy review | MANUAL | Not assessed |

The Member Server profile currently emits 14 recommendation records: 12 automated and two MANUAL (1.2.3 and 2.3.1.3). The Domain Controller profile emits 10 automated shared account-policy recommendations; Member Server local-account recommendations are not included in that profile's results.

## Evidence collection and limitations

The checks reuse the read-only secedit /export and registry evidence collection. The Member Server local-account checks also query the built-in Guest account and the LSA LimitBlankPasswordUse registry value. No security settings are applied or remediated. Temporary export files are deleted after parsing.

- The tool does not yet assess the remaining Level 1 recommendations in sections 2–N, including the role-specific user-rights assignments, audit policy, most security options, services, and DC-specific controls. The Domain Controller profile currently includes only the ten shared account-policy recommendations; its section 2.3.1 account settings are not assessed.
- The domain role is inferred from the local Win32_ComputerSystem.DomainRole; the tool does not verify that Group Policy processing is healthy or that the observed effective settings are sourced from the expected domain GPO.
- A Windows Server 2022 standalone/workgroup host is not assessed by this domain-joined benchmark; the separate CIS Stand-alone v2.0.1 profile is out of scope.
- No CIS compliance percentage or compliance claim is produced.

## Status semantics

- **PASS**: observed evidence meets the implemented recommendation threshold.
- **FAIL**: a readable value does not meet the threshold.
- **MANUAL**: evidence is missing/unreadable, profile selection is uncertain, or the recommendation requires human review.
- Recommendations not included in the table above are **not assessed**, not implicitly passed.
