# CIS Microsoft Windows 11 — Level 1 assessment

## Selected benchmark editions

The tool identifies the Windows edition from the local Windows version registry and selects the matching current CIS benchmark:

| Windows edition ID | Benchmark | Version | Profile |
|---|---|---:|---|
| Enterprise / EnterpriseN / EnterpriseS / EnterpriseG | CIS Microsoft Windows 11 Enterprise Benchmark | 5.1.1 | Level 1 |
| Core / CoreN / Professional / ProfessionalN / ProfessionalEducation / ProfessionalWorkstation | CIS Microsoft Windows 11 Stand-alone Benchmark | 5.0.1 | Level 1 |

The official CIS Windows Desktop benchmark catalogue lists both editions and versions: https://www.cisecurity.org/benchmark/microsoft_windows_desktop. If the edition cannot be mapped safely, or the detected build is not Windows 11, the tool reports MANUAL and does not silently choose a benchmark.

## Implemented recommendation coverage

The tool evaluates fourteen account-policy recommendations across sections 1.1, 1.2, and 2.3.1. Twelve are automated; recommendations 1.2.3 and 2.3.1.3 are explicitly MANUAL because they require administrator-account and domain-aware policy review.

| Recommendation | Requirement | Evidence source |
|---|---|---|
| 1.1.1 | Password history: 24 or more | Effective local security policy export |
| 1.1.2 | Maximum password age: 1–365 days | Effective local security policy export |
| 1.1.3 | Minimum password age: at least 1 day | Effective local security policy export |
| 1.1.4 | Minimum password length: at least 14 | Effective local security policy export |
| 1.1.5 | Password complexity enabled | Effective local security policy export |
| 1.1.6 | Relax minimum password length limits enabled | SAM policy registry value |
| 1.1.7 | Reversible password encryption disabled | Effective local security policy export |
| 1.2.1 | Account lockout duration: at least 15 minutes | Effective local security policy export |
| 1.2.2 | Account lockout threshold: 1–5 invalid attempts | Effective local security policy export |
| 1.2.3 | Allow Administrator account lockout enabled | Manual local/domain policy review |
| 1.2.4 | Reset account lockout counter after at least 15 minutes | Effective local security policy export |
| 2.3.1.1 | Built-in Guest account disabled | `net user Guest` |
| 2.3.1.2 | Blank-password local accounts limited to console logon | Effective local security policy export |
| 2.3.1.3 | Rename Administrator account policy configured | Manual local/domain policy review |

The duration and reset-counter checks also validate that the lockout duration is not shorter than the reset interval when both values are readable.

The checks use a read-only `secedit /export` operation and a registry read. CI also runs a live Windows-host smoke test of the export/parser on a Windows runner. They do not apply, remediate, or change security policy. The exported temporary file is deleted after parsing. The account-lockout checks do not validate whether local settings are overridden by domain Group Policy or MDM; central policy provenance remains a manual evidence task. Some policy values may be governed by domain Group Policy or MDM; the effective local export is evidence of the locally effective policy at audit time, but centrally managed policy provenance is not established.

## Status semantics

- PASS: the observed effective value satisfies the recommendation threshold.
- FAIL: the observed value is readable and does not satisfy the threshold.
- MANUAL: the query failed, the value was missing/unparseable, or the edition/profile could not be safely selected.

The fourteen recommendation records are included in the detailed report and JSON evidence (twelve automated and two manual). They are excluded from the tool's separate heuristic technical score so that partial CIS Benchmark coverage cannot inflate or depress that unrelated score.

## Important coverage limitation

Only recommendations 1.1.1–1.1.7, 1.2.1, 1.2.2, 1.2.4, 2.3.1.1, and 2.3.1.2 are automated; 1.2.3 and 2.3.1.3 are marked MANUAL. All other Windows 11 Level 1 recommendations are **not assessed**. The report explicitly records this limitation and does not calculate a CIS Benchmark compliance percentage or make a CIS compliance claim. A full Level 1 assessment requires a recommendation-by-recommendation implementation, applicability handling, evidence validation, and regression fixtures.

The official CIS Benchmark PDF and its recommendation rationale/audit/remediation instructions remain authoritative. Obtain the benchmark from CIS: https://www.cisecurity.org/benchmark/microsoft_windows_desktop.
