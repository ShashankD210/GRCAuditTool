import datetime

PASS, WARN, FAIL, INFO, MANUAL = "PASS", "WARN", "FAIL", "INFO", "MANUAL"
# Indicative crosswalks only; these are not certification or complete benchmark mappings.
CONTROL_MAPPINGS = {
    "NET-01": {"mapping_status": "conditional", "cis_controls_v8_1": [], "cis_controls_v8_1_candidates": ["4.4", "4.5"], "nist_csf_2_0": ["PR.IR-01"], "rationale": "Select CIS 4.4 for servers or 4.5 for end-user devices. The tool does not classify asset role or validate the complete default-deny rule set."},
    "ENC-01": {"mapping_status": "conditional", "cis_controls_v8_1": ["3.6"], "nist_csf_2_0": ["PR.DS-01"], "rationale": "CIS 3.6 is scoped to end-user devices containing sensitive data. Device role, sensitive-data presence, and all-volume coverage are not established by every platform check."},
    "LOG-01": {"mapping_status": "partial", "cis_controls_v8_1": ["8.2"], "nist_csf_2_0": ["PR.PS-04"], "rationale": "An enabled local audit subsystem is partial evidence for log generation; it does not verify rule coverage, forwarding, monitoring, or retention."},
    "PATCH-01": {"mapping_status": "partial", "cis_controls_v8_1": ["7.3"], "nist_csf_2_0": ["PR.PS-02"], "rationale": "Update availability/history is a limited patch-management indicator; it does not establish patch-age thresholds, all-software coverage, or deployment SLAs."},
    "ACC-06": {"mapping_status": "indicative", "cis_controls_v8_1": [], "nist_csf_2_0": ["PR.AA-05"], "rationale": "Restricting SSH root login is one access-permission safeguard; it does not prove organization-wide authorization review."},
    "ACC-07": {"mapping_status": "indicative", "cis_controls_v8_1": [], "nist_csf_2_0": ["PR.AA-01"], "rationale": "Local password-aging settings are a limited credential-management indicator and do not assess MFA, password uniqueness, or identity lifecycle."},
    "ACC-03": {"mapping_status": "partial", "cis_controls_v8_1": [], "nist_csf_2_0": ["PR.AA-05"], "rationale": "Local privileged-group enumeration is evidence input only; it does not verify enterprise account inventory, role design, approval, or periodic review."},
    "ACC-04": {"mapping_status": "partial", "cis_controls_v8_1": ["4.3"], "nist_csf_2_0": ["PR.PS-01"], "rationale": "Session-lock settings are a secure-configuration indicator; this check does not consistently verify effective policy or inactivity timeout on every platform."},
    "ACC-05": {"mapping_status": "partial", "cis_controls_v8_1": ["4.7"], "nist_csf_2_0": ["PR.AA-01"], "rationale": "Guest-account state is one default-account indicator; other vendor/default accounts are not inventoried."},
    "EPP-01": {"mapping_status": "partial", "cis_controls_v8_1": ["10.1"], "nist_csf_2_0": ["PR.PS-01"], "rationale": "The check inspects a platform-native anti-malware status signal; it does not establish enterprise-wide deployment, central management, or update health."},
    "EPP-02": {"mapping_status": "partial", "cis_controls_v8_1": ["10.5"], "nist_csf_2_0": ["PR.PS-01"], "rationale": "Gatekeeper and SIP are platform anti-exploitation/integrity indicators; this does not evaluate every applicable exploit-mitigation feature."},
    "MDM-01": {"mapping_status": "none", "cis_controls_v8_1": [], "nist_csf_2_0": [], "rationale": "MDM enrollment is contextual device inventory; it does not establish effective security configuration or a CIS safeguard outcome."},
    "ACC-08": {"mapping_status": "none", "cis_controls_v8_1": [], "nist_csf_2_0": [], "rationale": "Local account and direct admin membership enumeration is contextual inventory; it does not establish authorization approval, nested-group resolution, or an organizational access-control safeguard."},
    "NET-02": {"mapping_status": "none", "cis_controls_v8_1": [], "nist_csf_2_0": [], "rationale": "Loopback-only port reachability is diagnostic context; it is not sufficient evidence for a CIS safeguard or NIST CSF outcome."},
}


class Check:
    def __init__(self, control_id, title, category, func, benchmark=None):
        self.control_id = control_id
        self.title = title
        self.category = category
        self.func = func
        self.benchmark = benchmark or {}

    def run(self):
        try:
            status, detail = self.func()
        except Exception as e:
            status, detail = MANUAL, f"Check could not run; manual verification is required: {e}"
        if status not in (PASS, WARN, FAIL, INFO, MANUAL):
            status, detail = MANUAL, f"Check returned an unsupported status; manual verification is required: {status!r}"
        evidence = {
            "source": self.benchmark.get("evidence_source", "Check-specific native query; see evidence detail"),
            "captured_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        # Optional provenance is emitted only when a check/profile explicitly
        # supplies it; do not infer scope or limitations from a result status.
        for metadata_key in ("evidence_method", "evidence_scope", "evidence_limitations"):
            if self.benchmark.get(metadata_key):
                evidence[metadata_key.removeprefix("evidence_")] = self.benchmark[metadata_key]

        return {
            "control_id": self.control_id,
            "title": self.title,
            "category": self.category,
            "status": status,
            "detail": detail,
            "mappings": CONTROL_MAPPINGS.get(self.control_id, {}),
            "benchmark": self.benchmark,
            "evidence": evidence,
        }
