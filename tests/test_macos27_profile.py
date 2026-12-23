import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
import grc_audit


class MacOS27GoldenGateProfileTests(unittest.TestCase):
    def test_golden_gate_selects_separate_unimplemented_profile(self):
        with patch.object(grc_audit, "run", return_value=(0, "27.0", "")):
            status, metadata, detail = grc_audit.macos_cis_benchmark_metadata()
        self.assertEqual(status, grc_audit.PASS)
        self.assertEqual(metadata["benchmark"], "CIS Apple macOS 27 Golden Gate Benchmark")
        self.assertEqual(metadata["version"], "1.0.0")
        self.assertEqual(metadata["recommendations_total"], 92)
        self.assertEqual(metadata["recommendations_assessed"], 0)
        self.assertEqual(metadata["assessment"], "not_implemented")
        self.assertFalse(metadata["compliance_claim"])
        self.assertIn("coverage is zero", detail)

    def test_golden_gate_never_reuses_tahoe_recommendation_checks(self):
        with patch.object(grc_audit.platform, "system", return_value="Darwin"), \
             patch.object(grc_audit, "macos_cis_benchmark_metadata", return_value=(
                 grc_audit.PASS,
                 {
                     "assessment": "not_implemented",
                     "benchmark": "CIS Apple macOS 27 Golden Gate Benchmark",
                     "version": "1.0.0",
                     "recommendations_total": 92,
                     "recommendations_assessed": 0,
                     "compliance_claim": False,
                 },
                 "No Golden Gate checks are implemented.",
             )), \
             patch.object(grc_audit, "MACOS_CHECKS", []), \
             patch.object(grc_audit, "c_hostname_os", return_value=(grc_audit.INFO, "host")), \
             patch.object(grc_audit, "c_architecture", return_value=(grc_audit.INFO, "arch")), \
             patch.object(grc_audit, "c_admin_privileges", return_value=(grc_audit.INFO, "user")), \
             patch.object(grc_audit, "c_open_ports_localhost", return_value=(grc_audit.INFO, "ports")):
            report = grc_audit.build_results()
        ids = [item["control_id"] for item in report["results"]]
        self.assertIn("CIS-MACOS-27-PROFILE", ids)
        self.assertFalse(any(item["control_id"] in {c.control_id for c in grc_audit.MACOS_CIS_LEVEL1_CHECKS} for item in report["results"]))
        marker = next(item for item in report["results"] if item["control_id"] == "CIS-MACOS-27-PROFILE")
        self.assertEqual(marker["status"], grc_audit.MANUAL)
        self.assertEqual(marker["benchmark"]["recommendations_assessed"], 0)


if __name__ == "__main__":
    unittest.main()
