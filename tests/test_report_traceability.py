import datetime
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
import grc_audit


class ReportEvidenceTraceabilityTests(unittest.TestCase):
    def test_linux_native_checks_declare_verified_evidence_provenance(self):
        expected_controls = {"NET-01", "ENC-01", "LOG-01", "PATCH-01", "ACC-06", "ACC-07", "ACC-03"}
        checks = {
            check.control_id: check
            for check in grc_audit.LINUX_CHECKS
            if check.control_id in expected_controls
        }
        self.assertEqual(set(checks), expected_controls)
        for control_id, check in checks.items():
            with self.subTest(control_id=control_id):
                self.assertTrue(check.benchmark.get("evidence_source"))
                self.assertTrue(check.benchmark.get("evidence_method"))
                self.assertTrue(check.benchmark.get("evidence_scope"))
                self.assertTrue(check.benchmark.get("evidence_limitations"))

    def test_windows_native_checks_declare_verified_evidence_provenance(self):
        expected_controls = {"NET-01", "ENC-01", "EPP-01", "PATCH-01", "ACC-05", "ACC-03", "ACC-04"}
        checks = {
            check.control_id: check
            for check in grc_audit.WINDOWS_CHECKS
            if check.control_id in expected_controls
        }
        self.assertEqual(set(checks), expected_controls)
        for control_id, check in checks.items():
            with self.subTest(control_id=control_id):
                self.assertTrue(check.benchmark.get("evidence_source"))
                self.assertTrue(check.benchmark.get("evidence_method"))
                self.assertTrue(check.benchmark.get("evidence_scope"))
                self.assertTrue(check.benchmark.get("evidence_limitations"))

    def test_macos_cis_checks_declare_scoped_provenance(self):
        self.assertTrue(grc_audit.MACOS_CIS_LEVEL1_CHECKS)
        automated = next(
            check for check in grc_audit.MACOS_CIS_LEVEL1_CHECKS
            if check.benchmark["evidence_source"].startswith("/usr/")
        )
        manual = next(
            check for check in grc_audit.MACOS_CIS_LEVEL1_CHECKS
            if check.benchmark["evidence_source"].startswith("Manual review")
        )
        self.assertIn("Read-only execution", automated.benchmark["evidence_method"])
        self.assertIn("Manual reviewer inspection", manual.benchmark["evidence_method"])
        for check in grc_audit.MACOS_CIS_LEVEL1_CHECKS:
            expected_method = (
                "Manual reviewer inspection"
                if check.benchmark["evidence_source"].startswith("Manual ")
                else "Read-only execution"
            )
            self.assertIn(expected_method, check.benchmark["evidence_method"])
            with self.subTest(control_id=check.control_id):
                self.assertTrue(check.benchmark.get("evidence_source"))
                self.assertTrue(check.benchmark.get("evidence_method"))
                self.assertTrue(check.benchmark.get("evidence_scope"))
                self.assertTrue(check.benchmark.get("evidence_limitations"))

    def test_windows_cis_policy_helpers_declare_scoped_provenance(self):
        checks = (
            grc_audit.WINDOWS_CIS_LEVEL1_ACCOUNT_POLICY_CHECKS
            + grc_audit.WINDOWS_SERVER_2022_CIS_LEVEL1_CHECKS
            + grc_audit.WINDOWS_SERVER_2022_CIS_LEVEL1_MEMBER_CHECKS
        )
        for check in checks:
            with self.subTest(control_id=check.control_id):
                self.assertTrue(check.benchmark.get("evidence_source"))
                self.assertTrue(check.benchmark.get("evidence_method"))
                self.assertTrue(check.benchmark.get("evidence_scope"))
                self.assertTrue(check.benchmark.get("evidence_limitations"))

    def test_check_result_contains_timestamped_evidence_source(self):
        check = grc_audit.Check(
            "TRACE-01", "Traceable check", "Tests",
            lambda: (grc_audit.INFO, "read-only fixture"),
            benchmark={"evidence_source": "fixture command"},
        )
        result = check.run()
        self.assertEqual(result["evidence"]["source"], "fixture command")
        captured = datetime.datetime.fromisoformat(result["evidence"]["captured_at_utc"])
        self.assertIsNotNone(captured.tzinfo)

    def test_explicit_provenance_metadata_is_preserved_without_inference(self):
        check = grc_audit.Check(
            "TRACE-02", "Scoped check", "Tests",
            lambda: (grc_audit.PASS, "observed fixture"),
            benchmark={
                "evidence_source": "fixture command",
                "evidence_method": "read-only command",
                "evidence_scope": "current system profile",
                "evidence_limitations": "does not inspect per-user overrides",
            },
        )
        evidence = check.run()["evidence"]
        self.assertEqual(evidence["method"], "read-only command")
        self.assertEqual(evidence["scope"], "current system profile")
        self.assertEqual(evidence["limitations"], "does not inspect per-user overrides")

    def test_unspecified_provenance_is_not_invented(self):
        check = grc_audit.Check(
            "TRACE-03", "Unspecified check", "Tests",
            lambda: (grc_audit.MANUAL, "manual review"),
        )
        evidence = check.run()["evidence"]
        self.assertNotIn("method", evidence)
        self.assertNotIn("scope", evidence)
        self.assertNotIn("limitations", evidence)

    def test_html_report_renders_and_escapes_evidence_metadata(self):
        report = {
            "hostname": "trace-host", "platform": "Linux", "generated_utc": "2026-12-23T12:00:00+00:00", "version": grc_audit.VERSION, "score_percent": None,
            "assessment_coverage_percent": 0,
            "status_counts": {"PASS": 0, "WARN": 0, "FAIL": 0, "INFO": 1, "MANUAL": 0},
            "framework_metadata": {"cis_benchmarks": {"assessment": "not_applicable"}},
            "results": [{
                "control_id": "TRACE-01", "title": "Traceable check", "category": "Tests",
                "status": grc_audit.INFO, "detail": "fixture", "mappings": {},
                "evidence": {
                    "source": "<script>source</script>",
                    "captured_at_utc": "2026-12-23T12:00:00+00:00",
                    "method": "<script>method</script>",
                    "scope": "current system",
                    "limitations": "not all user profiles",
                },
            }],
        }
        rendered = grc_audit.render_html(report)
        self.assertIn("Evidence source:", rendered)
        self.assertIn("2026-12-23T12:00:00+00:00", rendered)
        self.assertIn("&lt;script&gt;source&lt;/script&gt;", rendered)
        self.assertNotIn("<script>source</script>", rendered)
        self.assertIn("Evidence method:", rendered)
        self.assertIn("&lt;script&gt;method&lt;/script&gt;", rendered)
        self.assertNotIn("<script>method</script>", rendered)
        self.assertIn("Evidence scope: current system", rendered)
        self.assertIn("Evidence limitations: not all user profiles", rendered)


if __name__ == "__main__":
    unittest.main()
