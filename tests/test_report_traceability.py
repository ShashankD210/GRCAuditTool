import datetime
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
import grc_audit


class ReportEvidenceTraceabilityTests(unittest.TestCase):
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

    def test_html_report_renders_and_escapes_evidence_metadata(self):
        report = {
            "hostname": "trace-host", "platform": "Linux", "generated_utc": "2026-12-23T12:00:00+00:00", "version": grc_audit.VERSION, "score_percent": None,
            "assessment_coverage_percent": 0,
            "status_counts": {"PASS": 0, "WARN": 0, "FAIL": 0, "INFO": 1, "MANUAL": 0},
            "framework_metadata": {"cis_benchmarks": {"assessment": "not_applicable"}},
            "results": [{
                "control_id": "TRACE-01", "title": "Traceable check", "category": "Tests",
                "status": grc_audit.INFO, "detail": "fixture", "mappings": {},
                "evidence": {"source": "<script>source</script>", "captured_at_utc": "2026-12-23T12:00:00+00:00"},
            }],
        }
        rendered = grc_audit.render_html(report)
        self.assertIn("Evidence source:", rendered)
        self.assertIn("2026-12-23T12:00:00+00:00", rendered)
        self.assertIn("&lt;script&gt;source&lt;/script&gt;", rendered)
        self.assertNotIn("<script>source</script>", rendered)


if __name__ == "__main__":
    unittest.main()
