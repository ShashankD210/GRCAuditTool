import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

import grc_audit
from reports.html import render_html as module_render_html


class ReportModuleExtractionTests(unittest.TestCase):
    def test_legacy_renderer_import_is_compatible(self):
        self.assertIs(grc_audit.render_html, module_render_html)

    def test_renderer_handles_empty_result_collection(self):
        report = {
            "hostname": "fixture-host",
            "platform": "Linux",
            "generated_utc": "2026-12-24T00:00:00+00:00",
            "version": grc_audit.VERSION,
            "score_percent": None,
            "assessment_coverage_percent": 0,
            "status_counts": {"PASS": 0, "WARN": 0, "FAIL": 0, "INFO": 0, "MANUAL": 0},
            "framework_metadata": {"cis_benchmarks": {"assessment": "not_applicable"}},
            "results": [],
        }
        rendered = module_render_html(report)
        self.assertIn("<title>GRC Audit Report", rendered)
        self.assertIn("Assessment coverage: 0%", rendered)


if __name__ == "__main__":
    unittest.main()
