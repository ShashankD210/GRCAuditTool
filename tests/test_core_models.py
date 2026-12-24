import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

import grc_audit
from core.models import Check as CoreCheck
from core.models import CONTROL_MAPPINGS as CORE_CONTROL_MAPPINGS


class CoreModelExtractionTests(unittest.TestCase):
    def test_legacy_imports_preserve_model_identity(self):
        self.assertIs(grc_audit.Check, CoreCheck)
        self.assertIs(grc_audit.CONTROL_MAPPINGS, CORE_CONTROL_MAPPINGS)

    def test_check_output_keeps_existing_shape_and_evidence(self):
        check = CoreCheck(
            "NET-01", "Firewall", "Network",
            lambda: (grc_audit.PASS, "fixture evidence"),
        )
        with patch("core.models.datetime.datetime") as clock:
            clock.now.return_value.isoformat.return_value = "2026-12-24T00:00:00+00:00"
            result = check.run()
        self.assertEqual(
            set(result),
            {"control_id", "title", "category", "status", "detail", "mappings", "benchmark", "evidence"},
        )
        self.assertEqual(result["control_id"], "NET-01")
        self.assertEqual(result["status"], grc_audit.PASS)
        self.assertEqual(result["detail"], "fixture evidence")
        self.assertEqual(result["mappings"], grc_audit.CONTROL_MAPPINGS["NET-01"])
        self.assertEqual(result["evidence"]["captured_at_utc"], "2026-12-24T00:00:00+00:00")

    def test_exception_and_unknown_status_still_require_manual_review(self):
        exception_check = CoreCheck("TEST-EX", "Exception", "Test", lambda: 1 / 0)
        unknown_check = CoreCheck("TEST-STATUS", "Unknown", "Test", lambda: ("UNKNOWN", "raw"))
        self.assertEqual(exception_check.run()["status"], grc_audit.MANUAL)
        self.assertEqual(unknown_check.run()["status"], grc_audit.MANUAL)


if __name__ == "__main__":
    unittest.main()
