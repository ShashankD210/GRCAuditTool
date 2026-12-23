import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
import grc_audit


class MacOSMDMEnrollmentEvidenceTests(unittest.TestCase):
    def test_enrolled_state_is_contextual_info_not_policy_pass(self):
        with patch.object(grc_audit, "run", return_value=(
            0, "Enrolled via DEP: Yes\nMDM enrollment: Yes", ""
        )) as mocked:
            status, detail = grc_audit.macos_mdm_enrollment_status()
        self.assertEqual(status, grc_audit.INFO)
        self.assertIn("does not prove", detail)
        self.assertEqual(mocked.call_args.args[0], [
            "/usr/bin/profiles", "status", "-type", "enrollment"
        ])

    def test_explicitly_unenrolled_state_is_contextual_info(self):
        with patch.object(grc_audit, "run", return_value=(
            0, "Enrolled via DEP: No\nMDM enrollment: No", ""
        )):
            status, detail = grc_audit.macos_mdm_enrollment_status()
        self.assertEqual(status, grc_audit.INFO)
        self.assertIn("no MDM enrollment", detail)

    def test_unreadable_or_ambiguous_enrollment_is_manual(self):
        for result in ((1, "", "permission denied"), (0, "Enrollment status unknown", "")):
            with patch.object(grc_audit, "run", return_value=result):
                self.assertEqual(grc_audit.macos_mdm_enrollment_status()[0], grc_audit.MANUAL)

    def test_enrollment_check_is_registered_as_context_only(self):
        check = next(item for item in grc_audit.MACOS_CHECKS if item.control_id == "MDM-01")
        self.assertEqual(check.benchmark, {})
        with patch.object(grc_audit, "run", return_value=(0, "MDM enrollment: Yes", "")):
            self.assertEqual(check.run()["status"], grc_audit.INFO)


if __name__ == "__main__":
    unittest.main()
