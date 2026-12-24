import json
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
import grc_audit


class LinuxEvidenceFixtureTests(unittest.TestCase):
    def test_firewall_permission_failure_is_manual(self):
        with patch.object(grc_audit, "which", side_effect=lambda name: name == "ufw"), \
             patch.object(grc_audit, "run", return_value=(1, "", "permission denied")):
            status, _ = grc_audit.linux_firewall()
        self.assertEqual(status, grc_audit.MANUAL)

    def test_firewall_unrecognized_native_output_is_manual(self):
        with patch.object(grc_audit, "which", side_effect=lambda name: name == "ufw"), \
             patch.object(grc_audit, "run", return_value=(0, "Status: maybe", "")):
            status, detail = grc_audit.linux_firewall()
        self.assertEqual(status, grc_audit.MANUAL)
        self.assertIn("Unrecognized", detail)

    def test_firewall_missing_supported_tools_does_not_pass(self):
        with patch.object(grc_audit, "which", return_value=False), \
             patch.object(grc_audit, "run", return_value=(127, "", "command not found")):
            status, _ = grc_audit.linux_firewall()
        self.assertEqual(status, grc_audit.MANUAL)

    def test_disk_encryption_permission_failure_is_manual(self):
        with patch.object(grc_audit, "run", return_value=(1, "", "permission denied")):
            status, _ = grc_audit.linux_disk_encryption()
        self.assertEqual(status, grc_audit.MANUAL)

    def test_disk_encryption_malformed_json_is_manual(self):
        with patch.object(grc_audit, "run", side_effect=[
            (0, "/dev/mapper/root", ""),
            (0, "{not-json", ""),
        ]):
            status, _ = grc_audit.linux_disk_encryption()
        self.assertEqual(status, grc_audit.MANUAL)

    def test_auditd_unavailable_and_unrecognized_output_are_manual(self):
        with patch.object(grc_audit, "which", return_value=False), \
             patch.object(grc_audit, "run", return_value=(1, "unknown", "")):
            status, _ = grc_audit.linux_auditd()
        self.assertEqual(status, grc_audit.MANUAL)

    def test_package_manager_query_failure_is_manual(self):
        with patch.object(grc_audit, "which", side_effect=lambda name: name == "apt"), \
             patch.object(grc_audit, "run", return_value=(100, "", "temporary failure")):
            status, detail = grc_audit.linux_updates_pending()
        self.assertEqual(status, grc_audit.MANUAL)
        self.assertIn("exit code 100", detail)


class WindowsEvidenceFixtureTests(unittest.TestCase):
    def test_defender_query_permission_failure_is_manual(self):
        with patch.object(grc_audit, "_powershell", return_value=(1, "", "access denied")):
            status, _ = grc_audit.windows_defender()
        self.assertEqual(status, grc_audit.MANUAL)

    def test_pending_update_negative_count_is_manual(self):
        payload = {"result_code": 2, "count": -1, "titles": []}
        with patch.object(grc_audit, "_powershell", return_value=(0, json.dumps(payload), "")):
            status, _ = grc_audit.windows_updates()
        self.assertEqual(status, grc_audit.MANUAL)

    def test_pending_update_command_timeout_or_failure_is_manual(self):
        with patch.object(grc_audit, "_powershell", return_value=(1, "", "timeout")):
            status, _ = grc_audit.windows_updates()
        self.assertEqual(status, grc_audit.MANUAL)


class MacOSEvidenceFixtureTests(unittest.TestCase):
    def test_firewall_permission_failure_is_manual(self):
        with patch.object(grc_audit, "run", return_value=(1, "", "operation not permitted")):
            status, _ = grc_audit.macos_firewall()
        self.assertEqual(status, grc_audit.MANUAL)

    def test_filevault_unavailable_command_is_manual(self):
        with patch.object(grc_audit, "run", return_value=(127, "", "command not found")):
            status, _ = grc_audit.macos_filevault()
        self.assertEqual(status, grc_audit.MANUAL)

    def test_gatekeeper_malformed_output_is_not_pass(self):
        with patch.object(grc_audit, "run", return_value=(0, "unexpected native response", "")):
            status, detail = grc_audit.macos_gatekeeper()
        self.assertEqual(status, grc_audit.MANUAL)
        self.assertIn("unrecognized state", detail)

    def test_explicitly_disabled_gatekeeper_is_fail(self):
        with patch.object(grc_audit, "run", return_value=(0, "assessments disabled", "")):
            status, _ = grc_audit.macos_gatekeeper()
        self.assertEqual(status, grc_audit.FAIL)

    def test_managed_preference_permission_failure_is_manual(self):
        with patch.object(grc_audit, "run", return_value=(1, "", "permission denied")):
            status, _ = grc_audit._macos_preference_bool("/Library/Preferences/example", "ExampleEnabled")
        self.assertEqual(status, grc_audit.MANUAL)

    def test_managed_preference_malformed_value_is_manual(self):
        with patch.object(grc_audit, "run", return_value=(0, "maybe", "")):
            status, _ = grc_audit._macos_preference_bool("/Library/Preferences/example", "ExampleEnabled")
        self.assertEqual(status, grc_audit.MANUAL)


if __name__ == "__main__":
    unittest.main()
