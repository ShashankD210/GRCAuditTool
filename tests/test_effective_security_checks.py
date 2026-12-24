import json
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
import grc_audit


class EffectiveSshConfigurationTests(unittest.TestCase):
    @patch.object(grc_audit, "which", return_value=True)
    @patch.object(grc_audit, "run", return_value=(0, "permitrootlogin no\npasswordauthentication yes", ""))
    def test_sshd_effective_no_is_pass_and_uses_connection_context(self, mocked_run, _which):
        status, detail = grc_audit.linux_root_login_ssh()
        self.assertEqual(status, grc_audit.PASS)
        self.assertIn("effective ssh", detail.lower())
        self.assertEqual(
            mocked_run.call_args.args[0],
            ["sshd", "-T", "-C", "user=root,host=localhost,addr=127.0.0.1"],
        )

    @patch.object(grc_audit, "which", return_value=True)
    @patch.object(grc_audit, "run", return_value=(0, "permitrootlogin yes", ""))
    def test_sshd_effective_yes_is_fail(self, _run, _which):
        status, _ = grc_audit.linux_root_login_ssh()
        self.assertEqual(status, grc_audit.FAIL)

    @patch.object(grc_audit, "which", return_value=True)
    @patch.object(grc_audit, "run", return_value=(255, "", "Permission denied"))
    def test_sshd_query_failure_is_manual(self, _run, _which):
        status, detail = grc_audit.linux_root_login_ssh()
        self.assertEqual(status, grc_audit.MANUAL)
        self.assertIn("Permission denied", detail)

    @patch.object(grc_audit, "which", return_value=True)
    @patch.object(grc_audit, "run", return_value=(0, "unexpected output", ""))
    def test_sshd_malformed_output_is_manual(self, _run, _which):
        status, _ = grc_audit.linux_root_login_ssh()
        self.assertEqual(status, grc_audit.MANUAL)


class WindowsAntivirusEvidenceTests(unittest.TestCase):
    def query(self, payload, rc=0):
        return patch.object(grc_audit, "_powershell", return_value=(rc, json.dumps(payload), ""))

    def test_defender_enabled_is_pass(self):
        with self.query({"defender_enabled": True, "third_party": [], "third_party_unknown": []}):
            status, _ = grc_audit.windows_defender()
        self.assertEqual(status, grc_audit.PASS)

    def test_active_third_party_antivirus_is_not_a_defender_failure(self):
        with self.query({"defender_enabled": False, "third_party": ["Example AV"], "third_party_unknown": []}):
            status, detail = grc_audit.windows_defender()
        self.assertEqual(status, grc_audit.INFO)
        self.assertIn("Example AV", detail)

    def test_no_active_antivirus_is_fail(self):
        with self.query({"defender_enabled": False, "third_party": [], "third_party_unknown": []}):
            status, _ = grc_audit.windows_defender()
        self.assertEqual(status, grc_audit.FAIL)

    def test_unknown_third_party_state_is_manual(self):
        with self.query({"defender_enabled": False, "third_party": [], "third_party_unknown": ["Example AV"]}):
            status, _ = grc_audit.windows_defender()
        self.assertEqual(status, grc_audit.MANUAL)

    def test_malformed_antivirus_inventory_is_manual(self):
        with patch.object(grc_audit, "_powershell", return_value=(0, "not-json", "")):
            status, _ = grc_audit.windows_defender()
        self.assertEqual(status, grc_audit.MANUAL)


class WindowsPendingUpdateEvidenceTests(unittest.TestCase):
    def test_no_pending_updates_is_pass(self):
        payload = {"result_code": 2, "count": 0, "titles": []}
        with patch.object(grc_audit, "_powershell", return_value=(0, json.dumps(payload), "")):
            status, detail = grc_audit.windows_updates()
        self.assertEqual(status, grc_audit.PASS)
        self.assertIn("no applicable", detail)

    def test_pending_updates_are_warn(self):
        payload = {"result_code": 2, "count": 2, "titles": ["Security Update", "Cumulative Update"]}
        with patch.object(grc_audit, "_powershell", return_value=(0, json.dumps(payload), "")):
            status, detail = grc_audit.windows_updates()
        self.assertEqual(status, grc_audit.WARN)
        self.assertIn("2 applicable", detail)
        self.assertIn("Security Update", detail)

    def test_failed_update_search_is_manual(self):
        payload = {"result_code": 3, "count": 0, "titles": []}
        with patch.object(grc_audit, "_powershell", return_value=(0, json.dumps(payload), "")):
            status, _ = grc_audit.windows_updates()
        self.assertEqual(status, grc_audit.MANUAL)

    def test_unavailable_update_agent_is_manual(self):
        with patch.object(grc_audit, "_powershell", return_value=(1, "", "COM unavailable")):
            status, _ = grc_audit.windows_updates()
        self.assertEqual(status, grc_audit.MANUAL)

    def test_malformed_update_search_is_manual(self):
        with patch.object(grc_audit, "_powershell", return_value=(0, "not-json", "")):
            status, _ = grc_audit.windows_updates()
        self.assertEqual(status, grc_audit.MANUAL)


if __name__ == "__main__":
    unittest.main()
