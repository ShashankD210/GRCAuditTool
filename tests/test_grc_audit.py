import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
import grc_audit


class LinuxFirewallTests(unittest.TestCase):
    @patch.object(grc_audit, "which", side_effect=lambda name: name == "ufw")
    @patch.object(grc_audit, "run", return_value=(0, "Status: inactive", ""))
    def test_ufw_inactive_is_failure(self, _run, _which):
        status, detail = grc_audit.linux_firewall()
        self.assertEqual(status, grc_audit.FAIL)
        self.assertIn("not active", detail)

    @patch.object(grc_audit, "which", side_effect=lambda name: name == "ufw")
    @patch.object(grc_audit, "run", return_value=(0, "Status: active", ""))
    def test_ufw_active_is_pass(self, _run, _which):
        status, _ = grc_audit.linux_firewall()
        self.assertEqual(status, grc_audit.PASS)

    @patch.object(grc_audit, "which", side_effect=lambda name: name == "firewall-cmd")
    @patch.object(grc_audit, "run", return_value=(252, "not running", ""))
    def test_firewalld_not_running_is_failure(self, _run, _which):
        status, detail = grc_audit.linux_firewall()
        self.assertEqual(status, grc_audit.FAIL)
        self.assertIn("not running", detail)

    @patch.object(grc_audit, "which", side_effect=lambda name: name == "firewall-cmd")
    @patch.object(grc_audit, "run", return_value=(0, "running", ""))
    def test_firewalld_running_is_pass(self, _run, _which):
        status, _ = grc_audit.linux_firewall()
        self.assertEqual(status, grc_audit.PASS)

    @patch.object(grc_audit, "which", side_effect=lambda name: name == "ufw")
    @patch.object(grc_audit, "run", return_value=(1, "", "permission denied"))
    def test_ufw_command_error_is_manual_not_pass(self, _run, _which):
        status, _ = grc_audit.linux_firewall()
        self.assertEqual(status, grc_audit.MANUAL)


class AuditContextTests(unittest.TestCase):
    @patch.object(grc_audit, "is_admin", return_value=True)
    def test_elevated_context_is_not_scored(self, _is_admin):
        status, _ = grc_audit.c_admin_privileges()
        self.assertEqual(status, grc_audit.INFO)

    @patch.object(grc_audit, "is_admin", return_value=False)
    def test_standard_context_is_not_scored(self, _is_admin):
        status, _ = grc_audit.c_admin_privileges()
        self.assertEqual(status, grc_audit.INFO)


if __name__ == "__main__":
    unittest.main()
