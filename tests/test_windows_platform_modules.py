import os
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from core.models import FAIL, MANUAL, PASS
from platforms.windows.firewall import windows_firewall_status_check


class WindowsFirewallModuleTests(unittest.TestCase):
    def check(self, result):
        run = Mock(return_value=result)
        outcome = windows_firewall_status_check(
            run, passed=PASS, failed=FAIL, manual=MANUAL
        )
        return run, outcome

    def test_all_profiles_on_passes(self):
        run, result = self.check((
            0,
            "Domain Profile:\\nState ON\\nPrivate Profile:\\nState ON\\nPublic Profile:\\nState ON",
            "",
        ))
        self.assertEqual(result[0], PASS)
        run.assert_called_once_with("netsh advfirewall show allprofiles state")

    def test_any_profile_off_fails(self):
        _, result = self.check((
            0,
            "Domain Profile:\\nState ON\\nPrivate Profile:\\nState OFF\\nPublic Profile:\\nState ON",
            "",
        ))
        self.assertEqual(result[0], FAIL)

    def test_command_failure_is_manual(self):
        _, result = self.check((1, "", "access denied"))
        self.assertEqual(result[0], MANUAL)

    def test_unrecognized_output_is_manual(self):
        _, result = self.check((0, "Firewall profile data unavailable", ""))
        self.assertEqual(result[0], MANUAL)

    def test_empty_output_is_manual(self):
        _, result = self.check((0, "", ""))
        self.assertEqual(result[0], MANUAL)


if __name__ == "__main__":
    unittest.main()
