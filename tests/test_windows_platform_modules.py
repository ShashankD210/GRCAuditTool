import os
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from core.models import FAIL, INFO, MANUAL, PASS
from platforms.windows.firewall import windows_firewall_status_check
from platforms.windows.defender import windows_defender_status_check
from platforms.windows.updates import pending_windows_updates_check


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


class WindowsDefenderModuleTests(unittest.TestCase):
    def check(self, payload, rc=0, output=None):
        response = output if output is not None else __import__("json").dumps(payload)
        powershell = Mock(return_value=(rc, response, ""))
        result = windows_defender_status_check(
            powershell, passed=PASS, failed=FAIL, info=INFO, manual=MANUAL
        )
        powershell.assert_called_once()
        self.assertEqual(powershell.call_args.kwargs, {"timeout": 20})
        return result

    def test_defender_enabled_passes(self):
        result = self.check({"defender_enabled": True, "third_party": [], "third_party_unknown": []})
        self.assertEqual(result[0], PASS)

    def test_active_third_party_antivirus_is_informational(self):
        result = self.check({"defender_enabled": False, "third_party": ["Example AV"], "third_party_unknown": []})
        self.assertEqual(result[0], INFO)
        self.assertIn("Example AV", result[1])

    def test_disabled_defender_without_third_party_fails(self):
        result = self.check({"defender_enabled": False, "third_party": [], "third_party_unknown": []})
        self.assertEqual(result[0], FAIL)

    def test_ambiguous_third_party_state_is_manual(self):
        result = self.check({"defender_enabled": None, "third_party": [], "third_party_unknown": ["Unknown AV"]})
        self.assertEqual(result[0], MANUAL)

    def test_unknown_protection_provider_is_manual(self):
        result = self.check({"defender_enabled": None, "third_party": [], "third_party_unknown": []})
        self.assertEqual(result[0], MANUAL)

    def test_command_failure_is_manual(self):
        result = self.check({}, rc=1, output="")
        self.assertEqual(result[0], MANUAL)

    def test_malformed_json_is_manual(self):
        result = self.check({}, output="{not-json")
        self.assertEqual(result[0], MANUAL)

    def test_non_object_json_is_manual(self):
        result = self.check({}, output="[]")
        self.assertEqual(result[0], MANUAL)


class WindowsUpdatesModuleTests(unittest.TestCase):
    def check(self, payload, rc=0, output=None):
        import json
        response = output if output is not None else json.dumps(payload)
        powershell = Mock(return_value=(rc, response, ""))
        result = pending_windows_updates_check(
            powershell, passed=PASS, warning="WARN", manual=MANUAL
        )
        powershell.assert_called_once()
        self.assertEqual(powershell.call_args.kwargs, {"timeout": 60})
        self.assertIn('IsInstalled=0 and IsHidden=0', powershell.call_args.args[0])
        return result

    def test_no_pending_updates_passes(self):
        result = self.check({"result_code": 2, "count": 0, "titles": []})
        self.assertEqual(result[0], PASS)

    def test_pending_updates_warn_and_include_sample_titles(self):
        result = self.check({"result_code": 2, "count": 2, "titles": ["Security update", "Cumulative update"]})
        self.assertEqual(result[0], "WARN")
        self.assertIn("2 applicable update(s)", result[1])
        self.assertIn("Security update", result[1])

    def test_pending_updates_without_titles_still_warn(self):
        result = self.check({"result_code": 2, "count": 1, "titles": []})
        self.assertEqual(result[0], "WARN")
        self.assertNotIn("Examples:", result[1])

    def test_single_title_string_is_handled_as_one_title(self):
        result = self.check({"result_code": 2, "count": 1, "titles": "Security update"})
        self.assertIn("Security update", result[1])

    def test_incomplete_search_is_manual(self):
        result = self.check({"result_code": 3, "count": 0, "titles": []})
        self.assertEqual(result[0], MANUAL)

    def test_command_failure_is_manual(self):
        result = self.check({}, rc=1, output="")
        self.assertEqual(result[0], MANUAL)

    def test_empty_output_is_manual(self):
        result = self.check({}, output="")
        self.assertEqual(result[0], MANUAL)

    def test_malformed_json_is_manual(self):
        result = self.check({}, output="{not-json")
        self.assertEqual(result[0], MANUAL)

    def test_non_object_json_is_manual(self):
        result = self.check({}, output="[]")
        self.assertEqual(result[0], MANUAL)

    def test_negative_count_is_manual(self):
        result = self.check({"result_code": 2, "count": -1, "titles": []})
        self.assertEqual(result[0], MANUAL)

    def test_invalid_title_shape_is_manual(self):
        result = self.check({"result_code": 2, "count": 1, "titles": {"title": "x"}})
        self.assertEqual(result[0], MANUAL)


if __name__ == "__main__":
    unittest.main()
