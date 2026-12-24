import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from platforms.macos.updates import (
    macos_preference_bool,
    security_response_preferences_check,
    software_updates_installed,
)


class MacOSSoftwareUpdateModuleTests(unittest.TestCase):
    def test_no_pending_updates_passes_and_uses_read_only_query(self):
        calls = []

        def run(command, **kwargs):
            calls.append((command, kwargs))
            return 0, "No new software available.", ""

        self.assertEqual(
            software_updates_installed(run, passed="PASS", failed="FAIL", manual="MANUAL")[0],
            "PASS",
        )
        self.assertEqual(calls, [(["/usr/sbin/softwareupdate", "-l"], {"timeout": 45})])

    def test_pending_updates_fail(self):
        output = "Software Update found the following new or updated software:\\n* Label: macOS Tahoe Update"
        self.assertEqual(
            software_updates_installed(
                lambda _command, **_kwargs: (0, output, ""),
                passed="PASS", failed="FAIL", manual="MANUAL",
            )[0],
            "FAIL",
        )

    def test_query_error_and_unknown_output_are_manual(self):
        for response in (
            (1, "", "network unavailable"),
            (0, "", ""),
            (0, "unexpected response", ""),
        ):
            with self.subTest(response=response):
                self.assertEqual(
                    software_updates_installed(
                        lambda _command, **_kwargs: response,
                        passed="PASS", failed="FAIL", manual="MANUAL",
                    )[0],
                    "MANUAL",
                )

    def test_preference_boolean_variants(self):
        for value in ("1", "true", "yes"):
            with self.subTest(value=value):
                self.assertEqual(
                    macos_preference_bool(
                        lambda _command: (0, value, ""),
                        "/Library/Preferences/example", "key",
                        passed="PASS", failed="FAIL", manual="MANUAL",
                    )[0],
                    "PASS",
                )
        for value in ("0", "false", "no"):
            with self.subTest(value=value):
                self.assertEqual(
                    macos_preference_bool(
                        lambda _command: (0, value, ""),
                        "/Library/Preferences/example", "key",
                        passed="PASS", failed="FAIL", manual="MANUAL",
                    )[0],
                    "FAIL",
                )

    def test_missing_and_unrecognized_preference_are_manual(self):
        for response in ((1, "", "not found"), (0, "unknown", "")):
            with self.subTest(response=response):
                self.assertEqual(
                    macos_preference_bool(
                        lambda _command, result=response: result,
                        "/Library/Preferences/example", "key",
                        passed="PASS", failed="FAIL", manual="MANUAL",
                    )[0],
                    "MANUAL",
                )

    def test_security_responses_require_both_preferences(self):
        responses = iter([
            ("PASS", "ConfigDataInstall enabled"),
            ("FAIL", "CriticalUpdateInstall disabled"),
        ])
        self.assertEqual(
            security_response_preferences_check(
                lambda _domain, _key: next(responses),
                passed="PASS", failed="FAIL", manual="MANUAL",
            )[0],
            "FAIL",
        )

    def test_security_response_unknown_is_manual(self):
        responses = iter([
            ("PASS", "ConfigDataInstall enabled"),
            ("MANUAL", "CriticalUpdateInstall unavailable"),
        ])
        self.assertEqual(
            security_response_preferences_check(
                lambda _domain, _key: next(responses),
                passed="PASS", failed="FAIL", manual="MANUAL",
            )[0],
            "MANUAL",
        )

    def test_security_responses_both_enabled_pass(self):
        self.assertEqual(
            security_response_preferences_check(
                lambda _domain, _key: ("PASS", "enabled"),
                passed="PASS", failed="FAIL", manual="MANUAL",
            )[0],
            "PASS",
        )


if __name__ == "__main__":
    unittest.main()
