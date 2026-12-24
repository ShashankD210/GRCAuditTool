import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

import grc_audit
from platforms.macos.launchd import launchd_service_disabled


class MacOSLaunchdModuleTests(unittest.TestCase):
    def test_disabled_service_passes_and_uses_read_only_query(self):
        calls = []

        def run(command):
            calls.append(command)
            return 0, '{\n    "com.apple.smbd" => disabled\n}', ""

        self.assertEqual(
            launchd_service_disabled(
                run, "com.apple.smbd", "File Sharing (SMB)",
                passed="PASS", failed="FAIL", manual="MANUAL",
            ),
            ("PASS", "File Sharing (SMB) is disabled in the system launchd policy."),
        )
        self.assertEqual(calls, [["/bin/launchctl", "print-disabled", "system"]])

    def test_enabled_service_fails(self):
        self.assertEqual(
            launchd_service_disabled(
                lambda _command: (0, '"com.apple.smbd" => enabled', ""),
                "com.apple.smbd", "File Sharing (SMB)",
                passed="PASS", failed="FAIL", manual="MANUAL",
            )[0],
            "FAIL",
        )

    def test_missing_service_and_unknown_state_are_manual(self):
        for output in ('"com.apple.other" => disabled', '"com.apple.smbd" => unknown'):
            with self.subTest(output=output):
                self.assertEqual(
                    launchd_service_disabled(
                        lambda _command, value=output: (0, value, ""),
                        "com.apple.smbd", "File Sharing (SMB)",
                        passed="PASS", failed="FAIL", manual="MANUAL",
                    )[0],
                    "MANUAL",
                )

    def test_query_failure_and_empty_output_are_manual(self):
        for response in ((1, "", "permission denied"), (0, "", "")):
            with self.subTest(response=response):
                self.assertEqual(
                    launchd_service_disabled(
                        lambda _command, value=response: value,
                        "com.apple.smbd", "File Sharing (SMB)",
                        passed="PASS", failed="FAIL", manual="MANUAL",
                    )[0],
                    "MANUAL",
                )

    def test_legacy_wrapper_delegates_to_module(self):
        with patch.object(
            grc_audit, "run", return_value=(0, '"com.apple.smbd" => disabled', "")
        ):
            self.assertEqual(grc_audit.macos_cis_file_sharing_disabled()[0], grc_audit.PASS)


if __name__ == "__main__":
    unittest.main()
