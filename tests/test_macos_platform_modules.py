import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

import grc_audit
from platforms.macos.filevault import filevault_status_check
from platforms.macos.firewall import firewall_status_check
from platforms.macos.gatekeeper import gatekeeper_status_check
from platforms.macos.sip import sip_status_check


class MacOSFirewallModuleTests(unittest.TestCase):
    def test_enabled_firewall_passes_and_uses_native_query(self):
        calls = []

        def run(command):
            calls.append(command)
            return 0, "Firewall is enabled. (State = 1)", ""

        self.assertEqual(
            firewall_status_check(
                run, passed="PASS", failed="FAIL", manual="MANUAL"
            ),
            ("PASS", "macOS Application Firewall is enabled."),
        )
        self.assertEqual(
            calls,
            ["/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate"],
        )

    def test_disabled_firewall_fails(self):
        self.assertEqual(
            firewall_status_check(
                lambda _command: (0, "Firewall is disabled. (State = 0)", ""),
                passed="PASS", failed="FAIL", manual="MANUAL",
            )[0],
            "FAIL",
        )

    def test_query_failure_empty_and_unknown_state_are_manual(self):
        for response in (
            (1, "", "permission denied"),
            (0, "", ""),
            (0, "unexpected firewall response", ""),
        ):
            with self.subTest(response=response):
                self.assertEqual(
                    firewall_status_check(
                        lambda _command, result=response: result,
                        passed="PASS", failed="FAIL", manual="MANUAL",
                    )[0],
                    "MANUAL",
                )

    def test_legacy_wrapper_delegates_using_injected_runner(self):
        with patch.object(
            grc_audit, "run", return_value=(0, "Firewall is enabled. (State = 1)", "")
        ):
            self.assertEqual(grc_audit.macos_firewall()[0], grc_audit.PASS)


class MacOSFileVaultModuleTests(unittest.TestCase):
    def test_filevault_on_passes_and_uses_native_query(self):
        calls = []

        def run(command):
            calls.append(command)
            return 0, "FileVault is On.", ""

        self.assertEqual(
            filevault_status_check(
                run, passed="PASS", failed="FAIL", manual="MANUAL"
            ),
            ("PASS", "FileVault disk encryption is On."),
        )
        self.assertEqual(calls, ["fdesetup status"])

    def test_filevault_off_fails(self):
        self.assertEqual(
            filevault_status_check(
                lambda _command: (0, "FileVault is Off.", ""),
                passed="PASS", failed="FAIL", manual="MANUAL",
            )[0],
            "FAIL",
        )

    def test_query_failure_empty_and_unknown_state_are_manual(self):
        for response in (
            (1, "", "not permitted"),
            (0, "", ""),
            (0, "Encryption status unavailable", ""),
        ):
            with self.subTest(response=response):
                self.assertEqual(
                    filevault_status_check(
                        lambda _command, result=response: result,
                        passed="PASS", failed="FAIL", manual="MANUAL",
                    )[0],
                    "MANUAL",
                )

    def test_legacy_wrapper_delegates_using_injected_runner(self):
        with patch.object(grc_audit, "run", return_value=(0, "FileVault is On.", "")):
            self.assertEqual(grc_audit.macos_filevault()[0], grc_audit.PASS)





class MacOSGatekeeperModuleTests(unittest.TestCase):
    def test_enabled_assessments_pass(self):
        self.assertEqual(gatekeeper_status_check(lambda command: (0, "assessments enabled", ""), passed="PASS", failed="FAIL", manual="MANUAL")[0], "PASS")

    def test_disabled_assessments_fail(self):
        self.assertEqual(gatekeeper_status_check(lambda command: (0, "assessments disabled", ""), passed="PASS", failed="FAIL", manual="MANUAL")[0], "FAIL")

    def test_failure_empty_and_unknown_are_manual(self):
        for response in ((1, "", "error"), (0, "", ""), (0, "unknown", "")):
            with self.subTest(response=response):
                self.assertEqual(gatekeeper_status_check(lambda command, result=response: result, passed="PASS", failed="FAIL", manual="MANUAL")[0], "MANUAL")

    def test_legacy_wrapper_delegates(self):
        with patch.object(grc_audit, "run", return_value=(0, "assessments enabled", "")):
            self.assertEqual(grc_audit.macos_gatekeeper()[0], grc_audit.PASS)


class MacOSSIPModuleTests(unittest.TestCase):
    def test_enabled_sip_passes(self):
        self.assertEqual(sip_status_check(lambda command: (0, "System Integrity Protection status: enabled.", ""), passed="PASS", failed="FAIL", manual="MANUAL")[0], "PASS")

    def test_disabled_sip_fails(self):
        self.assertEqual(sip_status_check(lambda command: (0, "System Integrity Protection status: disabled.", ""), passed="PASS", failed="FAIL", manual="MANUAL")[0], "FAIL")

    def test_legacy_sentence_output_remains_supported(self):
        for output, expected in (
            ("System Integrity Protection is enabled.", "PASS"),
            ("System Integrity Protection is disabled.", "FAIL"),
        ):
            with self.subTest(output=output):
                self.assertEqual(
                    sip_status_check(lambda _command, value=output: (0, value, ""), passed="PASS", failed="FAIL", manual="MANUAL")[0],
                    expected,
                )

    def test_failure_empty_and_unknown_are_manual(self):
        for response in ((1, "", "error"), (0, "", ""), (0, "unknown", "")):
            with self.subTest(response=response):
                self.assertEqual(sip_status_check(lambda command, result=response: result, passed="PASS", failed="FAIL", manual="MANUAL")[0], "MANUAL")

    def test_legacy_wrapper_delegates(self):
        with patch.object(grc_audit, "run", return_value=(0, "System Integrity Protection status: enabled.", "")):
            self.assertEqual(grc_audit.macos_sip()[0], grc_audit.PASS)


if __name__ == "__main__":
    unittest.main()
