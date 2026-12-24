import os
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
from core.models import MANUAL, PASS, WARN
from platforms.linux.updates import pending_updates_check


class LinuxPendingUpdateModuleTests(unittest.TestCase):
    def check(self, available, result):
        which = Mock(side_effect=lambda name: name in available)
        run = Mock(return_value=result)
        return which, run, pending_updates_check(
            which, run, manual=MANUAL, passed=PASS, warn=WARN
        )

    def test_apt_no_pending_updates(self):
        _, run, result = self.check({"apt"}, (0, "Listing...\\n", ""))
        self.assertEqual(result[0], PASS)
        run.assert_called_once_with(["apt", "list", "--upgradable"], timeout=20)

    def test_apt_pending_updates(self):
        _, _, result = self.check({"apt"}, (0, "pkg/a 1 amd64 [upgradable from: 0]\\n", ""))
        self.assertEqual(result[0], WARN)
        self.assertIn("1 apt package", result[1])

    def test_apt_query_failure_is_manual(self):
        _, _, result = self.check({"apt"}, (100, "", "repository error"))
        self.assertEqual(result[0], MANUAL)
        self.assertIn("exit code 100", result[1])

    def test_dnf_exit_100_means_updates_available(self):
        _, run, result = self.check({"dnf"}, (100, "", ""))
        self.assertEqual(result[0], WARN)
        run.assert_called_once_with("dnf check-update -q", timeout=30)

    def test_dnf_exit_zero_means_current(self):
        _, _, result = self.check({"dnf"}, (0, "", ""))
        self.assertEqual(result[0], PASS)

    def test_yum_exit_100_means_updates_available(self):
        _, _, result = self.check({"yum"}, (100, "", ""))
        self.assertEqual(result[0], WARN)

    def test_yum_unexpected_exit_is_manual(self):
        _, _, result = self.check({"yum"}, (1, "", "metadata unavailable"))
        self.assertEqual(result[0], MANUAL)

    def test_no_supported_package_manager_is_manual(self):
        _, run, result = self.check(set(), (127, "", ""))
        self.assertEqual(result[0], MANUAL)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
