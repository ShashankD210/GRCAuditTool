import os
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
from core.models import FAIL, INFO, MANUAL, PASS, WARN
from platforms.linux.updates import pending_updates_check
from platforms.linux.auditd import auditd_status_check
from platforms.linux.disk_encryption import root_filesystem_encryption_check
from platforms.linux.firewall import firewall_status_check
from platforms.linux.password_aging import password_aging_policy_check
from platforms.linux.privileged_groups import privileged_group_membership_check


class LinuxPendingUpdateModuleTests(unittest.TestCase):
    def check(self, available, result):
        which = Mock(side_effect=lambda name: name in available)
        run = Mock(return_value=result)
        return which, run, pending_updates_check(
            which, run, manual=MANUAL, passed=PASS, warn=WARN
        )

    def test_apt_no_pending_updates(self):
        _, run, result = self.check({"apt"}, (0, "Listing...\n", ""))
        self.assertEqual(result[0], PASS)
        run.assert_called_once_with(["apt", "list", "--upgradable"], timeout=20)

    def test_apt_pending_updates(self):
        _, _, result = self.check({"apt"}, (0, "pkg/a 1 amd64 [upgradable from: 0]\n", ""))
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


class LinuxAuditdModuleTests(unittest.TestCase):
    def check(self, available, result):
        which = Mock(side_effect=lambda name: name in available)
        run = Mock(return_value=result)
        return which, run, auditd_status_check(
            which, run, manual=MANUAL, passed=PASS, warn=WARN, failed=FAIL
        )

    def test_auditctl_enabled_is_pass_with_limited_scope(self):
        _, run, result = self.check({"auditctl"}, (0, "enabled 1\nbacklog 0", ""))
        self.assertEqual(result[0], PASS)
        self.assertIn("not verified", result[1])
        run.assert_called_once_with("auditctl -s")

    def test_auditctl_disabled_is_warn(self):
        _, _, result = self.check({"auditctl"}, (0, "enabled 0", ""))
        self.assertEqual(result[0], WARN)

    def test_auditctl_error_is_manual(self):
        _, _, result = self.check({"auditctl"}, (1, "", "permission denied"))
        self.assertEqual(result[0], MANUAL)

    def test_unrecognized_auditctl_output_is_manual(self):
        _, _, result = self.check({"auditctl"}, (0, "backlog 0", ""))
        self.assertEqual(result[0], MANUAL)

    def test_active_auditd_service_is_pass(self):
        _, run, result = self.check(set(), (0, "active\n", ""))
        self.assertEqual(result[0], PASS)
        run.assert_called_once_with("systemctl is-active auditd")

    def test_inactive_auditd_service_is_failure(self):
        _, _, result = self.check(set(), (3, "inactive", ""))
        self.assertEqual(result[0], FAIL)

    def test_unknown_service_state_is_manual(self):
        _, _, result = self.check(set(), (4, "unknown", ""))
        self.assertEqual(result[0], MANUAL)


class LinuxDiskEncryptionModuleTests(unittest.TestCase):
    def check(self, results):
        run = Mock(side_effect=results)
        result = root_filesystem_encryption_check(
            run, manual=MANUAL, passed=PASS, warn=WARN
        )
        return run, result

    def test_luks_ancestor_passes_and_limits_scope(self):
        _, result = self.check([
            (0, "/dev/mapper/cryptroot", ""),
            (0, '{"blockdevices":[{"name":"cryptroot","fstype":"ext4","children":[{"name":"nvme0n1p3","fstype":"crypto_LUKS"}]}]}', ""),
        ])
        self.assertEqual(result[0], PASS)
        self.assertIn("Other data volumes are not assessed", result[1])

    def test_missing_luks_ancestor_warns(self):
        _, result = self.check([
            (0, "/dev/nvme0n1p2", ""),
            (0, '{"blockdevices":[{"name":"nvme0n1p2","fstype":"ext4"}]}', ""),
        ])
        self.assertEqual(result[0], WARN)

    def test_root_source_query_failure_is_manual(self):
        _, result = self.check([(1, "", "findmnt unavailable")])
        self.assertEqual(result[0], MANUAL)

    def test_non_device_root_source_is_manual(self):
        _, result = self.check([(0, "overlay", "")])
        self.assertEqual(result[0], MANUAL)

    def test_lsblk_query_failure_is_manual(self):
        _, result = self.check([
            (0, "/dev/nvme0n1p2", ""),
            (1, "", "lsblk unavailable"),
        ])
        self.assertEqual(result[0], MANUAL)

    def test_malformed_lsblk_json_is_manual(self):
        _, result = self.check([
            (0, "/dev/nvme0n1p2", ""),
            (0, "{not-json", ""),
        ])
        self.assertEqual(result[0], MANUAL)


class LinuxFirewallModuleTests(unittest.TestCase):
    def check(self, available, result):
        which = Mock(side_effect=lambda name: name in available)
        run = Mock(return_value=result)
        outcome = firewall_status_check(
            which, run, manual=MANUAL, passed=PASS, failed=FAIL, warn=WARN
        )
        return run, outcome

    def test_ufw_active(self):
        run, result = self.check({"ufw"}, (0, "Status: active\\n", ""))
        self.assertEqual(result[0], PASS)
        run.assert_called_once_with(["ufw", "status"])

    def test_ufw_inactive(self):
        _, result = self.check({"ufw"}, (0, "Status: inactive\\n", ""))
        self.assertEqual(result[0], FAIL)

    def test_ufw_unrecognized_or_failed_is_manual(self):
        _, result = self.check({"ufw"}, (1, "", "permission denied"))
        self.assertEqual(result[0], MANUAL)

    def test_firewalld_running(self):
        run, result = self.check({"firewall-cmd"}, (0, "running\\n", ""))
        self.assertEqual(result[0], PASS)
        run.assert_called_once_with(["firewall-cmd", "--state"])

    def test_firewalld_stopped(self):
        _, result = self.check({"firewall-cmd"}, (0, "not running\\n", ""))
        self.assertEqual(result[0], FAIL)

    def test_firewalld_unknown_is_manual(self):
        _, result = self.check({"firewall-cmd"}, (1, "", "dbus unavailable"))
        self.assertEqual(result[0], MANUAL)

    def test_permissive_empty_iptables_policy_warns(self):
        _, result = self.check(set(), (0, "Chain INPUT (policy ACCEPT)\\n\\n", ""))
        self.assertEqual(result[0], WARN)

    def test_iptables_rules_or_unavailable_is_manual(self):
        _, result = self.check(set(), (127, "", "iptables missing"))
        self.assertEqual(result[0], MANUAL)


class LinuxPasswordAgingModuleTests(unittest.TestCase):
    def check(self, result):
        run = Mock(return_value=result)
        outcome = password_aging_policy_check(run, info=INFO, manual=MANUAL)
        return run, outcome

    def test_reads_password_aging_defaults(self):
        run, result = self.check((0, "PASS_MAX_DAYS 90\\nPASS_MIN_DAYS 1\\n", ""))
        self.assertEqual(result[0], INFO)
        self.assertIn("PASS_MAX_DAYS", result[1])
        run.assert_called_once_with(
            "grep -E '^(PASS_MAX_DAYS|PASS_MIN_DAYS)' /etc/login.defs"
        )

    def test_missing_or_unreadable_policy_is_manual(self):
        _, result = self.check((2, "", "permission denied"))
        self.assertEqual(result[0], MANUAL)

    def test_empty_policy_output_is_manual(self):
        _, result = self.check((0, "", ""))
        self.assertEqual(result[0], MANUAL)


class LinuxPrivilegedGroupModuleTests(unittest.TestCase):
    def check(self, results):
        run = Mock(side_effect=results)
        outcome = privileged_group_membership_check(run, info=INFO, manual=MANUAL)
        return run, outcome

    def test_reports_sudo_and_wheel_members(self):
        run, result = self.check([
            (0, "sudo:x:27:alice,bob\\n", ""),
            (0, "wheel:x:10:carol\\n", ""),
        ])
        self.assertEqual(result[0], INFO)
        self.assertIn("alice,bob", result[1])
        self.assertIn("carol", result[1])
        self.assertEqual(run.call_count, 2)

    def test_empty_groups_are_reported_as_none_listed(self):
        _, result = self.check([
            (0, "sudo:x:27:\\n", ""),
            (0, "wheel:x:10:\\n", ""),
        ])
        self.assertEqual(result[0], INFO)
        self.assertIn("none listed", result[1])

    def test_unavailable_groups_are_manual(self):
        _, result = self.check([
            (2, "", "not found"),
            (2, "", "not found"),
        ])
        self.assertEqual(result[0], MANUAL)
