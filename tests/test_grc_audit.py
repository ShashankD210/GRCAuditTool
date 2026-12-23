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



class WindowsBitLockerTests(unittest.TestCase):
    @patch.object(grc_audit, "_powershell", return_value=(0, '[{"MountPoint":"C:","VolumeType":"OperatingSystem","VolumeStatus":"FullyEncrypted","ProtectionStatus":"On"},{"MountPoint":"D:","VolumeType":"FixedData","VolumeStatus":"FullyEncrypted","ProtectionStatus":"On"}]', ""))
    def test_all_fixed_volumes_encrypted_and_protected(self, _powershell):
        status, detail = grc_audit.windows_bitlocker()
        self.assertEqual(status, grc_audit.PASS)
        self.assertIn("all 2 fixed", detail)

    @patch.object(grc_audit, "_powershell", return_value=(0, '[{"MountPoint":"C:","VolumeType":"OperatingSystem","VolumeStatus":"FullyEncrypted","ProtectionStatus":"On"},{"MountPoint":"D:","VolumeType":"FixedData","VolumeStatus":"FullyEncrypted","ProtectionStatus":"Off"}]', ""))
    def test_one_unprotected_volume_fails(self, _powershell):
        status, detail = grc_audit.windows_bitlocker()
        self.assertEqual(status, grc_audit.FAIL)
        self.assertIn("D:", detail)

    @patch.object(grc_audit, "_powershell", return_value=(0, '[{"MountPoint":"C:","VolumeType":"OperatingSystem","VolumeStatus":"EncryptionInProgress","ProtectionStatus":"On"}]', ""))
    def test_partial_encryption_does_not_pass(self, _powershell):
        status, _ = grc_audit.windows_bitlocker()
        self.assertEqual(status, grc_audit.FAIL)

    @patch.object(grc_audit, "_powershell", return_value=(1, "", "access denied"))
    def test_bitlocker_query_failure_is_manual(self, _powershell):
        status, _ = grc_audit.windows_bitlocker()
        self.assertEqual(status, grc_audit.MANUAL)


class MappingTests(unittest.TestCase):
    def test_every_platform_control_has_a_unique_semantic_mapping_or_is_context_only(self):
        for platform_checks in (grc_audit.LINUX_CHECKS, grc_audit.WINDOWS_CHECKS, grc_audit.MACOS_CHECKS):
            ids = [check.control_id for check in platform_checks]
            self.assertEqual(len(ids), len(set(ids)))
            for check in platform_checks:
                self.assertIn(check.control_id, grc_audit.CONTROL_MAPPINGS)
                self.assertIn("nist_csf_2_0", grc_audit.CONTROL_MAPPINGS[check.control_id])

    def test_check_result_includes_mapping_metadata(self):
        check = grc_audit.Check("NET-01", "Firewall", "Network", lambda: (grc_audit.PASS, "ok"))
        result = check.run()
        self.assertIn("nist_csf_2_0", result["mappings"])



class CheckExecutionTests(unittest.TestCase):
    def test_exception_becomes_manual_not_info(self):
        check = grc_audit.Check("TEST-EXCEPTION", "Exception", "Test", lambda: 1 / 0)
        result = check.run()
        self.assertEqual(result["status"], grc_audit.MANUAL)
        self.assertIn("manual verification", result["detail"])

    def test_unsupported_status_becomes_manual(self):
        check = grc_audit.Check("TEST-STATUS", "Bad status", "Test", lambda: ("UNKNOWN", "bad"))
        result = check.run()
        self.assertEqual(result["status"], grc_audit.MANUAL)


class LinuxEncryptionTests(unittest.TestCase):
    @patch.object(grc_audit, "run", side_effect=[
        (0, "/dev/mapper/cryptroot", ""),
        (0, '{"blockdevices":[{"name":"cryptroot","type":"crypt","fstype":"ext4","children":[{"name":"nvme0n1p3","type":"part","fstype":"crypto_LUKS"}]}]}', ""),
    ])
    def test_root_filesystem_with_luks_ancestor_passes(self, _run):
        status, detail = grc_audit.linux_disk_encryption()
        self.assertEqual(status, grc_audit.PASS)
        self.assertIn("root filesystem", detail.lower())

    @patch.object(grc_audit, "run", side_effect=[
        (0, "/dev/nvme0n1p2", ""),
        (0, '{"blockdevices":[{"name":"nvme0n1p2","type":"part","fstype":"ext4"}]}', ""),
    ])
    def test_unencrypted_root_filesystem_does_not_pass(self, _run):
        status, _ = grc_audit.linux_disk_encryption()
        self.assertEqual(status, grc_audit.WARN)

    @patch.object(grc_audit, "run", return_value=(1, "", "findmnt unavailable"))
    def test_root_source_query_failure_is_manual(self, _run):
        status, _ = grc_audit.linux_disk_encryption()
        self.assertEqual(status, grc_audit.MANUAL)


class LinuxPatchStatusTests(unittest.TestCase):
    @patch.object(grc_audit, "which", side_effect=lambda name: name == "apt")
    @patch.object(grc_audit, "run", return_value=(1, "", "repository unavailable"))
    def test_apt_query_error_is_manual_not_pass(self, _run, _which):
        status, _ = grc_audit.linux_updates_pending()
        self.assertEqual(status, grc_audit.MANUAL)



class ReportMappingTests(unittest.TestCase):
    def test_html_report_displays_mapping_status_and_framework_references(self):
        report = {
            "hostname": "test-host",
            "platform": "Linux",
            "generated_utc": "2026-12-23T00:00:00+00:00",
            "version": grc_audit.VERSION,
            "score_percent": 100,
            "assessment_coverage_percent": 100,
            "status_counts": {"PASS": 1, "WARN": 0, "FAIL": 0, "INFO": 0, "MANUAL": 0},
            "results": [{
                "control_id": "NET-01",
                "title": "Firewall",
                "category": "Network",
                "status": grc_audit.PASS,
                "detail": "Active",
                "mappings": grc_audit.CONTROL_MAPPINGS["NET-01"],
            }],
        }
        rendered = grc_audit.render_html(report)
        self.assertIn("Indicative framework crosswalk", rendered)
        self.assertIn("conditional", rendered)
        self.assertIn("4.4", rendered)
        self.assertIn("PR.IR-01", rendered)

    def test_loopback_diagnostic_has_no_direct_framework_mapping(self):
        mapping = grc_audit.CONTROL_MAPPINGS["NET-02"]
        self.assertEqual(mapping["cis_controls_v8_1"], [])
        self.assertEqual(mapping["nist_csf_2_0"], [])
        self.assertEqual(mapping["mapping_status"], "none")



class LinuxAuditTests(unittest.TestCase):
    @patch.object(grc_audit, "which", side_effect=lambda name: name == "auditctl")
    @patch.object(grc_audit, "run", return_value=(1, "", "permission denied"))
    def test_auditctl_query_error_is_manual(self, _run, _which):
        status, _ = grc_audit.linux_auditd()
        self.assertEqual(status, grc_audit.MANUAL)

    @patch.object(grc_audit, "which", side_effect=lambda name: name == "auditctl")
    @patch.object(grc_audit, "run", return_value=(0, "enabled 1\nbacklog 0", ""))
    def test_auditctl_enabled_status_passes_with_limited_evidence(self, _run, _which):
        status, detail = grc_audit.linux_auditd()
        self.assertEqual(status, grc_audit.PASS)
        self.assertIn("not verified", detail)

    @patch.object(grc_audit, "which", return_value=False)
    @patch.object(grc_audit, "run", return_value=(3, "inactive", ""))
    def test_inactive_auditd_service_fails(self, _run, _which):
        status, _ = grc_audit.linux_auditd()
        self.assertEqual(status, grc_audit.FAIL)


if __name__ == "__main__":
    unittest.main()
