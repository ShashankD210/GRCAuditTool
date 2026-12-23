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



class RunCommandSafetyTests(unittest.TestCase):
    def test_string_commands_are_split_and_run_without_a_shell(self):
        completed = type("Completed", (), {"returncode": 0, "stdout": "ok", "stderr": ""})()
        with patch.object(grc_audit.subprocess, "run", return_value=completed) as mocked:
            result = grc_audit.run('reg query "HKCU\\Control Panel\\Desktop" /v ScreenSaveTimeOut')
        args = mocked.call_args.args[0]
        self.assertEqual(args, ["reg", "query", "HKCU\\Control Panel\\Desktop", "/v", "ScreenSaveTimeOut"])
        self.assertFalse(mocked.call_args.kwargs["shell"])
        self.assertEqual(result, (0, "ok", ""))

    def test_argument_vector_is_preserved_without_shell(self):
        completed = type("Completed", (), {"returncode": 0, "stdout": "ok", "stderr": ""})()
        command = ["lsblk", "--json", "/dev/mapper/root"]
        with patch.object(grc_audit.subprocess, "run", return_value=completed) as mocked:
            grc_audit.run(command)
        self.assertEqual(mocked.call_args.args[0], command)
        self.assertFalse(mocked.call_args.kwargs["shell"])


class Windows11CISLevel1Tests(unittest.TestCase):
    def test_enterprise_edition_selects_enterprise_benchmark(self):
        with patch.object(grc_audit, "_powershell", return_value=(
            0, '{"edition_id":"Enterprise","product_name":"Windows 11 Enterprise","build":26100}', ""
        )):
            status, metadata, _ = grc_audit.windows_cis_benchmark_metadata()
        self.assertEqual(status, grc_audit.PASS)
        self.assertEqual(metadata["benchmark"], "CIS Microsoft Windows 11 Enterprise Benchmark")
        self.assertEqual(metadata["version"], "5.1.1")
        self.assertEqual(metadata["profile"], "Level 1")
        self.assertEqual(metadata["recommendations_assessed"], 14)
        self.assertEqual(metadata["recommendations_automated"], 12)
        self.assertEqual(metadata["recommendations_manual"], 24)

    def test_professional_edition_selects_standalone_benchmark(self):
        with patch.object(grc_audit, "_powershell", return_value=(
            0, '{"edition_id":"Professional","product_name":"Windows 11 Pro","build":26100}', ""
        )):
            status, metadata, _ = grc_audit.windows_cis_benchmark_metadata()
        self.assertEqual(status, grc_audit.PASS)
        self.assertEqual(metadata["benchmark"], "CIS Microsoft Windows 11 Stand-alone Benchmark")
        self.assertEqual(metadata["version"], "5.0.1")

    def test_unknown_edition_requires_manual_profile_selection(self):
        with patch.object(grc_audit, "_powershell", return_value=(
            0, '{"edition_id":"IoTEnterprise","product_name":"Windows 11 IoT Enterprise","build":26100}', ""
        )):
            status, metadata, detail = grc_audit.windows_cis_benchmark_metadata()
        self.assertEqual(status, grc_audit.MANUAL)
        self.assertIsNone(metadata)
        self.assertIn("not mapped", detail)

    def test_windows_11_upgrade_with_legacy_product_name_uses_build_number(self):
        with patch.object(grc_audit, "_powershell", return_value=(
            0, '{"edition_id":"Professional","product_name":"Windows 10 Pro","build":26100}', ""
        )):
            status, metadata, _ = grc_audit.windows_cis_benchmark_metadata()
        self.assertEqual(status, grc_audit.PASS)
        self.assertEqual(metadata["version"], "5.0.1")

    def test_windows_10_is_not_assessed_as_windows_11(self):
        with patch.object(grc_audit, "_powershell", return_value=(
            0, '{"edition_id":"Professional","product_name":"Windows 10 Pro","build":19045}', ""
        )):
            status, metadata, detail = grc_audit.windows_cis_benchmark_metadata()
        self.assertEqual(status, grc_audit.MANUAL)
        self.assertIsNone(metadata)
        self.assertIn("not applicable", detail)

    def test_secedit_policy_export_parses_json_snapshot(self):
        sample = {
            "PasswordHistorySize": "24",
            "MaximumPasswordAge": "90",
            "MinimumPasswordAge": "1",
            "MinimumPasswordLength": "14",
            "PasswordComplexity": "1",
            "ClearTextPassword": "0",
            "RelaxMinimumPasswordLengthLimits": 1,
            "LockoutDuration": "30",
            "LockoutBadCount": "5",
            "ResetLockoutCount": "30",
            "LimitBlankPasswordUse": "1",
        }
        with patch.object(grc_audit, "_powershell", return_value=(0, __import__("json").dumps(sample), "")):
            grc_audit._windows_cis_account_policy_snapshot.cache_clear()
            values, error = grc_audit._windows_cis_account_policy_snapshot()
        self.assertEqual(values, sample)
        self.assertEqual(error, "")
        grc_audit._windows_cis_account_policy_snapshot.cache_clear()

    def test_account_policy_query_failure_is_manual(self):
        with patch.object(grc_audit, "_windows_cis_account_policy_snapshot", return_value=(None, "secedit failed")):
            status, detail = grc_audit._windows_cis_numeric_policy_check(
                "PasswordHistorySize", "24 or more", lambda value: value >= 24
            )
        self.assertEqual(status, grc_audit.MANUAL)
        self.assertIn("secedit failed", detail)

    def test_password_history_threshold_passes_and_fails(self):
        with patch.object(grc_audit, "_windows_cis_account_policy_snapshot", return_value=({"PasswordHistorySize": "24"}, "")):
            status, _ = grc_audit._windows_cis_numeric_policy_check("PasswordHistorySize", "24 or more", lambda value: value >= 24)
        self.assertEqual(status, grc_audit.PASS)
        with patch.object(grc_audit, "_windows_cis_account_policy_snapshot", return_value=({"PasswordHistorySize": "10"}, "")):
            status, _ = grc_audit._windows_cis_numeric_policy_check("PasswordHistorySize", "24 or more", lambda value: value >= 24)
        self.assertEqual(status, grc_audit.FAIL)

    def test_all_fourteen_account_policy_recommendations_have_stable_ids(self):
        expected = ["1.1.1", "1.1.2", "1.1.3", "1.1.4", "1.1.5", "1.1.6", "1.1.7", "1.2.1", "1.2.2", "1.2.3", "1.2.4", "2.3.1.1", "2.3.1.2", "2.3.1.3"]
        self.assertEqual([check.control_id for check in grc_audit.WINDOWS_CIS_LEVEL1_ACCOUNT_POLICY_CHECKS], expected)
        values = {
            "PasswordHistorySize": "24",
            "MaximumPasswordAge": "90",
            "MinimumPasswordAge": "1",
            "MinimumPasswordLength": "14",
            "PasswordComplexity": "1",
            "RelaxMinimumPasswordLengthLimits": 1,
            "ClearTextPassword": "0",
            "LockoutDuration": "30",
            "LockoutBadCount": "5",
            "ResetLockoutCount": "30",
            "LimitBlankPasswordUse": "1",
        }
        with patch.object(grc_audit, "_windows_cis_account_policy_snapshot", return_value=(values, "")), \
             patch.object(grc_audit, "windows_guest_account", return_value=(grc_audit.PASS, "Guest disabled")):
            results = [check.run() for check in grc_audit.WINDOWS_CIS_LEVEL1_ACCOUNT_POLICY_CHECKS]
        self.assertEqual([result["status"] for result in results], [grc_audit.PASS] * 9 + [grc_audit.MANUAL, grc_audit.PASS, grc_audit.PASS, grc_audit.PASS, grc_audit.MANUAL])
        self.assertEqual([result["benchmark"]["recommendation_id"] for result in results], expected)

    def test_lockout_threshold_passes_with_one_to_five_attempts(self):
        with patch.object(grc_audit, "_windows_cis_account_policy_snapshot", return_value=({"LockoutBadCount": "5"}, "")):
            status, _ = grc_audit._windows_cis_numeric_policy_check("LockoutBadCount", "1–5 attempts", lambda value: 1 <= value <= 5)
        self.assertEqual(status, grc_audit.PASS)

    def test_lockout_threshold_zero_or_over_five_fails(self):
        for value in ("0", "6"):
            with patch.object(grc_audit, "_windows_cis_account_policy_snapshot", return_value=({"LockoutBadCount": value}, "")):
                status, _ = grc_audit._windows_cis_numeric_policy_check("LockoutBadCount", "1–5 attempts", lambda number: 1 <= number <= 5)
            self.assertEqual(status, grc_audit.FAIL)

    def test_lockout_duration_and_reset_counter_require_at_least_fifteen_minutes(self):
        valid_values = {"LockoutDuration": "30", "ResetLockoutCount": "30"}
        invalid_values = {"LockoutDuration": "0", "ResetLockoutCount": "0"}
        for setting in ("LockoutDuration", "ResetLockoutCount"):
            with patch.object(grc_audit, "_windows_cis_account_policy_snapshot", return_value=(valid_values, "")):
                status, _ = grc_audit._windows_cis_numeric_policy_check(setting, "15 or more minutes", lambda value: value >= 15)
            self.assertEqual(status, grc_audit.PASS)
            with patch.object(grc_audit, "_windows_cis_account_policy_snapshot", return_value=(invalid_values, "")):
                status, _ = grc_audit._windows_cis_numeric_policy_check(setting, "15 or more minutes", lambda value: value >= 15)
            self.assertEqual(status, grc_audit.FAIL)

    def test_lockout_duration_must_not_be_less_than_reset_interval(self):
        values = {"LockoutDuration": "15", "ResetLockoutCount": "30"}
        with patch.object(grc_audit, "_windows_cis_account_policy_snapshot", return_value=(values, "")):
            duration_status, duration_detail = grc_audit._windows_cis_numeric_policy_check(
                "LockoutDuration", "15 or more minutes", lambda value: value >= 15
            )
            reset_status, reset_detail = grc_audit._windows_cis_numeric_policy_check(
                "ResetLockoutCount", "15 or more minutes", lambda value: value >= 15
            )
        self.assertEqual(duration_status, grc_audit.FAIL)
        self.assertEqual(reset_status, grc_audit.FAIL)
        self.assertIn("less than reset interval", duration_detail)
        self.assertIn("exceeds lockout duration", reset_detail)

    def test_administrator_lockout_recommendation_remains_manual(self):
        check = next(check for check in grc_audit.WINDOWS_CIS_LEVEL1_ACCOUNT_POLICY_CHECKS if check.control_id == "1.2.3")
        result = check.run()
        self.assertEqual(result["status"], grc_audit.MANUAL)
        self.assertIn("Manual verification", result["detail"])

    def test_blank_password_console_only_policy_enabled_passes(self):
        with patch.object(grc_audit, "_windows_cis_account_policy_snapshot", return_value=({"LimitBlankPasswordUse": "1"}, "")):
            status, _ = grc_audit._windows_cis_numeric_policy_check("LimitBlankPasswordUse", "Enabled (1)", lambda value: value == 1)
        self.assertEqual(status, grc_audit.PASS)
        with patch.object(grc_audit, "_windows_cis_account_policy_snapshot", return_value=({"LimitBlankPasswordUse": "0"}, "")):
            status, _ = grc_audit._windows_cis_numeric_policy_check("LimitBlankPasswordUse", "Enabled (1)", lambda value: value == 1)
        self.assertEqual(status, grc_audit.FAIL)

    def test_guest_account_check_is_exposed_as_cis_recommendation(self):
        check = next(check for check in grc_audit.WINDOWS_CIS_LEVEL1_ACCOUNT_POLICY_CHECKS if check.control_id == "2.3.1.1")
        with patch.object(grc_audit, "windows_guest_account", return_value=(grc_audit.PASS, "Guest disabled")):
            result = check.run()
        self.assertEqual(result["status"], grc_audit.PASS)
        self.assertEqual(result["benchmark"]["recommendation_id"], "2.3.1.1")

    def test_administrator_rename_recommendation_remains_manual(self):
        check = next(check for check in grc_audit.WINDOWS_CIS_LEVEL1_ACCOUNT_POLICY_CHECKS if check.control_id == "2.3.1.3")
        result = check.run()
        self.assertEqual(result["status"], grc_audit.MANUAL)
        self.assertIn("Manual verification", result["detail"])

    def test_reversible_encryption_disabled_is_pass(self):
        with patch.object(grc_audit, "_windows_cis_account_policy_snapshot", return_value=({"ClearTextPassword": "0"}, "")):
            status, _ = grc_audit._windows_cis_numeric_policy_check("ClearTextPassword", "Disabled (0)", lambda value: value == 0)
        self.assertEqual(status, grc_audit.PASS)

    def test_cis_benchmark_results_do_not_change_heuristic_score(self):
        metadata = {
            "benchmark": "CIS Microsoft Windows 11 Enterprise Benchmark",
            "version": "5.1.1",
            "profile": "Level 1",
            "compliance_claim": False,
        }
        benchmark_check = grc_audit.Check(
            "1.1.1", "Password history", "CIS Windows 11 Benchmark — Level 1",
            lambda: (grc_audit.PASS, "test evidence"),
            benchmark={"authority": "CIS", "profile": "Level 1", "recommendation_id": "1.1.1"},
        )
        with patch.object(grc_audit.platform, "system", return_value="Windows"), \
             patch.object(grc_audit, "windows_cis_benchmark_metadata", return_value=(grc_audit.PASS, metadata, "selected")), \
             patch.object(grc_audit, "WINDOWS_CHECKS", []), \
             patch.object(grc_audit, "WINDOWS_CIS_LEVEL1_ACCOUNT_POLICY_CHECKS", [benchmark_check]), \
             patch.object(grc_audit, "c_hostname_os", return_value=(grc_audit.INFO, "host")), \
             patch.object(grc_audit, "c_architecture", return_value=(grc_audit.INFO, "arch")), \
             patch.object(grc_audit, "c_admin_privileges", return_value=(grc_audit.INFO, "user")), \
             patch.object(grc_audit, "c_open_ports_localhost", return_value=(grc_audit.INFO, "ports")):
            report = grc_audit.build_results()
        self.assertIsNone(report["score_percent"])
        self.assertEqual(report["status_counts"]["PASS"], 1)
        self.assertEqual(report["framework_metadata"]["cis_benchmarks"]["version"], "5.1.1")


class WindowsServer2022CISLevel1Tests(unittest.TestCase):
    def _inventory(self, product="Windows Server 2022 Datacenter", build=20348, domain_role=3):
        return {
            "edition_id": "ServerDatacenter",
            "product_name": product,
            "build": build,
            "domain_role": domain_role,
        }

    def test_member_server_selects_server_2022_level1_member_profile(self):
        with patch.object(grc_audit, "_powershell", return_value=(0, __import__("json").dumps(self._inventory(domain_role=3)), "")):
            status, metadata, detail = grc_audit.windows_cis_benchmark_metadata()
        self.assertEqual(status, grc_audit.PASS)
        self.assertEqual(metadata["benchmark"], "CIS Microsoft Windows Server 2022 Benchmark")
        self.assertEqual(metadata["version"], "5.1.0")
        self.assertEqual(metadata["profile"], "Level 1 - Member Server")
        self.assertEqual(metadata["recommendations_assessed"], 14)
        self.assertEqual(metadata["recommendations_automated"], 12)
        self.assertEqual(metadata["recommendations_manual"], 2)
        self.assertFalse(metadata["compliance_claim"])
        self.assertIn("Member Server", detail)

    def test_primary_and_backup_domain_controllers_select_dc_profile(self):
        for domain_role in (4, 5):
            with patch.object(grc_audit, "_powershell", return_value=(0, __import__("json").dumps(self._inventory(domain_role=domain_role)), "")):
                status, metadata, _ = grc_audit.windows_cis_benchmark_metadata()
            self.assertEqual(status, grc_audit.PASS)
            self.assertEqual(metadata["profile"], "Level 1 - Domain Controller")
            self.assertEqual(metadata["recommendations_assessed"], 10)
            self.assertEqual(metadata["recommendations_manual"], 0)

    def test_standalone_server_is_not_misclassified_as_member_server(self):
        with patch.object(grc_audit, "_powershell", return_value=(0, __import__("json").dumps(self._inventory(domain_role=2)), "")):
            status, metadata, detail = grc_audit.windows_cis_benchmark_metadata()
        self.assertEqual(status, grc_audit.MANUAL)
        self.assertIsNone(metadata)
        self.assertIn("Stand-alone benchmark v2.0.1", detail)

    def test_other_server_versions_are_not_assessed_as_server_2022(self):
        for product, build in (("Windows Server 2019 Datacenter", 17763), ("Windows Server 2025 Datacenter", 26100)):
            with patch.object(grc_audit, "_powershell", return_value=(0, __import__("json").dumps(self._inventory(product=product, build=build)), "")):
                status, metadata, detail = grc_audit.windows_cis_benchmark_metadata()
            self.assertEqual(status, grc_audit.MANUAL)
            self.assertIsNone(metadata)
            self.assertIn("only Windows Server 2022 build 20348", detail)

    def test_unrecognized_server_role_requires_manual_selection(self):
        with patch.object(grc_audit, "_powershell", return_value=(0, __import__("json").dumps(self._inventory(domain_role=1)), "")):
            status, metadata, detail = grc_audit.windows_cis_benchmark_metadata()
        self.assertEqual(status, grc_audit.MANUAL)
        self.assertIsNone(metadata)
        self.assertIn("not mapped", detail)

    def test_server_account_policy_recommendations_have_stable_ids(self):
        expected = ["1.1.1", "1.1.2", "1.1.3", "1.1.4", "1.1.5", "1.1.6", "1.1.7", "1.2.1", "1.2.2", "1.2.3", "1.2.4"]
        self.assertEqual([check.control_id for check in grc_audit.WINDOWS_SERVER_2022_CIS_LEVEL1_CHECKS], expected)
        self.assertEqual(
            [check.control_id for check in grc_audit.WINDOWS_SERVER_2022_CIS_LEVEL1_CHECKS if check.control_id != "1.2.3"],
            expected[:9] + [expected[-1]],
        )
        admin_lockout = next(check for check in grc_audit.WINDOWS_SERVER_2022_CIS_LEVEL1_CHECKS if check.control_id == "1.2.3")
        result = admin_lockout.run()
        self.assertEqual(result["status"], grc_audit.MANUAL)
        self.assertEqual(result["benchmark"]["applicability"], "Member Server only")

    def test_member_server_local_account_recommendations_have_stable_ids(self):
        expected = ["2.3.1.1", "2.3.1.2", "2.3.1.3"]
        self.assertEqual([check.control_id for check in grc_audit.WINDOWS_SERVER_2022_CIS_LEVEL1_MEMBER_CHECKS], expected)

    def test_member_server_guest_account_check_is_automated(self):
        check = next(check for check in grc_audit.WINDOWS_SERVER_2022_CIS_LEVEL1_MEMBER_CHECKS if check.control_id == "2.3.1.1")
        with patch.object(grc_audit, "windows_guest_account", return_value=(grc_audit.PASS, "Guest disabled")):
            result = check.run()
        self.assertEqual(result["status"], grc_audit.PASS)
        self.assertEqual(result["benchmark"]["applicability"], "Member Server only")

    def test_blank_password_console_only_setting_passes_and_fails(self):
        for value, expected_status in (("1", grc_audit.PASS), ("0", grc_audit.FAIL)):
            with patch.object(grc_audit, "_windows_cis_account_policy_snapshot", return_value=({"LimitBlankPasswordUse": value}, "")):
                status, _ = grc_audit._windows_cis_numeric_policy_check("LimitBlankPasswordUse", "Enabled (1)", lambda number: number == 1)
            self.assertEqual(status, expected_status)

    def test_administrator_account_rename_requires_manual_policy_review(self):
        check = next(check for check in grc_audit.WINDOWS_SERVER_2022_CIS_LEVEL1_MEMBER_CHECKS if check.control_id == "2.3.1.3")
        result = check.run()
        self.assertEqual(result["status"], grc_audit.MANUAL)
        self.assertIn("Manual verification", result["detail"])

    def test_server_benchmark_policy_results_use_server_family_metadata(self):
        values = {
            "PasswordHistorySize": "24",
            "MaximumPasswordAge": "90",
            "MinimumPasswordAge": "1",
            "MinimumPasswordLength": "14",
            "PasswordComplexity": "1",
            "RelaxMinimumPasswordLengthLimits": 1,
            "ClearTextPassword": "0",
            "LockoutDuration": "30",
            "LockoutBadCount": "5",
            "ResetLockoutCount": "30",
        }
        with patch.object(grc_audit, "_windows_cis_account_policy_snapshot", return_value=(values, "")):
            results = [check.run() for check in grc_audit.WINDOWS_SERVER_2022_CIS_LEVEL1_CHECKS if check.control_id != "1.2.3"]
        self.assertTrue(all(result["status"] == grc_audit.PASS for result in results))
        self.assertTrue(all(result["benchmark"]["benchmark_family"] == "Microsoft Windows Server 2022" for result in results))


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





class MacOSCISLevel1Tests(unittest.TestCase):
    def test_macos_26_tahoe_selects_verified_level1_benchmark(self):
        with patch.object(grc_audit, "run", return_value=(0, "26.1", "")):
            status, metadata, _ = grc_audit.macos_cis_benchmark_metadata()
        self.assertEqual(status, grc_audit.PASS)
        self.assertEqual(metadata["benchmark"], "CIS Apple macOS 26 Tahoe Benchmark")
        self.assertEqual(metadata["version"], "2.0.0")
        self.assertEqual(metadata["profile"], "Level 1")
        self.assertFalse(metadata["compliance_claim"])
        self.assertEqual(metadata["recommendations_total"], 93)
        self.assertEqual(metadata["recommendations_assessed"], 53)
        self.assertEqual(metadata["recommendations_unassessed"], 40)
        manual = sum(1 for check in grc_audit.MACOS_CIS_LEVEL1_CHECKS if check.func.__name__.endswith("_manual"))
        automated = len(grc_audit.MACOS_CIS_LEVEL1_CHECKS) - manual
        self.assertEqual(metadata["recommendations_automated"], automated)
        self.assertEqual(metadata["recommendations_manual"], manual)
        self.assertEqual(metadata["recommendations_assessed"], automated + manual)

    def test_unsupported_macos_version_requires_manual_profile_selection(self):
        with patch.object(grc_audit, "run", return_value=(0, "13.6.4", "")):
            status, metadata, detail = grc_audit.macos_cis_benchmark_metadata()
        self.assertEqual(status, grc_audit.MANUAL)
        self.assertIsNone(metadata)
        self.assertIn("currently supports only CIS Apple macOS 26 Tahoe", detail)

    def test_unavailable_product_version_requires_manual_profile_selection(self):
        with patch.object(grc_audit, "run", return_value=(1, "", "command unavailable")):
            status, metadata, detail = grc_audit.macos_cis_benchmark_metadata()
        self.assertEqual(status, grc_audit.MANUAL)
        self.assertIsNone(metadata)
        self.assertIn("Could not determine", detail)

    def test_all_fifty_three_recommendations_have_level1_metadata(self):
        self.assertCountEqual(
            [check.control_id for check in grc_audit.MACOS_CIS_LEVEL1_CHECKS],
            ["2.2.1", "2.6.5", "2.2.2", "2.3.3.1", "2.3.3.4",
             "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "2.3.3.2", "2.3.3.3", "2.3.3.6", "2.3.3.7", "2.3.3.10", "2.11.1", "2.11.2", "2.11.3", "2.11.4", "2.11.5", "2.12.1", "2.3.1.1", "2.3.1.2", "2.3.2.1", "2.3.2.2", "2.6.6", "2.10.3", "2.3.3.5", "2.3.4.2", "2.6.8", "2.4.1", "2.7.1", "2.8.1", "2.9.1", "2.10.2", "2.13.1", "2.13.2", "2.13.3", "2.5.1.2", "2.5.1.3", "2.5.1.4", "2.5.1.5", "2.5.1.6", "2.5.1.7", "2.5.2.1", "2.5.2.2", "2.6.3.1", "2.6.3.2", "2.6.3.3", "2.6.3.4", "2.6.3.5", "2.6.4"],
        )
        for check in grc_audit.MACOS_CIS_LEVEL1_CHECKS:
            self.assertEqual(check.benchmark["profile"], "Level 1")
            self.assertEqual(check.benchmark["recommendation_id"], check.control_id)

    def test_firewall_recommendation_uses_native_evidence(self):
        check = grc_audit.MACOS_CIS_LEVEL1_CHECKS[0]
        with patch.object(grc_audit, "run", return_value=(0, "Firewall is enabled. (State = 1)", "")):
            result = check.run()
        self.assertEqual(result["status"], grc_audit.PASS)
        self.assertEqual(result["benchmark"]["recommendation_id"], "2.2.1")

    def test_gatekeeper_recommendation_uses_native_evidence(self):
        check = grc_audit.MACOS_CIS_LEVEL1_CHECKS[1]
        with patch.object(grc_audit, "run", return_value=(0, "assessments enabled", "")):
            result = check.run()
        self.assertEqual(result["status"], grc_audit.PASS)
        self.assertEqual(result["benchmark"]["recommendation_id"], "2.6.5")


class MacOSTahoeNetworkSharingTests(unittest.TestCase):
    def test_network_sharing_recommendations_remain_registered(self):
        self.assertEqual(
            [check.control_id for check in grc_audit.MACOS_CIS_LEVEL1_CHECKS[:5]],
            ["2.2.1", "2.6.5", "2.2.2", "2.3.3.1", "2.3.3.4"],
        )

    def test_firewall_stealth_mode_on_passes_and_off_fails(self):
        with patch.object(grc_audit, "run", return_value=(0, "Stealth mode is on.", "")):
            self.assertEqual(grc_audit.macos_firewall_stealth_mode()[0], grc_audit.PASS)
        with patch.object(grc_audit, "run", return_value=(0, "Stealth mode is off.", "")):
            self.assertEqual(grc_audit.macos_firewall_stealth_mode()[0], grc_audit.FAIL)

    def test_screen_sharing_disabled_launchd_policy_passes(self):
        output = 'disabled services = { "com.apple.screensharing" => disabled }'
        with patch.object(grc_audit, "run", return_value=(0, output, "")):
            self.assertEqual(grc_audit.macos_screen_sharing_disabled()[0], grc_audit.PASS)

    def test_screen_sharing_enabled_launchd_policy_fails(self):
        output = 'disabled services = { "com.apple.screensharing" => enabled }'
        with patch.object(grc_audit, "run", return_value=(0, output, "")):
            self.assertEqual(grc_audit.macos_screen_sharing_disabled()[0], grc_audit.FAIL)

    def test_missing_screen_sharing_policy_is_manual(self):
        with patch.object(grc_audit, "run", return_value=(0, "disabled services = { }", "")):
            self.assertEqual(grc_audit.macos_screen_sharing_disabled()[0], grc_audit.MANUAL)

    def test_remote_login_off_passes_and_on_fails(self):
        with patch.object(grc_audit, "run", return_value=(0, "Remote Login: Off", "")):
            self.assertEqual(grc_audit.macos_remote_login_disabled()[0], grc_audit.PASS)
        with patch.object(grc_audit, "run", return_value=(0, "Remote Login: On", "")):
            self.assertEqual(grc_audit.macos_remote_login_disabled()[0], grc_audit.FAIL)

    def test_remote_login_query_failure_is_manual(self):
        with patch.object(grc_audit, "run", return_value=(1, "", "must be root")):
            self.assertEqual(grc_audit.macos_remote_login_disabled()[0], grc_audit.MANUAL)






class MacOSTahoeSoftwareUpdateTests(unittest.TestCase):
    def test_update_recommendation_registry_contains_six_exact_ids(self):
        ids = [check.control_id for check in grc_audit.MACOS_CIS_LEVEL1_CHECKS]
        for recommendation_id in ("1.1", "1.2", "1.3", "1.4", "1.5", "1.6"):
            self.assertIn(recommendation_id, ids)
        self.assertEqual(len(ids), 53)

    def test_softwareupdate_no_pending_updates_passes(self):
        with patch.object(grc_audit, "run", return_value=(0, "No new software available.", "")):
            self.assertEqual(grc_audit.macos_cis_software_updates_installed()[0], grc_audit.PASS)

    def test_softwareupdate_pending_updates_fail(self):
        output = "Software Update found the following new or updated software:\n* Label: macOS Tahoe Update"
        with patch.object(grc_audit, "run", return_value=(0, output, "")):
            self.assertEqual(grc_audit.macos_cis_software_updates_installed()[0], grc_audit.FAIL)

    def test_softwareupdate_query_error_is_manual(self):
        with patch.object(grc_audit, "run", return_value=(1, "", "network unavailable")):
            self.assertEqual(grc_audit.macos_cis_software_updates_installed()[0], grc_audit.MANUAL)

    def test_preference_boolean_true_and_false(self):
        with patch.object(grc_audit, "run", return_value=(0, "1", "")):
            self.assertEqual(grc_audit._macos_preference_bool("/Library/Preferences/example", "key")[0], grc_audit.PASS)
        with patch.object(grc_audit, "run", return_value=(0, "0", "")):
            self.assertEqual(grc_audit._macos_preference_bool("/Library/Preferences/example", "key")[0], grc_audit.FAIL)

    def test_missing_or_managed_preference_is_manual(self):
        with patch.object(grc_audit, "run", return_value=(1, "", "not found")):
            self.assertEqual(grc_audit.macos_cis_automatic_download_enabled()[0], grc_audit.MANUAL)

    def test_security_response_requires_both_preferences(self):
        with patch.object(grc_audit, "_macos_preference_bool", side_effect=[
            (grc_audit.PASS, "ConfigDataInstall enabled"),
            (grc_audit.FAIL, "CriticalUpdateInstall disabled"),
        ]):
            self.assertEqual(grc_audit.macos_cis_security_responses_enabled()[0], grc_audit.FAIL)

    def test_deferment_remains_manual_without_effective_mdm_evidence(self):
        self.assertEqual(grc_audit.macos_cis_update_deferment_manual()[0], grc_audit.MANUAL)



class MacOSTahoeSharingServiceTests(unittest.TestCase):
    def test_additional_sharing_recommendations_are_registered(self):
        ids = [check.control_id for check in grc_audit.MACOS_CIS_LEVEL1_CHECKS]
        for recommendation_id in ("2.3.3.2", "2.3.3.3", "2.3.3.6", "2.3.3.7", "2.3.3.10"):
            self.assertIn(recommendation_id, ids)
        self.assertEqual(len(ids), 53)

    def test_file_sharing_launchd_disabled_passes_enabled_fails_missing_manual(self):
        with patch.object(grc_audit, "run", return_value=(0, '"com.apple.smbd" => disabled', "")):
            self.assertEqual(grc_audit.macos_cis_file_sharing_disabled()[0], grc_audit.PASS)
        with patch.object(grc_audit, "run", return_value=(0, '"com.apple.smbd" => enabled', "")):
            self.assertEqual(grc_audit.macos_cis_file_sharing_disabled()[0], grc_audit.FAIL)
        with patch.object(grc_audit, "run", return_value=(0, "disabled services = { }", "")):
            self.assertEqual(grc_audit.macos_cis_file_sharing_disabled()[0], grc_audit.MANUAL)

    def test_printer_sharing_cupsctl_pass_fail_and_unknown(self):
        with patch.object(grc_audit, "run", return_value=(0, "share_printers=0", "")):
            self.assertEqual(grc_audit.macos_cis_printer_sharing_disabled()[0], grc_audit.PASS)
        with patch.object(grc_audit, "run", return_value=(0, "share_printers=1", "")):
            self.assertEqual(grc_audit.macos_cis_printer_sharing_disabled()[0], grc_audit.FAIL)
        with patch.object(grc_audit, "run", return_value=(0, "BrowseLocalProtocols=dnssd", "")):
            self.assertEqual(grc_audit.macos_cis_printer_sharing_disabled()[0], grc_audit.MANUAL)

    def test_remote_apple_events_off_and_on(self):
        with patch.object(grc_audit, "run", return_value=(0, "Remote Apple Events: Off", "")):
            self.assertEqual(grc_audit.macos_cis_remote_apple_events_disabled()[0], grc_audit.PASS)
        with patch.object(grc_audit, "run", return_value=(0, "Remote Apple Events: On", "")):
            self.assertEqual(grc_audit.macos_cis_remote_apple_events_disabled()[0], grc_audit.FAIL)

    def test_internet_sharing_nat_enabled_flag(self):
        with patch.object(grc_audit, "run", return_value=(0, '{ Enabled = 0; }', "")):
            self.assertEqual(grc_audit.macos_cis_internet_sharing_disabled()[0], grc_audit.PASS)
        with patch.object(grc_audit, "run", return_value=(0, '{ Enabled = 1; }', "")):
            self.assertEqual(grc_audit.macos_cis_internet_sharing_disabled()[0], grc_audit.FAIL)
        with patch.object(grc_audit, "run", return_value=(1, "", "not found")):
            self.assertEqual(grc_audit.macos_cis_internet_sharing_disabled()[0], grc_audit.MANUAL)

    def test_bluetooth_sharing_current_user_preference(self):
        with patch.object(grc_audit, "run", return_value=(0, "0", "")):
            self.assertEqual(grc_audit.macos_cis_bluetooth_sharing_disabled()[0], grc_audit.PASS)
        with patch.object(grc_audit, "run", return_value=(0, "1", "")):
            self.assertEqual(grc_audit.macos_cis_bluetooth_sharing_disabled()[0], grc_audit.FAIL)
        with patch.object(grc_audit, "run", return_value=(1, "", "not found")):
            self.assertEqual(grc_audit.macos_cis_bluetooth_sharing_disabled()[0], grc_audit.MANUAL)



class MacOSTahoeScreenLockTests(unittest.TestCase):
    def test_screen_lock_recommendations_are_registered(self):
        ids = [check.control_id for check in grc_audit.MACOS_CIS_LEVEL1_CHECKS]
        self.assertIn("2.11.1", ids)
        self.assertIn("2.11.2", ids)
        self.assertEqual(len(ids), 53)

    def test_screen_saver_interval_threshold(self):
        with patch.object(grc_audit, "run", return_value=(0, "900", "")):
            self.assertEqual(grc_audit.macos_cis_screen_saver_interval()[0], grc_audit.PASS)
        with patch.object(grc_audit, "run", return_value=(0, "901", "")):
            self.assertEqual(grc_audit.macos_cis_screen_saver_interval()[0], grc_audit.FAIL)
        with patch.object(grc_audit, "run", return_value=(0, "0", "")):
            self.assertEqual(grc_audit.macos_cis_screen_saver_interval()[0], grc_audit.FAIL)

    def test_screen_saver_interval_missing_or_invalid_is_manual(self):
        with patch.object(grc_audit, "run", return_value=(1, "", "not found")):
            self.assertEqual(grc_audit.macos_cis_screen_saver_interval()[0], grc_audit.MANUAL)
        with patch.object(grc_audit, "run", return_value=(0, "unknown", "")):
            self.assertEqual(grc_audit.macos_cis_screen_saver_interval()[0], grc_audit.MANUAL)

    def test_screen_lock_password_enabled_and_delay_within_limit_passes(self):
        with patch.object(grc_audit, "run", side_effect=[
            (0, "1", ""), (0, "5", "")
        ]):
            self.assertEqual(grc_audit.macos_cis_screen_lock_password_delay()[0], grc_audit.PASS)

    def test_screen_lock_password_disabled_or_long_delay_fails(self):
        with patch.object(grc_audit, "run", side_effect=[
            (0, "0", ""), (0, "0", "")
        ]):
            self.assertEqual(grc_audit.macos_cis_screen_lock_password_delay()[0], grc_audit.FAIL)
        with patch.object(grc_audit, "run", side_effect=[
            (0, "1", ""), (0, "6", "")
        ]):
            self.assertEqual(grc_audit.macos_cis_screen_lock_password_delay()[0], grc_audit.FAIL)

    def test_screen_lock_query_failure_is_manual(self):
        with patch.object(grc_audit, "run", side_effect=[
            (0, "1", ""), (1, "", "not found")
        ]):
            self.assertEqual(grc_audit.macos_cis_screen_lock_password_delay()[0], grc_audit.MANUAL)



class MacOSTahoeLoginPolicyTests(unittest.TestCase):
    def test_login_policy_recommendations_are_registered(self):
        ids = [check.control_id for check in grc_audit.MACOS_CIS_LEVEL1_CHECKS]
        for recommendation_id in ("2.11.3", "2.11.4", "2.11.5", "2.12.1"):
            self.assertIn(recommendation_id, ids)
        self.assertEqual(len(ids), 53)

    def test_login_banner_remains_manual_even_when_text_is_present(self):
        with patch.object(grc_audit, "run", return_value=(0, "Authorized use only.", "")):
            self.assertEqual(grc_audit.macos_cis_login_banner_manual()[0], grc_audit.MANUAL)
        with patch.object(grc_audit, "run", return_value=(1, "", "not found")):
            self.assertEqual(grc_audit.macos_cis_login_banner_manual()[0], grc_audit.MANUAL)

    def test_login_window_fullname_uses_effective_preference(self):
        with patch.object(grc_audit, "run", return_value=(0, "1", "")):
            self.assertEqual(grc_audit.macos_cis_login_window_fullname()[0], grc_audit.PASS)
        with patch.object(grc_audit, "run", return_value=(0, "0", "")):
            self.assertEqual(grc_audit.macos_cis_login_window_fullname()[0], grc_audit.FAIL)

    def test_password_hint_setting_zero_passes_nonzero_fails(self):
        with patch.object(grc_audit, "run", return_value=(0, "0", "")):
            self.assertEqual(grc_audit.macos_cis_password_hints_disabled()[0], grc_audit.PASS)
        with patch.object(grc_audit, "run", return_value=(0, "3", "")):
            self.assertEqual(grc_audit.macos_cis_password_hints_disabled()[0], grc_audit.FAIL)
        with patch.object(grc_audit, "run", return_value=(1, "", "not found")):
            self.assertEqual(grc_audit.macos_cis_password_hints_disabled()[0], grc_audit.MANUAL)

    def test_user_password_hint_inventory_pass_fail_and_error(self):
        with patch.object(grc_audit, "run", return_value=(0, "", "")):
            self.assertEqual(grc_audit.macos_cis_user_password_hints_absent()[0], grc_audit.PASS)
        with patch.object(grc_audit, "run", return_value=(0, "alice: hint", "")):
            self.assertEqual(grc_audit.macos_cis_user_password_hints_absent()[0], grc_audit.FAIL)
        with patch.object(grc_audit, "run", return_value=(1, "", "permission denied")):
            self.assertEqual(grc_audit.macos_cis_user_password_hints_absent()[0], grc_audit.MANUAL)



class MacOSTahoeAirDropTimeAndFileVaultTests(unittest.TestCase):
    def test_new_recommendations_are_registered(self):
        ids = [check.control_id for check in grc_audit.MACOS_CIS_LEVEL1_CHECKS]
        for recommendation_id in ("2.3.1.1", "2.3.1.2", "2.3.2.1", "2.3.2.2", "2.6.6", "2.10.3"):
            self.assertIn(recommendation_id, ids)
        self.assertEqual(len(ids), 53)

    def test_airdrop_and_airplay_profile_flags_are_inverted_correctly(self):
        with patch.object(grc_audit, "_macos_preference_bool", return_value=(grc_audit.FAIL, "false")):
            self.assertEqual(grc_audit.macos_cis_airdrop_disabled()[0], grc_audit.PASS)
            self.assertEqual(grc_audit.macos_cis_airplay_receiver_disabled()[0], grc_audit.PASS)
        with patch.object(grc_audit, "_macos_preference_bool", return_value=(grc_audit.PASS, "true")):
            self.assertEqual(grc_audit.macos_cis_airdrop_disabled()[0], grc_audit.FAIL)
            self.assertEqual(grc_audit.macos_cis_airplay_receiver_disabled()[0], grc_audit.FAIL)
        with patch.object(grc_audit, "_macos_preference_bool", return_value=(grc_audit.MANUAL, "missing")):
            self.assertEqual(grc_audit.macos_cis_airdrop_disabled()[0], grc_audit.MANUAL)

    def test_network_time_on_passes_off_fails_and_error_manual(self):
        with patch.object(grc_audit, "run", return_value=(0, "Network Time: On", "")):
            self.assertEqual(grc_audit.macos_cis_network_time_enabled()[0], grc_audit.PASS)
        with patch.object(grc_audit, "run", return_value=(0, "Network Time: Off", "")):
            self.assertEqual(grc_audit.macos_cis_network_time_enabled()[0], grc_audit.FAIL)
        with patch.object(grc_audit, "run", return_value=(1, "", "permission")):
            self.assertEqual(grc_audit.macos_cis_network_time_enabled()[0], grc_audit.MANUAL)

    def test_timed_service_loaded_passes_and_unknown_is_manual(self):
        with patch.object(grc_audit, "run", return_value=(0, "state = running", "")):
            self.assertEqual(grc_audit.macos_cis_timed_service_enabled()[0], grc_audit.PASS)
        with patch.object(grc_audit, "run", side_effect=[
            (1, "", "not loaded"), (0, "disabled services = { }", "")
        ]):
            self.assertEqual(grc_audit.macos_cis_timed_service_enabled()[0], grc_audit.MANUAL)
        with patch.object(grc_audit, "run", side_effect=[
            (1, "", "not loaded"), (0, '"com.apple.timed" => disabled', "")
        ]):
            self.assertEqual(grc_audit.macos_cis_timed_service_enabled()[0], grc_audit.FAIL)

    def test_wake_for_network_access_requires_all_profiles_disabled(self):
        with patch.object(grc_audit, "run", return_value=(0, "Battery Power:\nwomp 0\nAC Power:\nwomp 0", "")):
            self.assertEqual(grc_audit.macos_cis_wake_for_network_disabled()[0], grc_audit.PASS)
        with patch.object(grc_audit, "run", return_value=(0, "Battery Power:\nwomp 0\nAC Power:\nwomp 1", "")):
            self.assertEqual(grc_audit.macos_cis_wake_for_network_disabled()[0], grc_audit.FAIL)
        with patch.object(grc_audit, "run", return_value=(0, "No womp data", "")):
            self.assertEqual(grc_audit.macos_cis_wake_for_network_disabled()[0], grc_audit.MANUAL)

    def test_filevault_control_requires_encryption_and_disable_lock(self):
        with patch.object(grc_audit, "macos_filevault", return_value=(grc_audit.PASS, "FileVault is on.")), patch.object(
            grc_audit, "_macos_preference_bool", return_value=(grc_audit.PASS, "locked")
        ):
            self.assertEqual(grc_audit.macos_cis_filevault_enabled_and_locked()[0], grc_audit.PASS)
        with patch.object(grc_audit, "macos_filevault", return_value=(grc_audit.PASS, "FileVault is on.")), patch.object(
            grc_audit, "_macos_preference_bool", return_value=(grc_audit.MANUAL, "policy missing")
        ):
            self.assertEqual(grc_audit.macos_cis_filevault_enabled_and_locked()[0], grc_audit.MANUAL)
        with patch.object(grc_audit, "macos_filevault", return_value=(grc_audit.FAIL, "FileVault is off.")):
            self.assertEqual(grc_audit.macos_cis_filevault_enabled_and_locked()[0], grc_audit.FAIL)



class MacOSTahoeManualRecommendationTests(unittest.TestCase):
    def test_manual_recommendations_are_registered_with_stable_ids(self):
        ids = [check.control_id for check in grc_audit.MACOS_CIS_LEVEL1_CHECKS]
        for recommendation_id in ("2.3.3.5", "2.3.4.2", "2.6.8"):
            self.assertIn(recommendation_id, ids)
        self.assertEqual(len(ids), 53)

    def test_remote_management_time_machine_and_admin_preference_controls_remain_manual(self):
        self.assertEqual(grc_audit.macos_cis_remote_management_manual()[0], grc_audit.MANUAL)
        self.assertEqual(grc_audit.macos_cis_time_machine_encryption_manual()[0], grc_audit.MANUAL)
        self.assertEqual(grc_audit.macos_cis_system_preferences_admin_password_manual()[0], grc_audit.MANUAL)



class MacOSTahoeManualUiRecommendationTests(unittest.TestCase):
    def test_manual_ui_recommendations_are_registered(self):
        ids = [check.control_id for check in grc_audit.MACOS_CIS_LEVEL1_CHECKS]
        for recommendation_id in ("2.4.1", "2.7.1", "2.8.1", "2.9.1"):
            self.assertIn(recommendation_id, ids)
        self.assertEqual(len(ids), 53)

    def test_ui_and_privacy_recommendations_remain_manual(self):
        self.assertEqual(grc_audit.macos_cis_menu_bar_control_center_manual()[0], grc_audit.MANUAL)
        self.assertEqual(grc_audit.macos_cis_hot_corners_manual()[0], grc_audit.MANUAL)
        self.assertEqual(grc_audit.macos_cis_universal_control_manual()[0], grc_audit.MANUAL)
        self.assertEqual(grc_audit.macos_cis_help_apple_search_manual()[0], grc_audit.MANUAL)



class MacOSTahoePowerNapTests(unittest.TestCase):
    def test_power_nap_recommendation_is_registered(self):
        ids = [check.control_id for check in grc_audit.MACOS_CIS_LEVEL1_CHECKS]
        self.assertIn("2.10.2", ids)
        self.assertEqual(len(ids), 53)

    def test_power_nap_checks_intel_hardware_and_all_power_profiles(self):
        with patch.object(grc_audit, "run", side_effect=[
            (0, "Intel(R) Core(TM) i7", ""),
            (0, "Battery Power:\npowernap 0\nAC Power:\npowernap 0", ""),
        ]):
            self.assertEqual(grc_audit.macos_cis_power_nap_disabled()[0], grc_audit.PASS)
        with patch.object(grc_audit, "run", side_effect=[
            (0, "Intel(R) Core(TM) i7", ""),
            (0, "Battery Power:\npowernap 0\nAC Power:\npowernap 1", ""),
        ]):
            self.assertEqual(grc_audit.macos_cis_power_nap_disabled()[0], grc_audit.FAIL)

    def test_power_nap_non_intel_and_missing_data_are_manual(self):
        with patch.object(grc_audit, "run", return_value=(0, "Apple M4", "")):
            self.assertEqual(grc_audit.macos_cis_power_nap_disabled()[0], grc_audit.MANUAL)
        with patch.object(grc_audit, "run", return_value=(1, "", "sysctl failed")):
            self.assertEqual(grc_audit.macos_cis_power_nap_disabled()[0], grc_audit.MANUAL)



class MacOSTahoeGuestLoginTests(unittest.TestCase):
    def test_guest_and_automatic_login_recommendations_are_registered(self):
        ids = [check.control_id for check in grc_audit.MACOS_CIS_LEVEL1_CHECKS]
        self.assertIn("2.13.1", ids)
        self.assertIn("2.13.2", ids)
        self.assertIn("2.13.3", ids)
        self.assertEqual(len(ids), 53)

    def test_guest_account_check_uses_existing_native_evidence(self):
        with patch.object(grc_audit, "macos_guest_account", return_value=(grc_audit.PASS, "Guest disabled")):
            self.assertEqual(grc_audit.macos_cis_guest_account_disabled()[0], grc_audit.PASS)
        with patch.object(grc_audit, "macos_guest_account", return_value=(grc_audit.FAIL, "Guest enabled")):
            self.assertEqual(grc_audit.macos_cis_guest_account_disabled()[0], grc_audit.FAIL)

    def test_guest_smb_access_is_explicitly_manual(self):
        self.assertEqual(grc_audit.macos_cis_guest_smb_access_manual()[0], grc_audit.MANUAL)

    def test_automatic_login_configured_fails_absent_passes_and_unknown_manual(self):
        with patch.object(grc_audit, "run", return_value=(0, "alice", "")):
            self.assertEqual(grc_audit.macos_cis_automatic_login_disabled()[0], grc_audit.FAIL)
        with patch.object(grc_audit, "run", return_value=(1, "", "The domain/default pair does not exist")):
            self.assertEqual(grc_audit.macos_cis_automatic_login_disabled()[0], grc_audit.PASS)
        with patch.object(grc_audit, "run", return_value=(1, "", "permission denied")):
            self.assertEqual(grc_audit.macos_cis_automatic_login_disabled()[0], grc_audit.MANUAL)



class MacOSTahoeAppleIntelligenceManualTests(unittest.TestCase):
    def test_apple_intelligence_and_siri_recommendations_are_registered(self):
        ids = [check.control_id for check in grc_audit.MACOS_CIS_LEVEL1_CHECKS]
        for recommendation_id in ("2.5.1.2", "2.5.1.3", "2.5.1.4", "2.5.1.5",
                                  "2.5.1.6", "2.5.1.7", "2.5.2.1", "2.5.2.2"):
            self.assertIn(recommendation_id, ids)
        self.assertEqual(len(ids), 53)

    def test_apple_intelligence_and_siri_controls_remain_manual(self):
        functions = (
            grc_audit.macos_cis_external_intelligence_extensions_manual,
            grc_audit.macos_cis_writing_tools_manual,
            grc_audit.macos_cis_mail_summarization_manual,
            grc_audit.macos_cis_notes_summarization_manual,
            grc_audit.macos_cis_safari_reader_summarization_manual,
            grc_audit.macos_cis_mail_smart_replies_manual,
            grc_audit.macos_cis_siri_disabled_manual,
            grc_audit.macos_cis_siri_listening_disabled_manual,
        )
        for check in functions:
            self.assertEqual(check()[0], grc_audit.MANUAL)



class MacOSTahoeAnalyticsManualTests(unittest.TestCase):
    def test_analytics_privacy_recommendations_are_registered(self):
        ids = [check.control_id for check in grc_audit.MACOS_CIS_LEVEL1_CHECKS]
        for recommendation_id in ("2.6.3.1", "2.6.3.2", "2.6.3.3", "2.6.3.4", "2.6.3.5", "2.6.4"):
            self.assertIn(recommendation_id, ids)
        self.assertEqual(len(ids), 53)

    def test_analytics_privacy_controls_remain_manual(self):
        functions = (
            grc_audit.macos_cis_share_mac_analytics_manual,
            grc_audit.macos_cis_improve_siri_dictation_manual,
            grc_audit.macos_cis_assistive_voice_analytics_manual,
            grc_audit.macos_cis_share_with_app_developers_manual,
            grc_audit.macos_cis_share_icloud_analytics_manual,
            grc_audit.macos_cis_limit_ad_tracking_manual,
        )
        for check in functions:
            self.assertEqual(check()[0], grc_audit.MANUAL)

if __name__ == "__main__":
    unittest.main()
