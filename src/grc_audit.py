#!/usr/bin/env python3
"""
GRC Audit Tool (Open Source)
=============================
A cross-platform (Linux / Windows / macOS) local system audit utility that
performs a lightweight Governance, Risk & Compliance style technical check
using indicative CIS Controls v8.1 and NIST CSF 2.0 crosswalks, using only the Python
standard library plus native OS command-line utilities that ship with the
operating system (or common open-source packages such as ufw/firewalld,
auditd, etc.). No telemetry or report uploads occur; selected package-update checks may contact configured OS update repositories.

Output: a self-contained HTML report + a machine-readable JSON report.

Usage:
    python grc_audit.py [--out DIR] [--json-only]

When packaged with PyInstaller, this becomes a standalone executable that
requires no Python installation on the target machine.
"""

import argparse
import datetime
import functools
import json
import os
import platform
import shlex
import shutil
import socket
import subprocess
import sys
from reports.html import render_html
from core.models import CONTROL_MAPPINGS as CONTROL_MAPPINGS, Check, FAIL, INFO, MANUAL, PASS, WARN
from core.reporting import summarize_results
from platforms.linux.ssh import root_login_ssh_check
from platforms.linux.updates import pending_updates_check
from platforms.linux.auditd import auditd_status_check
from platforms.linux.disk_encryption import root_filesystem_encryption_check
from platforms.linux.firewall import firewall_status_check
from platforms.linux.password_aging import password_aging_policy_check
from platforms.linux.privileged_groups import privileged_group_membership_check
from platforms.windows.firewall import windows_firewall_status_check
from platforms.windows.defender import windows_defender_status_check
from platforms.windows.updates import pending_windows_updates_check
from platforms.macos.firewall import firewall_status_check as macos_firewall_status_check
from platforms.macos.filevault import filevault_status_check as macos_filevault_status_check
from platforms.macos.gatekeeper import gatekeeper_status_check
from platforms.macos.launchd import launchd_service_disabled
from platforms.macos.sip import sip_status_check
from platforms.macos.updates import (
    macos_preference_bool,
    security_response_preferences_check,
    software_updates_installed,
)

VERSION = "1.1.1"

# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def run(cmd, timeout=8):
    """Run a native command without a shell; return (returncode, stdout, stderr)."""
    try:
        # Always execute an argument vector; never invoke a shell for audit commands.
        args = list(cmd) if isinstance(cmd, (list, tuple)) else shlex.split(cmd)
        p = subprocess.run(
            args, shell=False, capture_output=True,
            text=True, timeout=timeout
        )
        return p.returncode, (p.stdout or "").strip(), (p.stderr or "").strip()
    except Exception as e:
        return -1, "", str(e)


def which(binary):
    return shutil.which(binary) is not None


def is_admin():
    try:
        if platform.system() == "Windows":
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        return os.geteuid() == 0
    except Exception:
        return False


# --------------------------------------------------------------------------
# Cross-cutting checks (all OS)
# --------------------------------------------------------------------------

def c_hostname_os():
    info = f"{platform.system()} {platform.release()} ({platform.version()}) — host: {socket.gethostname()}"
    return INFO, info


def c_architecture():
    return INFO, f"{platform.machine()} / Python {platform.python_version()}"


def c_admin_privileges():
    if is_admin():
        return INFO, "Audit is running with elevated/root privileges. Protect the execution environment and review privileged operations."
    return INFO, "Audit is running as a standard user; some privileged checks may be incomplete and require manual verification."


def c_open_ports_localhost():
    """Probe common TCP ports on IPv4 loopback; this does not enumerate other interfaces or IPv6 listeners."""
    common_ports = [21, 22, 23, 25, 80, 135, 139, 443, 445, 3306, 3389, 5432, 5900]
    open_ports = []
    for port in common_ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.3)
        try:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                open_ports.append(port)
        except Exception:
            pass
        finally:
            s.close()
    if not open_ports:
        return PASS, "No responses on common TCP ports at 127.0.0.1. This does not verify other interfaces or IPv6 listeners."
    risky = {23: "Telnet", 21: "FTP", 445: "SMB", 3389: "RDP", 5900: "VNC"}
    flagged = [f"{p} ({risky[p]})" for p in open_ports if p in risky]
    if flagged:
        return WARN, f"Open ports detected: {open_ports}. Higher-risk services found: {', '.join(flagged)}. Confirm these are required and firewalled from untrusted networks."
    return INFO, f"Open ports detected: {open_ports}."


# --------------------------------------------------------------------------
# Linux checks
# --------------------------------------------------------------------------

def linux_firewall():
    """Check Linux firewall state through the platform-specific module."""
    return firewall_status_check(
        which,
        run,
        manual=MANUAL,
        passed=PASS,
        failed=FAIL,
        warn=WARN,
    )

def linux_disk_encryption():
    """Check LUKS evidence for the root filesystem through the Linux module."""
    return root_filesystem_encryption_check(
        run,
        manual=MANUAL,
        passed=PASS,
        warn=WARN,
    )


def linux_auditd():
    """Check Linux Audit state through the platform-specific module."""
    return auditd_status_check(
        which,
        run,
        manual=MANUAL,
        passed=PASS,
        warn=WARN,
        failed=FAIL,
    )


def linux_updates_pending():
    """Check package update availability using the platform-specific module."""
    return pending_updates_check(
        which,
        run,
        manual=MANUAL,
        passed=PASS,
        warn=WARN,
    )


def linux_root_login_ssh():
    """Evaluate effective SSH settings for a representative root connection."""
    return root_login_ssh_check(
        which,
        run,
        info=INFO,
        manual=MANUAL,
        passed=PASS,
        failed=FAIL,
    )


def linux_password_aging():
    """Inspect Linux password aging defaults through the platform module."""
    return password_aging_policy_check(run, info=INFO, manual=MANUAL)


def linux_wheel_sudo_members():
    """Enumerate sudo/wheel group membership through the platform module."""
    return privileged_group_membership_check(run, info=INFO, manual=MANUAL)


LINUX_CHECKS = [
    Check(
        "NET-01", "Host-based firewall is active", "Network Security", linux_firewall,
        benchmark={
            "evidence_source": "ufw status; firewall-cmd --state; iptables -L -n (fallback)",
            "evidence_method": "Read-only native firewall-manager and iptables status queries",
            "evidence_scope": "Detected host firewall manager state; iptables fallback inspects the IPv4 filter INPUT chain listing",
            "evidence_limitations": "Does not validate the complete ruleset, nftables, IPv6, cloud/network firewalls, or policy appropriateness.",
        },
    ),
    Check(
        "ENC-01", "Root filesystem has a LUKS-backed block device", "Encryption", linux_disk_encryption,
        benchmark={
            "evidence_source": "findmnt -n -o SOURCE --target /; lsblk --inverse --json --output NAME,TYPE,FSTYPE",
            "evidence_method": "Read-only root mount-source and block-device ancestry queries",
            "evidence_scope": "LUKS ancestry of the root filesystem block device only",
            "evidence_limitations": "Does not assess other mounted volumes, cryptographic parameters, key management, or encryption recovery controls.",
        },
    ),
    Check(
        "LOG-01", "Linux audit subsystem enabled", "Logging & Auditing", linux_auditd,
        benchmark={
            "evidence_source": "auditctl -s; systemctl is-active auditd (fallback)",
            "evidence_method": "Read-only Linux Audit status or auditd service-state query",
            "evidence_scope": "Audit subsystem enabled state or auditd service activity only",
            "evidence_limitations": "Does not verify rule coverage, event collection quality, forwarding, monitoring, or retention.",
        },
    ),
    Check(
        "PATCH-01", "OS package updates are current", "Patch Management", linux_updates_pending,
        benchmark={
            "evidence_source": "apt list --upgradable; dnf check-update -q; yum check-update -q",
            "evidence_method": "Read-only pending-update queries against the detected native package manager",
            "evidence_scope": "Pending packages reported by configured repositories at scan time",
            "evidence_limitations": "Does not establish repository metadata freshness, third-party application coverage, patch-age thresholds, deployment SLAs, or reboot completion.",
        },
    ),
    Check(
        "ACC-06", "SSH root login restricted", "Access Control", linux_root_login_ssh,
        benchmark={
            "evidence_source": "sshd -T -C user=root,host=localhost,addr=127.0.0.1",
            "evidence_method": "Read-only effective sshd configuration query with a representative connection context",
            "evidence_scope": "Effective PermitRootLogin value for root connecting from the localhost context",
            "evidence_limitations": "Match rules may differ for other connection contexts; does not assess authorized keys, PAM, MFA, or every remote source.",
        },
    ),
    Check(
        "ACC-07", "Password aging policy configured", "Access Control", linux_password_aging,
        benchmark={
            "evidence_source": "grep -E '^(PASS_MAX_DAYS|PASS_MIN_DAYS)' /etc/login.defs",
            "evidence_method": "Read-only extraction of password-aging defaults from the system login.defs file",
            "evidence_scope": "PASS_MAX_DAYS and PASS_MIN_DAYS defaults configured in /etc/login.defs",
            "evidence_limitations": "Does not inspect per-account chage values, password-aging overrides, account lockout, or effective policy from other identity sources.",
        },
    ),
    Check(
        "ACC-03", "Privileged group membership enumerated", "Access Control", linux_wheel_sudo_members,
        benchmark={
            "evidence_source": "getent group sudo; getent group wheel",
            "evidence_method": "Read-only lookup of sudo and wheel group records through the system Name Service Switch configuration",
            "evidence_scope": "Members explicitly listed in the sudo and wheel group records returned by NSS",
            "evidence_limitations": "Does not identify users with these groups as their primary GID, sudoers grants outside these groups, command-specific sudo rules, or authorization from other mechanisms.",
        },
    ),
]

# --------------------------------------------------------------------------
# Windows checks
# --------------------------------------------------------------------------

def _powershell(cmd, timeout=12):
    return run(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd], timeout=timeout)


def windows_firewall():
    """Inspect Windows Firewall profiles through the platform module."""
    return windows_firewall_status_check(run, passed=PASS, failed=FAIL, manual=MANUAL)


def windows_bitlocker():
    command = (
        "Get-BitLockerVolume | Where-Object { $_.VolumeType -in @('OperatingSystem','FixedData') } "
        "| Select-Object MountPoint,VolumeType,VolumeStatus,ProtectionStatus | ConvertTo-Json -Compress"
    )
    rc, out, _ = _powershell(command, timeout=25)
    if rc != 0 or not out.strip():
        return MANUAL, "Could not enumerate fixed BitLocker volumes; verify manually with suitable permissions."
    try:
        volumes = json.loads(out)
        if isinstance(volumes, dict):
            volumes = [volumes]
        if not isinstance(volumes, list) or not volumes:
            return MANUAL, "No fixed OS/data volumes were returned by BitLocker; applicability requires manual verification."
        incomplete, unprotected = [], []
        for volume in volumes:
            mount = str(volume.get("MountPoint") or "unknown volume")
            state = str(volume.get("VolumeStatus") or "").lower().replace(" ", "")
            protection = str(volume.get("ProtectionStatus") or "").lower()
            if not state or not protection:
                incomplete.append(mount)
            elif state != "fullyencrypted" or protection != "on":
                unprotected.append(mount)
        if incomplete:
            return MANUAL, "BitLocker state could not be fully interpreted for: " + ", ".join(incomplete)
        if unprotected:
            return FAIL, "BitLocker is not fully encrypted with protection ON for all fixed OS/data volumes: " + ", ".join(unprotected)
        return PASS, f"BitLocker reports full encryption and protection ON for all {len(volumes)} fixed OS/data volume(s)."
    except (ValueError, TypeError, AttributeError):
        return MANUAL, "BitLocker returned an unexpected response; verify all fixed volumes manually."


def windows_defender():
    """Distinguish active third-party AV from Defender being unprotected."""
    return windows_defender_status_check(
        _powershell, passed=PASS, failed=FAIL, info=INFO, manual=MANUAL
    )


def windows_updates():
    """Query Windows Update Agent for applicable, non-hidden, uninstalled updates."""
    return pending_windows_updates_check(
        _powershell, passed=PASS, warning=WARN, manual=MANUAL
    )
def windows_guest_account():
    rc, out, _ = run("net user Guest")
    if rc == 0 and out:
        if "Account active" in out:
            line = [policy_line for policy_line in out.splitlines() if "Account active" in policy_line][0]
            if "No" in line:
                return PASS, "Built-in Guest account is disabled."
            return FAIL, "Built-in Guest account is enabled."
    return MANUAL, "Could not query the built-in Guest account status."


def windows_admin_group():
    rc, out, _ = run("net localgroup administrators")
    if rc == 0 and out:
        lines = out.splitlines()
        try:
            start = next(i for i, row in enumerate(lines) if row.startswith("---")) + 1
            members = [row.strip() for row in lines[start:] if row.strip() and not row.lower().startswith("the command")]
            return INFO, f"Local Administrators group members: {', '.join(members) if members else 'none parsed'}"
        except StopIteration:
            return INFO, out
    return MANUAL, "Could not enumerate local Administrators group."


def windows_screen_lock():
    rc, out, _ = run(
        'reg query "HKCU\\Control Panel\\Desktop" /v ScreenSaveTimeOut'
    )
    if rc == 0 and out:
        return INFO, out.strip().splitlines()[-1]
    return MANUAL, "Screen-lock timeout registry value not set or not readable for the current user."


def windows_cis_benchmark_metadata():
    """Identify the applicable Windows 11 or Windows Server 2022 CIS benchmark."""
    command = (
        "$cv = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'; "
        "$cs = Get-CimInstance -ClassName Win32_ComputerSystem; "
        "[pscustomobject]@{edition_id=$cv.EditionID; product_name=$cv.ProductName; "
        "build=[int]$cv.CurrentBuildNumber; domain_role=[int]$cs.DomainRole} | ConvertTo-Json -Compress"
    )
    rc, out, _ = _powershell(command)
    if rc != 0 or not out.strip():
        return MANUAL, None, "Could not identify Windows edition, build, and server role from native inventory."
    try:
        data = json.loads(out)
        edition = str(data.get("edition_id") or "").strip()
        product = str(data.get("product_name") or "").strip()
        build = int(data.get("build"))
        domain_role = int(data.get("domain_role")) if data.get("domain_role") is not None else None
    except (ValueError, TypeError, AttributeError):
        return MANUAL, None, "Windows edition/build/role inventory returned an unrecognized response."

    if "windows server" in product.lower():
        if "2022" not in product or build != 20348:
            return MANUAL, None, f"Detected {product or 'an unknown Windows Server product'} build {build}; only Windows Server 2022 build 20348 is mapped."
        server_roles = {
            3: "Level 1 - Member Server",
            4: "Level 1 - Domain Controller",
            5: "Level 1 - Domain Controller",
        }
        server_role = server_roles.get(domain_role)
        if server_role is None:
            if domain_role == 2:
                return MANUAL, None, (
                    "Windows Server 2022 is a standalone/workgroup server. The CIS Windows Server 2022 "
                    "v5.1.0 benchmark is role-specific for domain-joined Member Servers and Domain Controllers; "
                    "the separate Stand-alone benchmark v2.0.1 must be selected and assessed independently."
                )
            return MANUAL, None, f"Windows Server 2022 domain role {domain_role!r} is not mapped to the Member Server or Domain Controller Level 1 profile."
        is_member_server = domain_role == 3
        metadata = {
            "benchmark": "CIS Microsoft Windows Server 2022 Benchmark",
            "benchmark_family": "Microsoft Windows Server 2022",
            "version": "5.1.0",
            "profile": server_role,
            "server_role": "Member Server" if is_member_server else "Domain Controller",
            "edition_id": edition,
            "product_name": product,
            "build": build,
            "domain_role": domain_role,
            "recommendations_assessed": 14 if is_member_server else 10,
            "recommendations_automated": 12 if is_member_server else 10,
            "recommendations_manual": 2 if is_member_server else 0,
            "assessment_scope": (
                "Twelve automated account-policy and local-account recommendations and two manual "
                "Member Server-only recommendations are assessed; other Level 1 recommendations are not assessed."
                if is_member_server else
                "Ten automated shared account-policy recommendations are assessed; Member Server-only "
                "recommendation 1.2.3 and all other Level 1 recommendations are not assessed."
            ),
            "compliance_claim": False,
        }
        return PASS, metadata, f"Selected CIS Microsoft Windows Server 2022 Benchmark v5.1.0, {server_role}."
    
    # The registry ProductName can continue to say "Windows 10" after an in-place
    # Windows 11 upgrade; the client build number is the reliable major-version gate.
    if build < 22000 or not product.lower().startswith("windows "):
        return MANUAL, None, f"Detected {product or 'an unknown Windows product'} build {build}; Windows 11 benchmark is not applicable."
    enterprise_editions = {"Enterprise", "EnterpriseN", "EnterpriseS", "EnterpriseG"}
    standalone_editions = {
        "Core", "CoreN", "CoreSingleLanguage", "CoreCountrySpecific",
        "Professional", "ProfessionalN", "ProfessionalEducation", "ProfessionalWorkstation",
    }
    if edition in enterprise_editions:
        title = "CIS Microsoft Windows 11 Enterprise Benchmark"
        version = "5.1.1"
    elif edition in standalone_editions:
        title = "CIS Microsoft Windows 11 Stand-alone Benchmark"
        version = "5.0.1"
    else:
        return MANUAL, None, f"Windows 11 edition {edition or 'unknown'} is not mapped to a supported CIS benchmark; select the applicable benchmark manually."
    metadata = {
        "benchmark": title,
        "benchmark_family": "Microsoft Windows 11",
        "version": version,
        "profile": "Level 1",
        "edition_id": edition,
        "product_name": product,
        "build": build,
        "recommendations_assessed": 14,
        "recommendations_automated": 12,
        "recommendations_manual": 2,
        "assessment_scope": "Twelve automated account-policy recommendations and two manual account-policy recommendations are assessed; other Level 1 recommendations are not assessed.",
        "compliance_claim": False,
    }
    return PASS, metadata, f"Selected {title} v{version}, Level 1, for edition {edition} (build {build})."


@functools.lru_cache(maxsize=1)
def _windows_cis_account_policy_snapshot():
    """Export effective local security policy once; no policy settings are changed."""
    script = r"""
$path = Join-Path $env:TEMP ([guid]::NewGuid().ToString() + '.inf')
try {
  & secedit.exe /export /cfg $path /areas SECURITYPOLICY | Out-Null
  if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $path)) {
    throw 'secedit export failed'
  }
  $lines = Get-Content -LiteralPath $path
  function Read-PolicyValue([string]$name) {
    $line = $lines | Where-Object { $_ -match ('^\s*' + [regex]::Escape($name) + '\s*=') } | Select-Object -First 1
    if ($null -eq $line) { return $null }
    return (($line -split '=', 2)[1]).Trim()
  }
  $relax = $null
  try {
    $sam = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\SAM' -ErrorAction Stop
    if ($sam.GetValueNames() -contains 'RelaxMinimumPasswordLengthLimits') {
      $relax = [int]$sam.GetValue('RelaxMinimumPasswordLengthLimits')
    } else {
      $relax = 0
    }
  } catch [System.Management.Automation.ItemNotFoundException] { $relax = 0 }
    catch { $relax = $null }
  $limitBlankPasswordUse = $null
  try {
    $lsa = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'LimitBlankPasswordUse' -ErrorAction Stop
    $limitBlankPasswordUse = [int]$lsa.LimitBlankPasswordUse
  } catch { $limitBlankPasswordUse = $null }
  [pscustomobject]@{
    PasswordHistorySize = Read-PolicyValue 'PasswordHistorySize'
    MaximumPasswordAge = Read-PolicyValue 'MaximumPasswordAge'
    MinimumPasswordAge = Read-PolicyValue 'MinimumPasswordAge'
    MinimumPasswordLength = Read-PolicyValue 'MinimumPasswordLength'
    PasswordComplexity = Read-PolicyValue 'PasswordComplexity'
    ClearTextPassword = Read-PolicyValue 'ClearTextPassword'
    RelaxMinimumPasswordLengthLimits = $relax
    LockoutDuration = Read-PolicyValue 'LockoutDuration'
    LockoutBadCount = Read-PolicyValue 'LockoutBadCount'
    ResetLockoutCount = Read-PolicyValue 'ResetLockoutCount'
    LimitBlankPasswordUse = $limitBlankPasswordUse
  } | ConvertTo-Json -Compress
} finally {
  Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
}
"""
    rc, out, err = _powershell(script, timeout=25)
    if rc != 0 or not out.strip():
        return None, f"Could not export effective local security policy: {err or 'secedit returned no data'}"
    try:
        values = json.loads(out)
        if not isinstance(values, dict):
            raise ValueError("expected JSON object")
        return values, ""
    except (ValueError, TypeError):
        return None, "Effective local security policy export returned invalid JSON."


def _windows_cis_numeric_policy_check(setting, requirement, predicate):
    values, error = _windows_cis_account_policy_snapshot()
    if values is None:
        return MANUAL, error
    raw = values.get(setting)
    if raw is None or str(raw).strip() == "":
        return MANUAL, f"Effective policy value {setting} was not present in the secedit export."
    try:
        value = int(str(raw).strip())
    except (ValueError, TypeError):
        return MANUAL, f"Effective policy value {setting} was not numeric: {raw!r}."
    if not predicate(value):
        return FAIL, f"Observed {setting}={value}; does not meet Level 1 requirement: {requirement}."
    if setting in ("LockoutDuration", "ResetLockoutCount"):
        other_setting = "ResetLockoutCount" if setting == "LockoutDuration" else "LockoutDuration"
        other_raw = values.get(other_setting)
        if other_raw is None or str(other_raw).strip() == "":
            return MANUAL, f"Could not verify the relationship between {setting} and {other_setting}."
        try:
            other_value = int(str(other_raw).strip())
        except (ValueError, TypeError):
            return MANUAL, f"Could not interpret {other_setting}={other_raw!r}."
        if setting == "LockoutDuration" and value < other_value:
            return FAIL, f"Observed lockout duration {value} minutes is less than reset interval {other_value} minutes."
        if setting == "ResetLockoutCount" and other_value < value:
            return FAIL, f"Observed reset interval {value} minutes exceeds lockout duration {other_value} minutes."
    return PASS, f"Observed {setting}={value}; meets Level 1 requirement: {requirement}."


def _windows_cis_benchmark_check(recommendation_id, title, setting, requirement, predicate):
    return Check(
        recommendation_id,
        title,
        "CIS Windows 11 Benchmark — Level 1",
        lambda: _windows_cis_numeric_policy_check(setting, requirement, predicate),
        benchmark={
            "authority": "CIS",
            "benchmark_family": "Microsoft Windows 11",
            "profile": "Level 1",
            "recommendation_id": recommendation_id,
            "evidence_source": "secedit.exe /export /cfg (SECURITYPOLICY); SAM policy registry values",
            "evidence_method": "Read-only export of effective local security policy plus targeted registry reads for settings not included in the secedit export",
            "evidence_scope": "The specific password and account-lockout values named by each recommendation in the local effective policy snapshot",
            "evidence_limitations": "Does not independently resolve domain Group Policy precedence, all security templates, per-user rights assignments, or unrelated CIS recommendations.",
        },
    )


def _windows_server_2022_cis_check(recommendation_id, title, setting, requirement, predicate, profile="Level 1"):
    return Check(
        recommendation_id,
        title,
        "CIS Microsoft Windows Server 2022 Benchmark — Level 1",
        lambda: _windows_cis_numeric_policy_check(setting, requirement, predicate),
        benchmark={
            "authority": "CIS",
            "benchmark_family": "Microsoft Windows Server 2022",
            "profile": profile,
            "recommendation_id": recommendation_id,
            "evidence_source": "secedit.exe /export /cfg (SECURITYPOLICY); SAM policy registry values",
            "evidence_method": "Read-only export of effective local security policy plus targeted registry reads for settings not included in the secedit export",
            "evidence_scope": "The specific password and account-lockout values named by each recommendation in the local effective policy snapshot",
            "evidence_limitations": "Does not independently resolve domain Group Policy precedence, all security templates, per-user rights assignments, or unrelated CIS recommendations.",
        },
    )


WINDOWS_SERVER_2022_CIS_LEVEL1_CHECKS = [
    _windows_server_2022_cis_check("1.1.1", "Enforce password history is set to 24 or more passwords", "PasswordHistorySize", "24 or more passwords", lambda value: value >= 24),
    _windows_server_2022_cis_check("1.1.2", "Maximum password age is 365 or fewer days, but not 0", "MaximumPasswordAge", "1–365 days", lambda value: 1 <= value <= 365),
    _windows_server_2022_cis_check("1.1.3", "Minimum password age is 1 or more day(s)", "MinimumPasswordAge", "1 or more days", lambda value: value >= 1),
    _windows_server_2022_cis_check("1.1.4", "Minimum password length is 14 or more characters", "MinimumPasswordLength", "14 or more characters", lambda value: value >= 14),
    _windows_server_2022_cis_check("1.1.5", "Password complexity requirements are enabled", "PasswordComplexity", "Enabled (1)", lambda value: value == 1),
    _windows_server_2022_cis_check("1.1.6", "Relax minimum password length limits is enabled", "RelaxMinimumPasswordLengthLimits", "Enabled (1)", lambda value: value == 1),
    _windows_server_2022_cis_check("1.1.7", "Reversible password encryption is disabled", "ClearTextPassword", "Disabled (0)", lambda value: value == 0),
    _windows_server_2022_cis_check("1.2.1", "Account lockout duration is 15 or more minutes", "LockoutDuration", "15 or more minutes", lambda value: value >= 15),
    _windows_server_2022_cis_check("1.2.2", "Account lockout threshold is 5 or fewer invalid attempts, but not 0", "LockoutBadCount", "1–5 invalid attempts", lambda value: 1 <= value <= 5),
    Check(
        "1.2.3",
        "Allow Administrator account lockout is enabled (Member Server only)",
        "CIS Microsoft Windows Server 2022 Benchmark — Level 1 - Member Server",
        lambda: (MANUAL, "Manual verification required: confirm 'Allow Administrator account lockout' is enabled in the effective Member Server security policy."),
        benchmark={
            "authority": "CIS",
            "benchmark_family": "Microsoft Windows Server 2022",
            "profile": "Level 1 - Member Server",
            "recommendation_id": "1.2.3",
            "applicability": "Member Server only",
            "evidence_source": "Manual review of effective local/domain security policy",
            "evidence_method": "Manual inspection of the effective security policy and applicable domain policy settings",
            "evidence_scope": "The specific Administrator account-lockout or account-rename recommendation under review",
            "evidence_limitations": "No automated policy value is collected; reviewer must resolve local/domain precedence and retain supporting evidence.",
        },
    ),
    _windows_server_2022_cis_check("1.2.4", "Reset account lockout counter after 15 or more minutes", "ResetLockoutCount", "15 or more minutes", lambda value: value >= 15),
]


WINDOWS_SERVER_2022_CIS_LEVEL1_MEMBER_CHECKS = [
    Check(
        "2.3.1.1",
        "Accounts: Guest account status is disabled (Member Server only)",
        "CIS Microsoft Windows Server 2022 Benchmark — Level 1 - Member Server",
        lambda: windows_guest_account(),
        benchmark={
            "authority": "CIS",
            "benchmark_family": "Microsoft Windows Server 2022",
            "profile": "Level 1 - Member Server",
            "recommendation_id": "2.3.1.1",
            "applicability": "Member Server only",
            "evidence_source": "net user Guest (local Guest account status)",
            "evidence_method": "Read-only query of the local built-in Guest account status",
            "evidence_scope": "Enabled/disabled state reported for the local Guest account",
            "evidence_limitations": "Does not assess renamed accounts, domain guest identities, nested groups, or effective logon rights.",
        },
    ),
    _windows_server_2022_cis_check(
        "2.3.1.2",
        "Limit local account use of blank passwords to console logon only is enabled",
        "LimitBlankPasswordUse",
        "Enabled (1)",
        lambda value: value == 1,
        "Level 1 - Member Server",
    ),
    Check(
        "2.3.1.3",
        "Configure Accounts: Rename administrator account",
        "CIS Microsoft Windows Server 2022 Benchmark — Level 1 - Member Server",
        lambda: (MANUAL, "Manual verification required: confirm the built-in Administrator account rename policy is configured in the effective Member Server security policy."),
        benchmark={
            "authority": "CIS",
            "benchmark_family": "Microsoft Windows Server 2022",
            "profile": "Level 1 - Member Server",
            "recommendation_id": "2.3.1.3",
            "evidence_source": "Manual review of effective local/domain security policy",
            "evidence_method": "Manual inspection of effective local/domain security policy",
            "evidence_scope": "The specific account-policy recommendation identified by the check",
            "evidence_limitations": "No automated policy value is collected; reviewer must resolve local/domain precedence and retain supporting evidence.",
        },
    ),
]


WINDOWS_CIS_LEVEL1_ACCOUNT_POLICY_CHECKS = [
    _windows_cis_benchmark_check("1.1.1", "Enforce password history is set to 24 or more passwords", "PasswordHistorySize", "24 or more passwords", lambda value: value >= 24),
    _windows_cis_benchmark_check("1.1.2", "Maximum password age is 365 or fewer days, but not 0", "MaximumPasswordAge", "1–365 days", lambda value: 1 <= value <= 365),
    _windows_cis_benchmark_check("1.1.3", "Minimum password age is 1 or more day(s)", "MinimumPasswordAge", "1 or more days", lambda value: value >= 1),
    _windows_cis_benchmark_check("1.1.4", "Minimum password length is 14 or more characters", "MinimumPasswordLength", "14 or more characters", lambda value: value >= 14),
    _windows_cis_benchmark_check("1.1.5", "Password complexity requirements are enabled", "PasswordComplexity", "Enabled (1)", lambda value: value == 1),
    _windows_cis_benchmark_check("1.1.6", "Relax minimum password length limits is enabled", "RelaxMinimumPasswordLengthLimits", "Enabled (1)", lambda value: value == 1),
    _windows_cis_benchmark_check("1.1.7", "Reversible password encryption is disabled", "ClearTextPassword", "Disabled (0)", lambda value: value == 0),
    _windows_cis_benchmark_check("1.2.1", "Account lockout duration is 15 or more minutes", "LockoutDuration", "15 or more minutes", lambda value: value >= 15),
    _windows_cis_benchmark_check("1.2.2", "Account lockout threshold is 5 or fewer invalid attempts, but not 0", "LockoutBadCount", "1–5 invalid attempts", lambda value: 1 <= value <= 5),
    Check(
        "1.2.3",
        "Allow Administrator account lockout is enabled",
        "CIS Windows 11 Benchmark — Level 1",
        lambda: (MANUAL, "Manual verification required: confirm 'Allow Administrator account lockout' is enabled in the applicable local or domain security policy."),
        benchmark={
            "authority": "CIS",
            "benchmark_family": "Microsoft Windows 11",
            "profile": "Level 1",
            "recommendation_id": "1.2.3",
            "evidence_source": "Manual review of local/domain security policy",
            "evidence_method": "Manual inspection of the applicable local and domain security policy",
            "evidence_scope": "The Administrator account-lockout recommendation for the applicable Windows profile",
            "evidence_limitations": "No automated policy value is collected; reviewer must resolve domain policy precedence and retain supporting evidence.",
        },
    ),
    _windows_cis_benchmark_check("1.2.4", "Reset account lockout counter after 15 or more minutes", "ResetLockoutCount", "15 or more minutes", lambda value: value >= 15),
    Check(
        "2.3.1.1",
        "Accounts: Guest account status is disabled",
        "CIS Windows 11 Benchmark — Level 1",
        lambda: windows_guest_account(),
        benchmark={
            "authority": "CIS",
            "benchmark_family": "Microsoft Windows 11",
            "profile": "Level 1",
            "recommendation_id": "2.3.1.1",
            "evidence_source": "net user Guest (local Guest account status)",
            "evidence_method": "Read-only query of the local built-in Guest account status",
            "evidence_scope": "Enabled/disabled state reported for the local Guest account",
            "evidence_limitations": "Does not assess renamed accounts, domain guest identities, nested groups, or effective logon rights.",
        },
    ),
    _windows_cis_benchmark_check("2.3.1.2", "Limit local account use of blank passwords to console logon only is enabled", "LimitBlankPasswordUse", "Enabled (1)", lambda value: value == 1),
    Check(
        "2.3.1.3",
        "Accounts: Rename administrator account is configured",
        "CIS Windows 11 Benchmark — Level 1",
        lambda: (MANUAL, "Manual verification required: confirm the built-in Administrator account rename policy is configured in the applicable local or domain security policy."),
        benchmark={
            "authority": "CIS",
            "benchmark_family": "Microsoft Windows 11",
            "profile": "Level 1",
            "recommendation_id": "2.3.1.3",
            "evidence_source": "Manual review of local/domain security policy",
            "evidence_method": "Manual inspection of applicable local and domain security policy",
            "evidence_scope": "The specific Administrator account-lockout recommendation for the selected Windows profile",
            "evidence_limitations": "No automated policy value is collected; reviewer must resolve policy precedence and retain supporting evidence.",
        },
    ),
]


WINDOWS_CHECKS = [
    Check(
        "NET-01", "Windows Firewall enabled on all profiles", "Network Security", windows_firewall,
        benchmark={
            "evidence_source": "netsh advfirewall show allprofiles state",
            "evidence_method": "Read-only query of Windows Defender Firewall profile states",
            "evidence_scope": "Reported Domain, Private, and Public profile state on the local host",
            "evidence_limitations": "Does not inspect individual firewall rules, effective Group Policy provenance, third-party network controls, or remote network firewalls.",
        },
    ),
    Check(
        "ENC-01", "BitLocker disk encryption enabled", "Encryption", windows_bitlocker,
        benchmark={
            "evidence_source": "Get-BitLockerVolume (OperatingSystem and FixedData volumes)",
            "evidence_method": "Read-only BitLocker cmdlet inventory of volume encryption and protection status",
            "evidence_scope": "Fixed operating-system and data volumes returned by the local BitLocker provider",
            "evidence_limitations": "Does not validate recovery-key escrow, key rotation, algorithm strength, removable media, or volumes omitted by the provider.",
        },
    ),
    Check(
        "EPP-01", "Windows Defender antivirus enabled", "Endpoint Protection", windows_defender,
        benchmark={
            "evidence_source": "Get-MpComputerStatus; Get-CimInstance root/SecurityCenter2:AntiVirusProduct",
            "evidence_method": "Read-only Defender health query and Windows Security Center antivirus-provider inventory",
            "evidence_scope": "Defender AntivirusEnabled state and registered third-party antivirus provider state",
            "evidence_limitations": "Does not validate signature freshness, real-time protection details, tamper protection, EDR health, or provider coverage outside Security Center registration.",
        },
    ),
    Check(
        "PATCH-01", "Recent OS update history available", "Patch Management", windows_updates,
        benchmark={
            "evidence_source": "Microsoft.Update.Session / IUpdateSearcher.Search(IsInstalled=0 and IsHidden=0)",
            "evidence_method": "Read-only Windows Update Agent search for applicable, non-hidden, uninstalled updates",
            "evidence_scope": "Applicable update records returned by Windows Update Agent at scan time",
            "evidence_limitations": "Does not assess update age, deployment deadlines, third-party application patches, WSUS approval intent, or reboot completion.",
        },
    ),
    Check(
        "ACC-05", "Built-in Guest account disabled", "Access Control", windows_guest_account,
        benchmark={
            "evidence_source": "net user Guest",
            "evidence_method": "Read-only query of the built-in local Guest account status",
            "evidence_scope": "Account-active state reported for the local Guest account",
            "evidence_limitations": "Does not assess renamed accounts, domain guest identities, other local accounts, or effective remote logon rights.",
        },
    ),
    Check(
        "ACC-03", "Local Administrators group enumerated", "Access Control", windows_admin_group,
        benchmark={
            "evidence_source": "net localgroup administrators",
            "evidence_method": "Read-only enumeration of the local Administrators group",
            "evidence_scope": "Members returned by the local group query",
            "evidence_limitations": "Does not expand nested domain groups, resolve all effective administrative privileges, or inspect other privileged groups and delegated rights.",
        },
    ),
    Check(
        "ACC-04", "Current-user screen-lock timeout value", "Access Control", windows_screen_lock,
        benchmark={
            "evidence_source": "reg query HKCU\\Control Panel\\Desktop /v ScreenSaveTimeOut",
            "evidence_method": "Read-only registry query of the current user's screen-saver timeout value",
            "evidence_scope": "ScreenSaveTimeOut value in the HKCU profile of the account running the audit",
            "evidence_limitations": "Does not assess other users, screen-saver activation, password-on-resume enforcement, dynamic lock, or managed policy precedence.",
        },
    ),
]

# --------------------------------------------------------------------------
# macOS checks
# --------------------------------------------------------------------------


def macos_cis_benchmark_metadata():
    """Select the published Apple macOS CIS Level 1 benchmark by OS major version."""
    rc, out, _ = run(["/usr/bin/sw_vers", "-productVersion"])
    if rc != 0 or not out.strip():
        return MANUAL, None, "Could not determine the macOS product version with sw_vers."
    product_version = out.strip()
    major = product_version.split(".", 1)[0]
    # Golden Gate has its own published benchmark, but its recommendation
    # procedures have not yet been implemented in this tool. Select the profile
    # explicitly and keep its assessment at zero rather than reusing Tahoe checks.
    if major == "27":
        return PASS, {
            "assessment": "not_implemented",
            "authority": "CIS",
            "benchmark": "CIS Apple macOS 27 Golden Gate Benchmark",
            "benchmark_family": "Apple macOS",
            "version": "1.0.0",
            "operating_system_version": product_version,
            "profile": "Level 1",
            "recommendations_total": 92,
            "recommendations_assessed": 0,
            "recommendations_automated": 0,
            "recommendations_manual": 0,
            "compliance_claim": False,
            "reference": "https://www.cisecurity.org/benchmark/apple_os",
        }, "CIS macOS 27 Golden Gate v1.0.0 Level 1 is selected, but no recommendation checks are implemented; assessment coverage is zero."
    # Tahoe remains a separate, independently reviewed profile.
    if major != "26":
        return MANUAL, None, (
            f"Detected macOS {product_version}; this implementation currently supports only "
            "CIS Apple macOS 26 Tahoe Benchmark v2.0.0 Level 1. macOS 27 Golden Gate "
            "v1.0.0 is identified separately but is not assessed. Other releases require manual selection."
        )
    selected = ("Apple macOS 26 Tahoe", "2.0.0")
    benchmark_name, benchmark_version = selected
    return PASS, {
        "assessment": "partial",
        "authority": "CIS",
        "benchmark": f"CIS {benchmark_name} Benchmark",
        "benchmark_family": "Apple macOS",
        "version": benchmark_version,
        "operating_system_version": product_version,
        "profile": "Level 1",
        "recommendations_total": 93,
        "recommendations_assessed": 53,
        "recommendations_automated": 29,
        "recommendations_manual": 24,
        "recommendations_unassessed": 40,
        "compliance_claim": False,
        "reference": "https://www.cisecurity.org/benchmark/apple_os",
    }, "Fifty-three Level 1 recommendations are represented: twenty-nine automated and twenty-four manual; remaining recommendations are not assessed."


def _macos_cis_level1_check(recommendation_id, title, func, evidence_source):
    return Check(
        recommendation_id,
        title,
        "CIS Apple macOS Benchmark — Level 1",
        func,
        benchmark={
            "authority": "CIS",
            "benchmark_family": "Apple macOS",
            "profile": "Level 1",
            "recommendation_id": recommendation_id,
            "evidence_source": evidence_source,
            "evidence_method": (
                "Manual reviewer inspection of the policy or configuration identified in evidence_source"
                if evidence_source.startswith("Manual review") or evidence_source.startswith("Manual inventory")
                else "Read-only execution of the command or preference query identified in evidence_source, interpreted by the check-specific parser"
            ),
            "evidence_scope": "The single CIS recommendation setting or service state identified by this check; no broader host or fleet assessment is implied",
            "evidence_limitations": "Does not independently establish effective MDM/DDM policy precedence, configuration-profile assignment, remote controls, or organization-wide CIS compliance; manual-review sources require retained reviewer evidence.",
        },
    )


def macos_firewall():
    """Check macOS Application Firewall state through the platform module."""
    return macos_firewall_status_check(
        run, passed=PASS, failed=FAIL, manual=MANUAL
    )


def macos_filevault():
    """Check FileVault encryption state through the platform module."""
    return macos_filevault_status_check(
        run, passed=PASS, failed=FAIL, manual=MANUAL
    )


def macos_gatekeeper():
    """Check Gatekeeper assessment enforcement through the platform module."""
    return gatekeeper_status_check(run, passed=PASS, failed=FAIL, manual=MANUAL)


def macos_sip():
    """Check System Integrity Protection through the platform module."""
    return sip_status_check(run, passed=PASS, failed=FAIL, manual=MANUAL)


def _macos_preference_bool(domain_path, key):
    """Compatibility wrapper for the macOS preference reader."""
    return macos_preference_bool(
        run, domain_path, key, passed=PASS, failed=FAIL, manual=MANUAL
    )


def macos_cis_software_updates_installed():
    """CIS 1.1: report whether Apple currently offers pending software updates."""
    return software_updates_installed(run, passed=PASS, failed=FAIL, manual=MANUAL)


def macos_cis_automatic_download_enabled():
    return _macos_preference_bool(
        "/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticDownload"
    )


def macos_cis_macos_updates_enabled():
    return _macos_preference_bool(
        "/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticallyInstallMacOSUpdates"
    )


def macos_cis_app_updates_enabled():
    return _macos_preference_bool(
        "/Library/Preferences/com.apple.commerce", "AutoUpdate"
    )


def macos_cis_security_responses_enabled():
    return security_response_preferences_check(
        _macos_preference_bool, passed=PASS, failed=FAIL, manual=MANUAL
    )


def _macos_launchd_service_disabled(service_label, service_title):
    """Compatibility wrapper for the macOS launchd policy check."""
    return launchd_service_disabled(
        run, service_label, service_title,
        passed=PASS, failed=FAIL, manual=MANUAL,
    )


def macos_cis_file_sharing_disabled():
    return _macos_launchd_service_disabled("com.apple.smbd", "File Sharing (SMB)")


def macos_cis_printer_sharing_disabled():
    rc, out, _ = run(["/usr/sbin/cupsctl"])
    normalized = out.lower().replace(" ", "")
    if rc != 0 or not out.strip():
        return MANUAL, "Could not query CUPS printer-sharing configuration."
    if "share_printers=0" in normalized or "share_printers=false" in normalized:
        return PASS, "CUPS printer sharing is disabled."
    if "share_printers=1" in normalized or "share_printers=true" in normalized:
        return FAIL, "CUPS printer sharing is enabled."
    return MANUAL, "CUPS output did not expose a recognizable share_printers setting."


def macos_cis_remote_apple_events_disabled():
    rc, out, _ = run(["/usr/sbin/systemsetup", "-getremoteappleevents"])
    normalized = out.strip().lower()
    if rc == 0 and normalized.endswith(": off"):
        return PASS, "Remote Apple Events is disabled."
    if rc == 0 and normalized.endswith(": on"):
        return FAIL, "Remote Apple Events is enabled."
    return MANUAL, "Could not determine Remote Apple Events status; elevated access may be required."


def macos_cis_internet_sharing_disabled():
    rc, out, _ = run([
        "/usr/bin/defaults", "read",
        "/Library/Preferences/SystemConfiguration/com.apple.nat", "NAT"
    ])
    normalized = out.lower().replace(" ", "")
    if rc != 0 or not out.strip():
        return MANUAL, "Could not read the Internet Sharing NAT configuration."
    if "enabled=0" in normalized or "enabled=false" in normalized:
        return PASS, "Internet Sharing NAT is disabled."
    if "enabled=1" in normalized or "enabled=true" in normalized:
        return FAIL, "Internet Sharing NAT is enabled."
    return MANUAL, "Internet Sharing NAT output did not contain a recognizable Enabled value."


def macos_cis_guest_account_disabled():
    return macos_guest_account()


def macos_cis_guest_smb_access_manual():
    return MANUAL, (
        "Verify that Guest User access to shared folders is disabled in Users & Groups. "
        "This audit does not use a configuration-changing sysadminctl invocation to infer state."
    )


def macos_cis_automatic_login_disabled():
    rc, out, err = run([
        "/usr/bin/defaults", "read",
        "/Library/Preferences/com.apple.loginwindow", "autoLoginUser"
    ])
    if rc == 0 and out.strip():
        return FAIL, "An automatic-login user is configured."
    missing_detail = (out + "\n" + err).lower()
    if rc != 0 and "does not exist" in missing_detail:
        return PASS, "No automatic-login user is configured."
    if rc != 0 and "not found" in missing_detail:
        return PASS, "No automatic-login user is configured."
    return MANUAL, "Could not safely determine automatic-login state from the system login-window preference."


def macos_cis_power_nap_disabled():
    rc, cpu, _ = run(["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"])
    if rc != 0 or not cpu.strip():
        return MANUAL, "Could not determine CPU architecture for the Intel-only Power Nap recommendation."
    if "intel" not in cpu.lower():
        return MANUAL, "Power Nap recommendation is Intel-only; detected non-Intel CPU, so applicability must be reviewed."
    rc, out, _ = run(["/usr/bin/pmset", "-g", "custom"])
    if rc != 0 or not out.strip():
        return MANUAL, "Could not query Power Nap state across power profiles."
    values = [
        line.strip().split()[-1]
        for line in out.splitlines()
        if line.strip().lower().startswith("powernap ")
    ]
    if not values:
        return MANUAL, "Power-management output did not include Power Nap values."
    if any(value != "0" for value in values):
        return FAIL, f"Power Nap is enabled for one or more power profiles (powernap={values})."
    return PASS, "Power Nap is disabled in all reported power profiles."


def macos_cis_share_mac_analytics_manual():
    return MANUAL, "Verify effective management of Share Mac Analytics is disabled in Privacy & Security and the com.apple.applicationaccess managed payload."


def macos_cis_improve_siri_dictation_manual():
    return MANUAL, "Verify Improve Siri & Dictation is disabled using the effective assistant and analytics settings; do not infer from unrelated Siri controls."


def macos_cis_assistive_voice_analytics_manual():
    return MANUAL, "Verify Improve Assistive Voice Features is disabled using the effective accessibility and analytics settings."


def macos_cis_share_with_app_developers_manual():
    return MANUAL, "Verify Share with App Developers is disabled and that the controlling analytics policy is effective."


def macos_cis_share_icloud_analytics_manual():
    return MANUAL, "Verify Share iCloud Analytics is disabled in the effective Apple account / managed privacy configuration."


def macos_cis_limit_ad_tracking_manual():
    return MANUAL, "Verify Limit Ad Tracking for every local user and confirm effective allowApplePersonalizedAdvertising policy; this audit does not yet enumerate all user profiles."


def macos_cis_external_intelligence_extensions_manual():
    return MANUAL, "Review effective MDM restrictions for External Intelligence Extensions; verify the current OS-specific payload and organization policy."


def macos_cis_writing_tools_manual():
    return MANUAL, "Review effective Writing Tools availability restrictions in the current macOS release and managed configuration profile."


def macos_cis_mail_summarization_manual():
    return MANUAL, "Review Mail summarization availability against the organization's approved Apple Intelligence policy."


def macos_cis_notes_summarization_manual():
    return MANUAL, "Review Notes summarization availability against the organization's approved Apple Intelligence policy."


def macos_cis_safari_reader_summarization_manual():
    return MANUAL, "Review Safari Reader summarization availability against the organization's approved Apple Intelligence policy."


def macos_cis_mail_smart_replies_manual():
    return MANUAL, "Review Mail Smart Replies availability against the organization's approved Apple Intelligence policy."


def macos_cis_siri_disabled_manual():
    return MANUAL, "Verify Siri is disabled through effective user and MDM settings; do not infer from a missing local preference."


def macos_cis_siri_listening_disabled_manual():
    return MANUAL, "Verify Listen for Siri / voice activation is disabled through effective user and MDM settings."


def macos_cis_menu_bar_control_center_manual():
    return MANUAL, (
        "Compare Menu Bar and Control Center icons and visibility settings with the organization's "
        "approved macOS user-interface baseline; the expected set is organization-specific."
    )


def macos_cis_hot_corners_manual():
    return MANUAL, (
        "Inspect all four current-user hot-corner assignments and verify that each action matches "
        "the organization's approved secure hot-corner policy."
    )


def macos_cis_universal_control_manual():
    return MANUAL, (
        "Review Universal Control device discovery, pointer/keyboard sharing, and cross-device "
        "clipboard settings against the organization's approved device-sharing policy."
    )


def macos_cis_help_apple_search_manual():
    return MANUAL, (
        "Verify the effective Help Apple Improve Search setting in the current macOS privacy/search "
        "configuration. A missing preference is not evidence that the feature is disabled."
    )


def macos_cis_remote_management_manual():
    return MANUAL, (
        "Verify Apple Remote Desktop / Remote Management is disabled in System Settings > General > Sharing. "
        "This audit does not infer the state from Screen Sharing or an unverified launchd label."
    )


def macos_cis_time_machine_encryption_manual():
    return MANUAL, (
        "If Time Machine is enabled, enumerate every configured backup destination and verify that each "
        "destination volume is encrypted. If Time Machine is disabled, record that applicability evidence."
    )


def macos_cis_system_preferences_admin_password_manual():
    return MANUAL, (
        "Verify the authorization database requires administrator authentication for system-wide preference "
        "changes. A general admin-group membership check is not sufficient evidence."
    )


def macos_cis_airdrop_disabled():
    status, detail = _macos_preference_bool(
        "/Library/Preferences/com.apple.applicationaccess", "allowAirDrop"
    )
    if status == PASS:
        return FAIL, "The effective application-access policy allows AirDrop."
    if status == FAIL:
        return PASS, "The effective application-access policy disables AirDrop."
    return MANUAL, detail


def macos_cis_airplay_receiver_disabled():
    status, detail = _macos_preference_bool(
        "/Library/Preferences/com.apple.applicationaccess", "allowAirPlayIncomingRequests"
    )
    if status == PASS:
        return FAIL, "The effective application-access policy allows incoming AirPlay requests."
    if status == FAIL:
        return PASS, "The effective application-access policy disables incoming AirPlay requests."
    return MANUAL, detail


def macos_cis_network_time_enabled():
    rc, out, _ = run(["/usr/sbin/systemsetup", "-getusingnetworktime"])
    normalized = out.strip().lower()
    if rc == 0 and normalized.endswith(": on"):
        return PASS, "Automatic network time synchronization is enabled."
    if rc == 0 and normalized.endswith(": off"):
        return FAIL, "Automatic network time synchronization is disabled."
    return MANUAL, "Could not determine automatic network time synchronization; elevated access may be required."


def macos_cis_timed_service_enabled():
    rc, out, _ = run(["/bin/launchctl", "print", "system/com.apple.timed"])
    if rc == 0 and out.strip():
        return PASS, "The system timed service is loaded and queryable."
    disabled_rc, disabled_out, _ = run(["/bin/launchctl", "print-disabled", "system"])
    if disabled_rc == 0 and "com.apple.timed" in disabled_out.lower() and "=> disabled" in disabled_out.lower():
        return FAIL, "The system timed service is explicitly disabled in launchd policy."
    return MANUAL, "Could not establish whether the system timed service is enabled."


def macos_cis_wake_for_network_disabled():
    rc, out, _ = run(["/usr/bin/pmset", "-g", "custom"])
    if rc != 0 or not out.strip():
        return MANUAL, "Could not query power-management settings for Wake for Network Access."
    values = [
        line.strip().split()[-1]
        for line in out.splitlines()
        if line.strip().lower().startswith("womp ")
    ]
    if not values:
        return MANUAL, "Power-management output did not include a womp value."
    if any(value != "0" for value in values):
        return FAIL, f"Wake for Network Access is enabled for one or more power profiles (womp={values})."
    return PASS, "Wake for Network Access is disabled in all reported power profiles."


def macos_cis_filevault_enabled_and_locked():
    filevault_status, filevault_detail = macos_filevault()
    if filevault_status != PASS:
        return filevault_status, filevault_detail
    policy_status, policy_detail = _macos_preference_bool(
        "/Library/Preferences/com.apple.MCX", "dontAllowFDEDisable"
    )
    if policy_status == PASS:
        return PASS, "FileVault is enabled and the effective policy prevents it from being disabled."
    if policy_status == FAIL:
        return FAIL, "FileVault is enabled, but policy does not prevent it from being disabled."
    return MANUAL, f"FileVault is enabled, but the effective dontAllowFDEDisable policy could not be verified. {policy_detail}"


def macos_cis_login_banner_manual():
    rc, out, _ = run([
        "/usr/bin/defaults", "read",
        "/Library/Preferences/com.apple.loginwindow", "LoginwindowText"
    ])
    if rc != 0 or not out.strip():
        return MANUAL, (
            "Verify that a custom login-window warning message is configured "
            "and matches the organization's approved banner text; effective MDM policy may not be visible here."
        )
    return MANUAL, (
        "A login-window message is present, but its exact content must be compared "
        "with the organization's approved legal/security banner text."
    )


def macos_cis_login_window_fullname():
    return _macos_preference_bool(
        "/Library/Preferences/com.apple.loginwindow", "SHOWFULLNAME"
    )


def macos_cis_password_hints_disabled():
    rc, out, _ = run([
        "/usr/bin/defaults", "read",
        "/Library/Preferences/com.apple.loginwindow", "RetriesUntilHint"
    ])
    if rc != 0:
        return MANUAL, "Could not read the effective RetriesUntilHint login-window preference."
    try:
        retries = int(out.strip())
    except (TypeError, ValueError):
        return MANUAL, "RetriesUntilHint returned an unrecognized value."
    if retries == 0:
        return PASS, "Password hints are disabled (RetriesUntilHint is zero)."
    return FAIL, f"Password hints are not disabled (RetriesUntilHint is {retries})."


def macos_cis_user_password_hints_absent():
    rc, out, _ = run(["/usr/bin/dscl", ".", "-list", "/Users", "hint"])
    if rc != 0:
        return MANUAL, "Could not enumerate local user password-hint attributes with dscl."
    if not out.strip():
        return PASS, "No local user password-hint attributes were returned."
    return FAIL, "One or more local user accounts have password-hint attributes; review the returned account list."


def macos_cis_screen_saver_interval():
    rc, out, _ = run([
        "/usr/bin/defaults", "-currentHost", "read",
        "com.apple.screensaver", "idleTime"
    ])
    if rc != 0:
        return MANUAL, "Could not read the current user's screen saver inactivity interval."
    try:
        seconds = int(out.strip())
    except (TypeError, ValueError):
        return MANUAL, "Screen saver idleTime was not an integer."
    if 0 < seconds <= 900:
        return PASS, f"Screen saver inactivity interval is {seconds} seconds (15 minutes or less)."
    if seconds == 0 or seconds > 900:
        return FAIL, f"Screen saver inactivity interval is {seconds} seconds; expected 1–900 seconds."
    return MANUAL, "Screen saver inactivity interval could not be interpreted."


def macos_cis_screen_lock_password_delay():
    rc1, ask_password, _ = run([
        "/usr/bin/defaults", "-currentHost", "read",
        "com.apple.screensaver", "askForPassword"
    ])
    rc2, delay, _ = run([
        "/usr/bin/defaults", "-currentHost", "read",
        "com.apple.screensaver", "askForPasswordDelay"
    ])
    if rc1 != 0 or rc2 != 0:
        return MANUAL, "Could not read both screen-lock password settings for the current user."
    enabled = ask_password.strip().lower() in ("1", "true", "yes")
    if not enabled:
        return FAIL, "A password is not required after the screen saver or display turns off."
    try:
        seconds = int(delay.strip())
    except (TypeError, ValueError):
        return MANUAL, "Screen-lock password delay was not an integer."
    if 0 <= seconds <= 5:
        return PASS, f"A password is required after {seconds} seconds (within the CIS 0–5 second limit)."
    return FAIL, f"Screen-lock password delay is {seconds} seconds; expected 0–5 seconds."


def macos_cis_bluetooth_sharing_disabled():
    rc, out, _ = run([
        "/usr/bin/defaults", "-currentHost", "read",
        "com.apple.Bluetooth", "PrefKeyServicesEnabled"
    ])
    value = out.strip().lower()
    if rc == 0 and value in ("0", "false", "no"):
        return PASS, "Bluetooth file receiving/sharing is disabled for the current user."
    if rc == 0 and value in ("1", "true", "yes"):
        return FAIL, "Bluetooth file receiving/sharing is enabled for the current user."
    return MANUAL, "Could not determine the current user's Bluetooth Sharing preference."


def macos_cis_update_deferment_manual():
    return MANUAL, (
        "Verify the effective MDM/DDM enforcedSoftwareUpdateDelay setting manually. "
        "The value must not exceed 30 days; this check does not infer policy absence "
        "from a missing preference key."
    )


def macos_software_update():
    rc, out, _ = run("softwareupdate -l", timeout=45)
    if rc == 0:
        if "No new software available" in out:
            return PASS, "No pending macOS software updates."
        if out.strip():
            return WARN, "Pending macOS software updates were found."
    return MANUAL, "Could not query macOS Software Update status."


def macos_firewall_stealth_mode():
    rc, out, _ = run([
        "/usr/libexec/ApplicationFirewall/socketfilterfw", "--getstealthmode"
    ])
    normalized = out.strip().lower()
    if rc == 0 and normalized:
        if "stealth mode is on" in normalized:
            return PASS, "macOS Application Firewall stealth mode is enabled."
        if "stealth mode is off" in normalized:
            return FAIL, "macOS Application Firewall stealth mode is disabled."
    return MANUAL, "Could not determine macOS Application Firewall stealth mode."


def macos_screen_sharing_disabled():
    rc, out, _ = run(["/bin/launchctl", "print-disabled", "system"])
    if rc != 0 or not out.strip():
        return MANUAL, "Could not query the system launchd disabled-service list."
    for line in out.splitlines():
        normalized = line.strip().lower()
        if "com.apple.screensharing" in normalized:
            if "=> disabled" in normalized:
                return PASS, "The system launchd policy disables Screen Sharing."
            if "=> enabled" in normalized:
                return FAIL, "The system launchd policy enables Screen Sharing."
            return MANUAL, "Screen Sharing launchd policy was present but not recognized."
    return MANUAL, "Screen Sharing was not present in the launchd disabled-service list."


def macos_remote_login_disabled():
    rc, out, _ = run(["/usr/sbin/systemsetup", "-getremotelogin"])
    normalized = out.strip().lower()
    if rc == 0 and normalized.endswith(": off"):
        return PASS, "Remote Login (SSH) is disabled."
    if rc == 0 and normalized.endswith(": on"):
        return FAIL, "Remote Login (SSH) is enabled."
    return MANUAL, "Could not determine Remote Login status; systemsetup may require elevated access."


def macos_guest_account():
    rc, out, _ = run("defaults read /Library/Preferences/com.apple.loginwindow GuestEnabled")
    if rc == 0 and out.strip() in ("0", "1"):
        return (PASS, "Guest account is disabled.") if out.strip() == "0" else (FAIL, "Guest account is enabled.")
    return MANUAL, "Could not determine Guest account status (default may be unset)."


def macos_screen_lock():
    rc, out, _ = run("defaults -currentHost read com.apple.screensaver askForPassword")
    if rc == 0 and out.strip() == "1":
        return PASS, "Password is required after screen saver / sleep begins."
    if rc == 0 and out.strip() == "0":
        return FAIL, "Password is NOT required after screen saver / sleep begins."
    return MANUAL, "Could not determine screen-lock password requirement for the current user."


def macos_mdm_enrollment_status():
    """Report MDM enrollment as context only; never treat it as policy evidence."""
    rc, out, _ = run([
        "/usr/bin/profiles", "status", "-type", "enrollment"
    ])
    if rc != 0 or not out.strip():
        return MANUAL, "Could not query macOS MDM enrollment status; individual policy effectiveness is not established."
    enrollment = next(
        (line.split(":", 1)[1].strip().lower()
         for line in out.splitlines()
         if line.strip().lower().startswith("mdm enrollment:")),
        None,
    )
    if enrollment in ("yes", "true"):
        return INFO, (
            "macOS reports MDM enrollment. This confirms enrollment status only; "
            "it does not prove that any specific configuration profile or DDM declaration is assigned, installed, or effective."
        )
    if enrollment in ("no", "false"):
        return INFO, (
            "macOS reports no MDM enrollment. This is contextual inventory only and does not assess local preferences or other management mechanisms."
        )
    return MANUAL, (
        "The profiles command did not return a recognized MDM enrollment state; "
        "do not infer effective configuration from missing or ambiguous enrollment evidence."
    )


def macos_local_account_inventory():
    """Return a read-only inventory of local directory records with UID >= 500 and direct admin members.

    UID >= 500 is an inventory filter, not proof that an account is human or interactive.
    """
    users_rc, users_out, _ = run(["/usr/bin/dscl", ".", "-list", "/Users", "UniqueID"])
    admins_rc, admins_out, _ = run(["/usr/bin/dscl", ".", "-read", "/Groups/admin", "GroupMembership"])
    if users_rc != 0 or admins_rc != 0:
        return MANUAL, "Could not read both the local user UID inventory and direct admin-group membership; verify with Directory Utility or dscl."
    accounts = []
    for line in users_out.splitlines():
        fields = line.split()
        if len(fields) < 2:
            continue
        try:
            uid = int(fields[-1])
        except ValueError:
            continue
        if uid >= 500:
            accounts.append((fields[0], uid))
    admin_line = next((line.split(':', 1)[1].strip() for line in admins_out.splitlines() if line.strip().lower().startswith('groupmembership:')), None)
    if admin_line is None:
        return MANUAL, "The admin group response did not contain a GroupMembership attribute; nested or directory-backed membership may require separate review."
    admin_members = sorted(set(admin_line.split()))
    account_list = ", ".join(f"{name} (UID {uid})" for name, uid in sorted(accounts)) or "none"
    admin_list = ", ".join(admin_members) or "none"
    return INFO, (f"Local directory records with UID >= 500: {len(accounts)} ({account_list}). "
                  f"Direct admin-group members: {len(admin_members)} ({admin_list}). "
                  "UID >= 500 is not a human-account classification. This local-node snapshot does not resolve nested groups, "
                  "mobile/network accounts, secure-token status, login capability, authorization approval, or enterprise identity lifecycle.")

MACOS_CHECKS = [
    Check("NET-01", "Application Firewall enabled", "Network Security", macos_firewall),
    Check("ENC-01", "FileVault disk encryption enabled", "Encryption", macos_filevault),
    Check("EPP-01", "Gatekeeper enabled", "Endpoint Protection", macos_gatekeeper),
    Check("EPP-02", "System Integrity Protection (SIP) enabled", "Endpoint Protection", macos_sip),
    Check("PATCH-01", "No pending macOS software updates", "Patch Management", macos_software_update),
    Check("ACC-05", "Guest account disabled", "Access Control", macos_guest_account),
    Check("ACC-04", "Screen-lock password required", "Access Control", macos_screen_lock),
    Check("ACC-08", "Local account and direct administrator membership inventory", "Access Control", macos_local_account_inventory),
    Check("MDM-01", "MDM enrollment status (context only)", "System Information", macos_mdm_enrollment_status),
]

MACOS_CIS_LEVEL1_CHECKS = [
    _macos_cis_level1_check(
        "2.2.1",
        "Ensure Firewall Is Enabled",
        macos_firewall,
        "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate",
    ),
    _macos_cis_level1_check(
        "2.6.5",
        "Ensure Gatekeeper Is Enabled",
        macos_gatekeeper,
        "spctl --status",
    ),
    _macos_cis_level1_check(
        "2.2.2",
        "Ensure Firewall Stealth Mode Is Enabled",
        macos_firewall_stealth_mode,
        "/usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode",
    ),
    _macos_cis_level1_check(
        "2.3.3.1",
        "Ensure Screen Sharing Is Disabled",
        macos_screen_sharing_disabled,
        "/bin/launchctl print-disabled system",
    ),
    _macos_cis_level1_check(
        "2.3.3.4",
        "Ensure Remote Login Is Disabled",
        macos_remote_login_disabled,
        "/usr/sbin/systemsetup -getremotelogin",
    ),
    _macos_cis_level1_check(
        "1.1",
        "Ensure Apple-provided Software Updates Are Installed",
        macos_cis_software_updates_installed,
        "/usr/sbin/softwareupdate -l",
    ),
    _macos_cis_level1_check(
        "1.2",
        "Ensure Download New Updates When Available Is Enabled",
        macos_cis_automatic_download_enabled,
        "defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticDownload",
    ),
    _macos_cis_level1_check(
        "1.3",
        "Ensure Install of macOS Updates Is Enabled",
        macos_cis_macos_updates_enabled,
        "defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticallyInstallMacOSUpdates",
    ),
    _macos_cis_level1_check(
        "1.4",
        "Ensure Install Application Updates from the App Store Is Enabled",
        macos_cis_app_updates_enabled,
        "defaults read /Library/Preferences/com.apple.commerce AutoUpdate",
    ),
    _macos_cis_level1_check(
        "1.5",
        "Ensure Install Security Responses and System Files Is Enabled",
        macos_cis_security_responses_enabled,
        "defaults read ConfigDataInstall and CriticalUpdateInstall",
    ),
    _macos_cis_level1_check(
        "1.6",
        "Ensure Software Update Deferment Is 30 Days Or Less",
        macos_cis_update_deferment_manual,
        "Manual review of effective MDM/DDM enforcedSoftwareUpdateDelay",
    ),
    _macos_cis_level1_check(
        "2.3.3.2",
        "Ensure File Sharing Is Disabled",
        macos_cis_file_sharing_disabled,
        "/bin/launchctl print-disabled system (com.apple.smbd)",
    ),
    _macos_cis_level1_check(
        "2.3.3.3",
        "Ensure Printer Sharing Is Disabled",
        macos_cis_printer_sharing_disabled,
        "/usr/sbin/cupsctl (read-only configuration query)",
    ),
    _macos_cis_level1_check(
        "2.3.3.6",
        "Ensure Remote Apple Events Is Disabled",
        macos_cis_remote_apple_events_disabled,
        "/usr/sbin/systemsetup -getremoteappleevents",
    ),
    _macos_cis_level1_check(
        "2.3.3.7",
        "Ensure Internet Sharing Is Disabled",
        macos_cis_internet_sharing_disabled,
        "defaults read com.apple.nat NAT",
    ),
    _macos_cis_level1_check(
        "2.3.3.10",
        "Ensure Bluetooth Sharing Is Disabled",
        macos_cis_bluetooth_sharing_disabled,
        "defaults -currentHost read com.apple.Bluetooth PrefKeyServicesEnabled",
    ),
    _macos_cis_level1_check(
        "2.11.1",
        "Ensure Screen Saver Inactivity Interval Is 15 Minutes Or Less",
        macos_cis_screen_saver_interval,
        "defaults -currentHost read com.apple.screensaver idleTime",
    ),
    _macos_cis_level1_check(
        "2.11.2",
        "Ensure Password Is Required Within 5 Seconds After Screen Saver or Display Off",
        macos_cis_screen_lock_password_delay,
        "defaults -currentHost read askForPassword and askForPasswordDelay",
    ),
    _macos_cis_level1_check(
        "2.11.3",
        "Ensure Custom Login Screen Message Matches Organization Policy",
        macos_cis_login_banner_manual,
        "Manual review of LoginwindowText against the approved organizational banner",
    ),
    _macos_cis_level1_check(
        "2.11.4",
        "Ensure Login Window Displays Name and Password",
        macos_cis_login_window_fullname,
        "defaults read /Library/Preferences/com.apple.loginwindow SHOWFULLNAME",
    ),
    _macos_cis_level1_check(
        "2.11.5",
        "Ensure Show Password Hints Is Disabled",
        macos_cis_password_hints_disabled,
        "defaults read /Library/Preferences/com.apple.loginwindow RetriesUntilHint",
    ),
    _macos_cis_level1_check(
        "2.12.1",
        "Ensure Users' Accounts Do Not Have a Password Hint",
        macos_cis_user_password_hints_absent,
        "dscl . -list /Users hint (read-only)",
    ),
    _macos_cis_level1_check(
        "2.3.1.1",
        "Ensure AirDrop Is Disabled When Not Actively Transferring Files",
        macos_cis_airdrop_disabled,
        "defaults read /Library/Preferences/com.apple.applicationaccess allowAirDrop",
    ),
    _macos_cis_level1_check(
        "2.3.1.2",
        "Ensure AirPlay Receiver Is Disabled",
        macos_cis_airplay_receiver_disabled,
        "defaults read /Library/Preferences/com.apple.applicationaccess allowAirPlayIncomingRequests",
    ),
    _macos_cis_level1_check(
        "2.3.2.1",
        "Ensure Set Time and Date Automatically Is Enabled",
        macos_cis_network_time_enabled,
        "/usr/sbin/systemsetup -getusingnetworktime",
    ),
    _macos_cis_level1_check(
        "2.3.2.2",
        "Ensure the Time Service Is Enabled",
        macos_cis_timed_service_enabled,
        "/bin/launchctl print system/com.apple.timed",
    ),
    _macos_cis_level1_check(
        "2.6.6",
        "Ensure FileVault Is Enabled and Cannot Be Disabled",
        macos_cis_filevault_enabled_and_locked,
        "fdesetup status plus dontAllowFDEDisable effective preference",
    ),
    _macos_cis_level1_check(
        "2.10.3",
        "Ensure Wake for Network Access Is Disabled",
        macos_cis_wake_for_network_disabled,
        "/usr/bin/pmset -g custom (all reported womp values)",
    ),
    _macos_cis_level1_check(
        "2.10.2",
        "Ensure Power Nap Is Disabled for Intel Macs",
        macos_cis_power_nap_disabled,
        "sysctl machdep.cpu.brand_string plus pmset -g custom (powernap across profiles)",
    ),
    _macos_cis_level1_check(
        "2.13.1",
        "Ensure Guest Account Is Disabled",
        macos_cis_guest_account_disabled,
        "defaults read /Library/Preferences/com.apple.loginwindow GuestEnabled",
    ),
    _macos_cis_level1_check(
        "2.13.2",
        "Ensure Guest Access to Shared Folders Is Disabled",
        macos_cis_guest_smb_access_manual,
        "Manual review of Guest User shared-folder access setting",
    ),
    _macos_cis_level1_check(
        "2.13.3",
        "Ensure Automatic Login Is Disabled",
        macos_cis_automatic_login_disabled,
        "defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser",
    ),
    _macos_cis_level1_check(
        "2.3.3.5",
        "Ensure Remote Management Is Disabled",
        macos_cis_remote_management_manual,
        "Manual review of Apple Remote Desktop / Remote Management sharing state",
    ),
    _macos_cis_level1_check(
        "2.3.4.2",
        "Ensure Time Machine Backup Volumes Are Encrypted When Time Machine Is Enabled",
        macos_cis_time_machine_encryption_manual,
        "Manual inventory of Time Machine destinations and encryption state",
    ),
    _macos_cis_level1_check(
        "2.6.8",
        "Ensure Administrator Password Is Required for System-Wide Preferences",
        macos_cis_system_preferences_admin_password_manual,
        "Manual review of authorization database system.preferences rights",
    ),
    _macos_cis_level1_check(
        "2.4.1",
        "Audit Menu Bar and Control Center Icons",
        macos_cis_menu_bar_control_center_manual,
        "Manual comparison against the organization's approved menu bar / Control Center baseline",
    ),
    _macos_cis_level1_check(
        "2.7.1",
        "Ensure Screen Saver Hot Corners Are Secure for the Current User",
        macos_cis_hot_corners_manual,
        "Manual review of all four current-user hot-corner assignments",
    ),
    _macos_cis_level1_check(
        "2.8.1",
        "Audit Universal Control Settings",
        macos_cis_universal_control_manual,
        "Manual review of Universal Control and cross-device sharing settings",
    ),
    _macos_cis_level1_check(
        "2.9.1",
        "Ensure Help Apple Improve Search Is Disabled",
        macos_cis_help_apple_search_manual,
        "Manual review of effective Help Apple Improve Search privacy setting",
    ),
    _macos_cis_level1_check(
        "2.5.1.2",
        "Ensure External Intelligence Extensions Are Disabled",
        macos_cis_external_intelligence_extensions_manual,
        "Manual review of effective Apple Intelligence / MDM restrictions",
    ),
    _macos_cis_level1_check(
        "2.5.1.3",
        "Ensure Writing Tools Are Disabled",
        macos_cis_writing_tools_manual,
        "Manual review of effective Apple Intelligence / MDM restrictions",
    ),
    _macos_cis_level1_check(
        "2.5.1.4",
        "Ensure Mail Summarization Is Disabled",
        macos_cis_mail_summarization_manual,
        "Manual review of effective Apple Intelligence / MDM restrictions",
    ),
    _macos_cis_level1_check(
        "2.5.1.5",
        "Ensure Notes Summarization Is Disabled",
        macos_cis_notes_summarization_manual,
        "Manual review of effective Apple Intelligence / MDM restrictions",
    ),
    _macos_cis_level1_check(
        "2.5.1.6",
        "Ensure Safari Reader Summarization Is Disabled",
        macos_cis_safari_reader_summarization_manual,
        "Manual review of effective Apple Intelligence / MDM restrictions",
    ),
    _macos_cis_level1_check(
        "2.5.1.7",
        "Ensure Mail Smart Replies Are Disabled",
        macos_cis_mail_smart_replies_manual,
        "Manual review of effective Apple Intelligence / MDM restrictions",
    ),
    _macos_cis_level1_check(
        "2.5.2.1",
        "Ensure Siri Is Disabled",
        macos_cis_siri_disabled_manual,
        "Manual review of effective Siri user and MDM settings",
    ),
    _macos_cis_level1_check(
        "2.5.2.2",
        "Ensure Listen for Siri Is Disabled",
        macos_cis_siri_listening_disabled_manual,
        "Manual review of effective Siri listening / voice activation settings",
    ),
    _macos_cis_level1_check(
        "2.6.3.1",
        "Ensure Share Mac Analytics Is Disabled",
        macos_cis_share_mac_analytics_manual,
        "Manual review of effective Share Mac Analytics privacy and MDM settings",
    ),
    _macos_cis_level1_check(
        "2.6.3.2",
        "Ensure Improve Siri & Dictation Is Disabled",
        macos_cis_improve_siri_dictation_manual,
        "Manual review of effective Siri & Dictation analytics settings",
    ),
    _macos_cis_level1_check(
        "2.6.3.3",
        "Ensure Improve Assistive Voice Features Is Disabled",
        macos_cis_assistive_voice_analytics_manual,
        "Manual review of effective Assistive Voice analytics settings",
    ),
    _macos_cis_level1_check(
        "2.6.3.4",
        "Ensure Share with App Developers Is Disabled",
        macos_cis_share_with_app_developers_manual,
        "Manual review of effective Share with App Developers settings",
    ),
    _macos_cis_level1_check(
        "2.6.3.5",
        "Ensure Share iCloud Analytics Is Disabled",
        macos_cis_share_icloud_analytics_manual,
        "Manual review of effective iCloud analytics settings",
    ),
    _macos_cis_level1_check(
        "2.6.4",
        "Ensure Limit Ad Tracking Is Enabled",
        macos_cis_limit_ad_tracking_manual,
        "Manual per-user review of allowApplePersonalizedAdvertising",
    ),
]



def build_results():
    system = platform.system()
    cis_benchmark_metadata = {"assessment": "not_applicable"}
    if system == "Linux":
        checks = LINUX_CHECKS
    elif system == "Windows":
        checks = list(WINDOWS_CHECKS)
        profile_status, profile, profile_detail = windows_cis_benchmark_metadata()
        if profile_status == PASS and profile:
            cis_benchmark_metadata = profile
            if profile.get("benchmark_family") == "Microsoft Windows Server 2022":
                server_checks = list(WINDOWS_SERVER_2022_CIS_LEVEL1_CHECKS)
                if profile.get("server_role") == "Domain Controller":
                    server_checks = [check for check in server_checks if check.control_id != "1.2.3"]
                checks.extend(server_checks)
                if profile.get("server_role") == "Member Server":
                    checks.extend(WINDOWS_SERVER_2022_CIS_LEVEL1_MEMBER_CHECKS)
            else:
                checks.extend(WINDOWS_CIS_LEVEL1_ACCOUNT_POLICY_CHECKS)
        else:
            cis_benchmark_metadata = {
                "assessment": "manual",
                "profile": "Level 1",
                "detail": profile_detail,
                "compliance_claim": False,
            }
            checks.append(Check(
                "CIS-WINDOWS-PROFILE",
                "Identify applicable Windows CIS Benchmark edition and server role",
                "CIS Windows Benchmark — Level 1",
                lambda: (MANUAL, profile_detail),
                benchmark={"authority": "CIS", "profile": "Level 1", "recommendations_assessed": 0},
            ))
    elif system == "Darwin":
        checks = list(MACOS_CHECKS)
        profile_status, profile, profile_detail = macos_cis_benchmark_metadata()
        if profile_status == PASS and profile:
            cis_benchmark_metadata = profile
            if profile.get("assessment") == "not_implemented":
                checks.append(Check(
                    "CIS-MACOS-27-PROFILE",
                    "CIS Apple macOS 27 Golden Gate Level 1 profile selected; checks not yet implemented",
                    "CIS Apple macOS Benchmark — Level 1",
                    lambda: (MANUAL, profile_detail),
                    benchmark={
                        "authority": "CIS",
                        "benchmark_family": "Apple macOS",
                        "profile": "Level 1",
                        "recommendations_assessed": 0,
                    },
                ))
            else:
                checks.extend(MACOS_CIS_LEVEL1_CHECKS)
        else:
            cis_benchmark_metadata = {
                "assessment": "manual",
                "profile": "Level 1",
                "detail": profile_detail,
                "compliance_claim": False,
            }
            checks.append(Check(
                "CIS-MACOS-PROFILE",
                "Identify applicable Apple macOS CIS Benchmark version",
                "CIS Apple macOS Benchmark — Level 1",
                lambda: (MANUAL, profile_detail),
                benchmark={"authority": "CIS", "profile": "Level 1", "recommendations_assessed": 0},
            ))
    else:
        checks = []

    common = [
        Check("SYS-01", "System identification", "System Information", c_hostname_os),
        Check("SYS-02", "Architecture / runtime", "System Information", c_architecture),
        Check("SYS-03", "Audit run privilege level", "System Information", c_admin_privileges),
        Check("NET-02", "Common TCP ports reachable on IPv4 loopback", "Network Security", c_open_ports_localhost),
    ]

    all_checks = common + checks
    results = [c.run() for c in all_checks]

    # Keep benchmark recommendation results separate from the tool's heuristic score.
    score, status_counts, coverage = summarize_results(results)

    return {
        "tool": "GRC Audit Tool (Open Source)",
        "version": VERSION,
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "platform": system if system in ("Linux", "Windows", "Darwin") else system,
        "hostname": socket.gethostname(),
        "score_percent": score,
        "score_label": "Heuristic technical check score (not a compliance score)",
        "scoring_method": "PASS divided by PASS + WARN + FAIL; INFO and MANUAL are excluded. This is not a framework compliance percentage.",
        "status_counts": status_counts,
        "assessment_coverage_percent": coverage,
        "framework_metadata": {
            "cis_controls_v8_1": {"version": "8.1", "mapping_type": "indicative safeguard crosswalk", "reference": "https://www.cisecurity.org/controls/v8-1"},
            "nist_csf_2_0": {"version": "2.0", "mapping_type": "indicative subcategory crosswalk", "reference": "https://www.nist.gov/cyberframework"},
            "limitations": "Crosswalks are contextual references, not official certification mappings, a complete CIS Benchmark assessment, or evidence of organizational conformity.",
            "cis_benchmarks": cis_benchmark_metadata,
        },
        "results": results,
    }


def print_banner(report):
    now = datetime.datetime.now(datetime.timezone.utc)
    lines = [
        f"GRC Audit Tool v{VERSION}",
        f"  Platform: {report['platform']}  |  Host: {report['hostname']}",
        f"  Python: {platform.python_version()}  |  Time: {now.strftime('%Y-%m-%d %H:%M:%S %Z')}",
    ]
    if is_admin():
        lines.append("  Mode: ELEVATED / ROOT")
    box_width = max(len(line) for line in lines) + 6
    border = "+" + "-" * (box_width - 2) + "+"
    print()
    print(border)
    for line in lines:
        pad = box_width - len(line) - 2
        print("|  " + line + " " * max(pad - 2, 0) + "  |")
    print(border)
    print()


def main(argv=None):
    """Run the audit CLI with an injectable argument list for testing."""
    parser = argparse.ArgumentParser(
        description="Run a read-only local GRC technical audit and write reports."
    )
    parser.add_argument(
        "--out", metavar="DIR", default=os.getcwd(),
        help="directory for generated reports (default: current directory)",
    )
    parser.add_argument(
        "--json-only", action="store_true",
        help="write JSON only; do not generate an HTML report",
    )
    args = parser.parse_args(argv)

    out_dir = args.out
    try:
        os.makedirs(out_dir, exist_ok=True)
    except OSError as exc:
        parser.exit(2, f"error: cannot create output directory {out_dir!r}: {exc}\n")

    report = build_results()
    print_banner(report)

    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = os.path.join(out_dir, f"grc_audit_report_{ts}.json")
    with open(json_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
        f.write("\n")
    print(f"[+] JSON report written: {json_path}")

    if not args.json_only:
        html_path = os.path.join(out_dir, f"grc_audit_report_{ts}.html")
        with open(html_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(render_html(report))
        print(f"[+] HTML report written: {html_path}")

    score = report["score_percent"]
    print(f"[i] Platform: {report['platform']}  |  Heuristic technical check score: {score if score is not None else 'N/A'}%  |  Coverage: {report['assessment_coverage_percent']}%")
    for r in report["results"]:
        print(f"    [{r['status']:6}] {r['control_id']:9} {r['title']}")

    if getattr(sys, "frozen", False) and sys.stdin is not None and sys.stdin.isatty():
        try:
            input("\nPress Enter to exit...")
        except (EOFError, KeyboardInterrupt):
            pass


if __name__ == "__main__":
    main()
