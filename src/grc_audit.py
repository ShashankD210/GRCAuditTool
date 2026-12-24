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
import html
import json
import os
import platform
import shlex
import shutil
import socket
import subprocess
import sys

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


PASS, WARN, FAIL, INFO, MANUAL = "PASS", "WARN", "FAIL", "INFO", "MANUAL"
# Indicative crosswalks only; these are not certification or complete benchmark mappings.
CONTROL_MAPPINGS = {
    "NET-01": {"mapping_status": "conditional", "cis_controls_v8_1": [], "cis_controls_v8_1_candidates": ["4.4", "4.5"], "nist_csf_2_0": ["PR.IR-01"], "rationale": "Select CIS 4.4 for servers or 4.5 for end-user devices. The tool does not classify asset role or validate the complete default-deny rule set."},
    "ENC-01": {"mapping_status": "conditional", "cis_controls_v8_1": ["3.6"], "nist_csf_2_0": ["PR.DS-01"], "rationale": "CIS 3.6 is scoped to end-user devices containing sensitive data. Device role, sensitive-data presence, and all-volume coverage are not established by every platform check."},
    "LOG-01": {"mapping_status": "partial", "cis_controls_v8_1": ["8.2"], "nist_csf_2_0": ["PR.PS-04"], "rationale": "An enabled local audit subsystem is partial evidence for log generation; it does not verify rule coverage, forwarding, monitoring, or retention."},
    "PATCH-01": {"mapping_status": "partial", "cis_controls_v8_1": ["7.3"], "nist_csf_2_0": ["PR.PS-02"], "rationale": "Update availability/history is a limited patch-management indicator; it does not establish patch-age thresholds, all-software coverage, or deployment SLAs."},
    "ACC-06": {"mapping_status": "indicative", "cis_controls_v8_1": [], "nist_csf_2_0": ["PR.AA-05"], "rationale": "Restricting SSH root login is one access-permission safeguard; it does not prove organization-wide authorization review."},
    "ACC-07": {"mapping_status": "indicative", "cis_controls_v8_1": [], "nist_csf_2_0": ["PR.AA-01"], "rationale": "Local password-aging settings are a limited credential-management indicator and do not assess MFA, password uniqueness, or identity lifecycle."},
    "ACC-03": {"mapping_status": "partial", "cis_controls_v8_1": [], "nist_csf_2_0": ["PR.AA-05"], "rationale": "Local privileged-group enumeration is evidence input only; it does not verify enterprise account inventory, role design, approval, or periodic review."},
    "ACC-04": {"mapping_status": "partial", "cis_controls_v8_1": ["4.3"], "nist_csf_2_0": ["PR.PS-01"], "rationale": "Session-lock settings are a secure-configuration indicator; this check does not consistently verify effective policy or inactivity timeout on every platform."},
    "ACC-05": {"mapping_status": "partial", "cis_controls_v8_1": ["4.7"], "nist_csf_2_0": ["PR.AA-01"], "rationale": "Guest-account state is one default-account indicator; other vendor/default accounts are not inventoried."},
    "EPP-01": {"mapping_status": "partial", "cis_controls_v8_1": ["10.1"], "nist_csf_2_0": ["PR.PS-01"], "rationale": "The check inspects a platform-native anti-malware status signal; it does not establish enterprise-wide deployment, central management, or update health."},
    "EPP-02": {"mapping_status": "partial", "cis_controls_v8_1": ["10.5"], "nist_csf_2_0": ["PR.PS-01"], "rationale": "Gatekeeper and SIP are platform anti-exploitation/integrity indicators; this does not evaluate every applicable exploit-mitigation feature."},
    "MDM-01": {"mapping_status": "none", "cis_controls_v8_1": [], "nist_csf_2_0": [], "rationale": "MDM enrollment is contextual device inventory; it does not establish effective security configuration or a CIS safeguard outcome."},
    "ACC-08": {"mapping_status": "none", "cis_controls_v8_1": [], "nist_csf_2_0": [], "rationale": "Local account and direct admin membership enumeration is contextual inventory; it does not establish authorization approval, nested-group resolution, or an organizational access-control safeguard."},
    "NET-02": {"mapping_status": "none", "cis_controls_v8_1": [], "nist_csf_2_0": [], "rationale": "Loopback-only port reachability is diagnostic context; it is not sufficient evidence for a CIS safeguard or NIST CSF outcome."},
}


class Check:
    def __init__(self, control_id, title, category, func, benchmark=None):
        self.control_id = control_id
        self.title = title
        self.category = category
        self.func = func
        self.benchmark = benchmark or {}

    def run(self):
        try:
            status, detail = self.func()
        except Exception as e:
            status, detail = MANUAL, f"Check could not run; manual verification is required: {e}"
        if status not in (PASS, WARN, FAIL, INFO, MANUAL):
            status, detail = MANUAL, f"Check returned an unsupported status; manual verification is required: {status!r}"
        return {
            "control_id": self.control_id,
            "title": self.title,
            "category": self.category,
            "status": status,
            "detail": detail,
            "mappings": CONTROL_MAPPINGS.get(self.control_id, {}),
            "benchmark": self.benchmark,
            "evidence": {
                "source": self.benchmark.get("evidence_source", "Check-specific native query; see evidence detail"),
                "captured_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            },
        }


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
    if which("ufw"):
        rc, out, _ = run(["ufw", "status"])
        status = next(
            (line.split(":", 1)[1].strip().lower()
             for line in out.splitlines()
             if line.strip().lower().startswith("status:")),
            "",
        )
        if rc != 0:
            return MANUAL, f"Could not determine UFW status (exit code {rc})."
        if status == "active":
            return PASS, "UFW firewall is active."
        if status == "inactive":
            return FAIL, "UFW is installed but not active."
        return MANUAL, f"Unrecognized UFW status: {status or 'not reported'}."

    if which("firewall-cmd"):
        rc, out, _ = run(["firewall-cmd", "--state"])
        state = out.strip().lower()
        if rc == 0 and state == "running":
            return PASS, "firewalld is running."
        if state in ("not running", "stopped"):
            return FAIL, "firewalld is installed but not running."
        return MANUAL, f"Could not determine firewalld status (exit code {rc})."

    rc, out, _ = run(["iptables", "-L", "-n"])
    if rc == 0 and out.strip() and "Chain INPUT (policy ACCEPT)" in out and out.count("\n") <= 2:
        return WARN, "No dedicated firewall manager (ufw/firewalld) found and iptables INPUT policy is ACCEPT with no rules."
    return MANUAL, "No supported firewall manager (ufw/firewalld) detected. Verify iptables/nftables rules manually."
def linux_disk_encryption():
    rc, root_source, _ = run(["findmnt", "-n", "-o", "SOURCE", "--target", "/"])
    if rc != 0 or not root_source.startswith("/dev/"):
        return MANUAL, "Could not identify a block-device source for the root filesystem; verify encryption manually."
    rc, out, _ = run(["lsblk", "--inverse", "--json", "--output", "NAME,TYPE,FSTYPE", root_source])
    if rc != 0 or not out.strip():
        return MANUAL, "Could not inspect the root filesystem block-device ancestry with lsblk."
    try:
        devices = json.loads(out).get("blockdevices", [])
        def has_luks_ancestor(device):
            if str(device.get("fstype") or "").lower() == "crypto_luks":
                return True
            return any(has_luks_ancestor(child) for child in device.get("children", []))
        if any(has_luks_ancestor(device) for device in devices):
            return PASS, "The root filesystem block-device ancestry includes a LUKS container. Other data volumes are not assessed."
        return WARN, "No LUKS ancestor was identified for the root filesystem. Other data volumes are not assessed; verify policy requirements manually."
    except (ValueError, TypeError, AttributeError):
        return MANUAL, "lsblk returned an unexpected JSON structure; verify root filesystem encryption manually."


def linux_auditd():
    if which("auditctl"):
        rc, out, _ = run("auditctl -s")
        if rc != 0:
            return MANUAL, "Could not query Linux Audit status; permissions or audit subsystem state may prevent verification."
        normalized = out.replace("\n", " ")
        if "enabled 1" in normalized:
            return PASS, "Linux Audit Framework reports enabled. Rule coverage, forwarding, monitoring, and retention are not verified."
        if "enabled 0" in normalized:
            return WARN, "Linux Audit Framework reports disabled."
        return MANUAL, "Linux Audit status output was not recognized; verify audit configuration manually."
    rc, out, _ = run("systemctl is-active auditd")
    if rc == 0 and out.strip() == "active":
        return PASS, "auditd service is active. Rule coverage, forwarding, monitoring, and retention are not verified."
    if rc == 3 or out.strip() in ("inactive", "failed"):
        return FAIL, "auditd service is not active."
    return MANUAL, "Could not determine auditd service status; verify manually."


def linux_updates_pending():
    if which("apt"):
        rc, out, _ = run(["apt", "list", "--upgradable"], timeout=20)
        if rc != 0:
            return MANUAL, f"Could not determine apt update status (exit code {rc}); repository metadata or permissions may have failed."
        count = len([line for line in out.splitlines() if line.strip() and not line.startswith("Listing...")])
        if count == 0:
            return PASS, "No pending apt package upgrades."
        return WARN, f"{count} apt package(s) have pending upgrades."
    if which("dnf"):
        rc, out, _ = run("dnf check-update -q", timeout=30)
        if rc == 100:
            return WARN, "Pending dnf updates detected."
        if rc == 0:
            return PASS, "No pending dnf updates detected."
        return MANUAL, f"Could not determine dnf update status (exit code {rc}); repo metadata refresh may have failed or timed out."
    if which("yum"):
        rc, out, _ = run("yum check-update -q", timeout=30)
        if rc == 100:
            return WARN, "Pending yum updates detected."
        if rc == 0:
            return PASS, "No pending yum updates detected."
        return MANUAL, f"Could not determine yum update status (exit code {rc}); repo metadata refresh may have failed or timed out."
    return MANUAL, "No supported package manager (apt/dnf/yum) detected for patch-status check."


def linux_root_login_ssh():
    """Evaluate sshd's effective settings for a representative root connection.

    sshd -T expands Include directives and applies Match blocks.  The -C
    context makes the result meaningful for a root login from localhost;
    other source addresses/hosts may select different Match rules.
    """
    if not which("sshd"):
        return INFO, "OpenSSH server binary not found; SSH server may not be installed."
    rc, out, err = run(
        ["sshd", "-T", "-C", "user=root,host=localhost,addr=127.0.0.1"],
        timeout=15,
    )
    if rc != 0 or not out.strip():
        reason = err or f"sshd -T exited with code {rc}"
        return MANUAL, f"Could not evaluate effective SSH configuration ({reason}); verify with sshd -T using the actual connection context."
    values = [
        line.split(None, 1)[1].strip().lower()
        for line in out.splitlines()
        if line.strip().lower().startswith("permitrootlogin ")
    ]
    if len(values) != 1 or values[0] not in {"yes", "no", "prohibit-password", "forced-commands-only"}:
        return MANUAL, "sshd -T did not return one recognized effective PermitRootLogin value."
    value = values[0]
    if value == "no":
        return PASS, "Effective SSH configuration denies root login (PermitRootLogin no) for the evaluated localhost context."
    if value == "prohibit-password":
        return PASS, "Effective SSH configuration restricts root login to non-password authentication for the evaluated localhost context."
    return FAIL, f"Effective SSH configuration permits root login ({value}) for the evaluated localhost context."


def linux_password_aging():
    rc, out, _ = run("grep -E '^(PASS_MAX_DAYS|PASS_MIN_DAYS)' /etc/login.defs")
    if rc == 0 and out:
        return INFO, out.replace("\n", "; ")
    return MANUAL, "Could not read password aging policy from /etc/login.defs."


def linux_wheel_sudo_members():
    rc_sudo, out_sudo, _ = run("getent group sudo")
    rc_wheel, out_wheel, _ = run("getent group wheel")
    lines = []
    if rc_sudo == 0 and out_sudo.strip():
        lines.append(out_sudo.strip())
    if rc_wheel == 0 and out_wheel.strip():
        lines.append(out_wheel.strip())
    if lines:
        members = [line.split(":")[-1] for line in lines if line]
        return INFO, f"Privileged group membership: {'; '.join(members) if any(members) else 'none listed'}"
    return MANUAL, "Could not enumerate sudo/wheel group membership."


LINUX_CHECKS = [
    Check("NET-01", "Host-based firewall is active", "Network Security", linux_firewall),
    Check("ENC-01", "Root filesystem has a LUKS-backed block device", "Encryption", linux_disk_encryption),
    Check("LOG-01", "Linux audit subsystem enabled", "Logging & Auditing", linux_auditd),
    Check("PATCH-01", "OS package updates are current", "Patch Management", linux_updates_pending),
    Check("ACC-06", "SSH root login restricted", "Access Control", linux_root_login_ssh),
    Check("ACC-07", "Password aging policy configured", "Access Control", linux_password_aging),
    Check("ACC-03", "Privileged group membership enumerated", "Access Control", linux_wheel_sudo_members),
]

# --------------------------------------------------------------------------
# Windows checks
# --------------------------------------------------------------------------

def _powershell(cmd, timeout=12):
    return run(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd], timeout=timeout)


def windows_firewall():
    rc, out, _ = run("netsh advfirewall show allprofiles state")
    if rc == 0 and out:
        off = [line for line in out.splitlines() if "State" in line and "OFF" in line.upper()]
        if off:
            return FAIL, "One or more Windows Firewall profiles are OFF."
        if "ON" in out.upper():
            return PASS, "All Windows Firewall profiles report ON."
    return MANUAL, "Could not determine Windows Firewall status."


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
    command = r"""
$defender = $null
try { $defender = Get-MpComputerStatus -ErrorAction Stop } catch {}
$products = @()
try {
  $products = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop |
    ForEach-Object {
      $state = [int]$_.productState
      $mode = ($state -shr 12) -band 0xF
      [pscustomobject]@{name=$_.displayName; state=$mode}
    })
} catch {}
[pscustomobject]@{
  defender_enabled = if ($null -ne $defender) { [bool]$defender.AntivirusEnabled } else { $null }
  third_party = @($products | Where-Object { $_.state -eq 6 } | ForEach-Object { $_.name })
  third_party_unknown = @($products | Where-Object { $_.state -notin @(4,6) } | ForEach-Object { $_.name })
} | ConvertTo-Json -Compress
"""
    rc, out, _ = _powershell(command, timeout=20)
    if rc != 0 or not out.strip():
        return MANUAL, "Could not query Defender and Windows Security Center antivirus inventory."
    try:
        data = json.loads(out)
        if not isinstance(data, dict):
            raise ValueError("unexpected response shape")
        third_party = [str(name) for name in data.get("third_party", []) if str(name).strip()]
        unknown = [str(name) for name in data.get("third_party_unknown", []) if str(name).strip()]
        defender_enabled = data.get("defender_enabled")
    except (ValueError, TypeError, AttributeError):
        return MANUAL, "Antivirus inventory returned malformed data; verify Windows Security Center manually."
    if defender_enabled is True:
        return PASS, "Microsoft Defender antivirus protection is enabled."
    if third_party:
        return INFO, "Microsoft Defender is not active; Windows Security Center reports active third-party antivirus: " + ", ".join(third_party) + ". Verify its protection and update health."
    if unknown:
        return MANUAL, "Microsoft Defender is not confirmed active and third-party antivirus state is ambiguous for: " + ", ".join(unknown) + "."
    if defender_enabled is False:
        return FAIL, "Microsoft Defender antivirus is disabled and no active third-party antivirus was identified by Windows Security Center."
    return MANUAL, "Could not establish whether Defender or a third-party antivirus product is providing protection."


def windows_updates():
    """Query Windows Update Agent for applicable, non-hidden, uninstalled updates."""
    command = r"""
try {
  $session = New-Object -ComObject Microsoft.Update.Session
  $searcher = $session.CreateUpdateSearcher()
  $result = $searcher.Search("IsInstalled=0 and IsHidden=0")
  [pscustomobject]@{
    result_code = [int]$result.ResultCode
    count = [int]$result.Updates.Count
    titles = @($result.Updates | Select-Object -First 10 -ExpandProperty Title)
  } | ConvertTo-Json -Compress
} catch {
  Write-Error $_
  exit 1
}
"""
    rc, out, err = _powershell(command, timeout=60)
    if rc != 0 or not out.strip():
        return MANUAL, "Could not query Windows Update Agent for pending updates; check service, network, and permissions."
    try:
        data = json.loads(out)
        if not isinstance(data, dict) or data.get("result_code") != 2:
            return MANUAL, "Windows Update Agent did not complete its search successfully; pending-update status is unknown."
        count = int(data.get("count"))
        if count < 0:
            raise ValueError("negative update count")
        titles = [str(title) for title in data.get("titles", []) if str(title).strip()]
    except (ValueError, TypeError, AttributeError):
        return MANUAL, "Windows Update Agent returned malformed pending-update data."
    if count == 0:
        return PASS, "Windows Update Agent reports no applicable, non-hidden updates pending installation."
    sample = "; ".join(titles[:5])
    suffix = f" Examples: {sample}." if sample else ""
    return WARN, f"Windows Update Agent reports {count} applicable update(s) pending installation.{suffix}""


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
        "recommendations_manual": 24,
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
            "evidence_source": "secedit effective local security policy export / SAM policy registry",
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
            "evidence_source": "secedit effective local security policy export / SAM policy registry",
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
            "evidence_source": "Read-only local Guest account status query",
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
            "evidence_source": "net user Guest",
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
        },
    ),
]


WINDOWS_CHECKS = [
    Check("NET-01", "Windows Firewall enabled on all profiles", "Network Security", windows_firewall),
    Check("ENC-01", "BitLocker disk encryption enabled", "Encryption", windows_bitlocker),
    Check("EPP-01", "Windows Defender antivirus enabled", "Endpoint Protection", windows_defender),
    Check("PATCH-01", "Recent OS update history available", "Patch Management", windows_updates),
    Check("ACC-05", "Built-in Guest account disabled", "Access Control", windows_guest_account),
    Check("ACC-03", "Local Administrators group enumerated", "Access Control", windows_admin_group),
    Check("ACC-04", "Current-user screen-lock timeout value", "Access Control", windows_screen_lock),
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
        },
    )


def macos_firewall():
    rc, out, _ = run("/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate")
    evidence = out.strip().lower()
    if rc != 0 or not evidence:
        return MANUAL, "Could not query the macOS Application Firewall state."
    if "state = 1" in evidence or "firewall is enabled" in evidence:
        return PASS, "macOS Application Firewall is enabled."
    if "state = 0" in evidence or "firewall is disabled" in evidence:
        return FAIL, "macOS Application Firewall is disabled."
    return MANUAL, "Application Firewall returned an unrecognized state; verify manually."


def macos_filevault():
    rc, out, _ = run("fdesetup status")
    evidence = out.strip().lower()
    if rc != 0 or not evidence:
        return MANUAL, "Could not query FileVault status."
    if "filevault is on" in evidence:
        return PASS, "FileVault disk encryption is On."
    if "filevault is off" in evidence:
        return FAIL, "FileVault disk encryption is Off."
    return MANUAL, "FileVault returned an unrecognized state; verify encryption manually."


def macos_gatekeeper():
    rc, out, _ = run("spctl --status")
    evidence = out.strip().lower()
    if rc != 0 or not evidence:
        return MANUAL, "Could not query Gatekeeper status."
    if "assessments enabled" in evidence:
        return PASS, "Gatekeeper is enabled (app assessments enforced)."
    if "assessments disabled" in evidence:
        return FAIL, "Gatekeeper is disabled."
    return MANUAL, "Gatekeeper returned an unrecognized state; verify app assessment policy manually."


def macos_sip():
    rc, out, _ = run("csrutil status")
    evidence = out.strip().lower()
    if rc != 0 or not evidence:
        return MANUAL, "Could not query System Integrity Protection status."
    if "system integrity protection is enabled" in evidence:
        return PASS, "System Integrity Protection (SIP) is enabled."
    if "system integrity protection is disabled" in evidence:
        return FAIL, "System Integrity Protection (SIP) is disabled."
    return MANUAL, "SIP returned an unrecognized state; verify manually."


def _macos_preference_bool(domain_path, key):
    """Read a system-wide macOS preference without changing its value."""
    rc, out, _ = run(["/usr/bin/defaults", "read", domain_path, key])
    if rc != 0:
        return MANUAL, f"Could not read {key} from {domain_path}; managed or DDM policy may require manual review."
    value = out.strip().lower()
    if value in ("1", "true", "yes"):
        return PASS, f"{key} is enabled in {domain_path}."
    if value in ("0", "false", "no"):
        return FAIL, f"{key} is disabled in {domain_path}."
    return MANUAL, f"{key} in {domain_path} returned an unrecognized value."


def macos_cis_software_updates_installed():
    """CIS 1.1: report whether Apple currently offers pending software updates."""
    rc, out, err = run(["/usr/sbin/softwareupdate", "-l"], timeout=45)
    evidence = (out + "\n" + err).lower()
    if rc != 0:
        return MANUAL, "Could not query Apple's Software Update service; check network access and permissions."
    if "no new software available" in evidence or "no updates are available" in evidence:
        return PASS, "No Apple-provided software updates are currently pending."
    if "software update found the following new or updated software" in evidence or "label:" in evidence:
        return FAIL, "Apple-provided software updates are available and should be installed under the organization's patch policy."
    return MANUAL, "Software Update returned output that could not be safely classified."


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
    first_status, first_detail = _macos_preference_bool(
        "/Library/Preferences/com.apple.SoftwareUpdate", "ConfigDataInstall"
    )
    second_status, second_detail = _macos_preference_bool(
        "/Library/Preferences/com.apple.SoftwareUpdate", "CriticalUpdateInstall"
    )
    if FAIL in (first_status, second_status):
        return FAIL, f"Security response preferences must both be enabled. {first_detail} {second_detail}"
    if first_status == PASS and second_status == PASS:
        return PASS, "ConfigDataInstall and CriticalUpdateInstall are both enabled."
    return MANUAL, f"Could not verify both security response preferences. {first_detail} {second_detail}"


def _macos_launchd_service_disabled(service_label, service_title):
    rc, out, _ = run(["/bin/launchctl", "print-disabled", "system"])
    if rc != 0 or not out.strip():
        return MANUAL, f"Could not query launchd policy for {service_title}."
    for line in out.splitlines():
        normalized = line.strip().lower()
        if service_label.lower() in normalized:
            if "=> disabled" in normalized:
                return PASS, f"{service_title} is disabled in the system launchd policy."
            if "=> enabled" in normalized:
                return FAIL, f"{service_title} is enabled in the system launchd policy."
            return MANUAL, f"{service_title} launchd state was not recognized."
    return MANUAL, f"{service_title} was not present in the launchd disabled-service list."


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


# --------------------------------------------------------------------------
# Report rendering
# --------------------------------------------------------------------------

STATUS_COLOR = {
    PASS: "#1e7e34",
    WARN: "#8a6100",
    FAIL: "#b02a2a",
    INFO: "#2b5f8a",
    MANUAL: "#5a5a5a",
}
STATUS_BG = {
    PASS: "#e6f4ea",
    WARN: "#fff6e0",
    FAIL: "#fbe9e9",
    INFO: "#e8f1f8",
    MANUAL: "#eeeeee",
}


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
    scored = [r for r in results if r["status"] in (PASS, WARN, FAIL) and not r.get("benchmark")]
    passed = len([r for r in scored if r["status"] == PASS])
    score = round(100 * passed / len(scored)) if scored else None
    status_counts = {status: sum(1 for r in results if r["status"] == status)
                     for status in (PASS, WARN, FAIL, INFO, MANUAL)}
    non_benchmark_results = [r for r in results if not r.get("benchmark")]
    coverage = round(100 * len(scored) / len(non_benchmark_results)) if non_benchmark_results else 0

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


def render_html(report):
    rows_by_cat = {}
    for r in report["results"]:
        rows_by_cat.setdefault(r["category"], []).append(r)

    score = report["score_percent"]
    score_html = f"{score}%" if score is not None else "N/A"
    score_color = "#1e7e34" if (score or 0) >= 80 else ("#8a6100" if (score or 0) >= 50 else "#b02a2a")

    sections = ""
    for cat, rows in rows_by_cat.items():
        trs = ""
        for r in rows:
            color = STATUS_COLOR.get(r["status"], "#333")
            bg = STATUS_BG.get(r["status"], "#fff")
            mapping = r.get("mappings", {})
            cis_refs = mapping.get("cis_controls_v8_1", [])
            cis_candidates = mapping.get("cis_controls_v8_1_candidates", [])
            nist_refs = mapping.get("nist_csf_2_0", [])
            cis_text = ", ".join(cis_refs) if cis_refs else ("conditional candidates: " + ", ".join(cis_candidates) if cis_candidates else "none assigned")
            nist_text = ", ".join(nist_refs) if nist_refs else "none assigned"
            mapping_status = mapping.get("mapping_status", "none")
            mapping_detail = f"CIS Controls v8.1: {cis_text}; NIST CSF 2.0: {nist_text}. {mapping.get('rationale', '')}"
            benchmark = r.get("benchmark", {})
            if benchmark:
                mapping_detail += f" CIS Benchmark {benchmark.get('profile', '')} recommendation {benchmark.get('recommendation_id', '')}; evidence: {benchmark.get('evidence_source', 'profile inventory')}."
            trs += f"""
            <tr>
              <td class="mono">{html.escape(r['control_id'])}</td>
              <td>{html.escape(r['title'])}</td>
              <td><span class="badge" style="color:{color};background:{bg};border:1px solid {color}33;">{r['status']}</span></td>
              <td>{html.escape(r['detail'])}<br><small>Evidence source: {html.escape(str(r.get('evidence', {}).get('source', 'not recorded')))}; captured: {html.escape(str(r.get('evidence', {}).get('captured_at_utc', 'not recorded')))}</small></td>
              <td><span class="badge">{html.escape(mapping_status)}</span><br>{html.escape(mapping_detail)}</td>
            </tr>"""
        sections += f"""
        <h2>{html.escape(cat)}</h2>
        <table>
          <thead><tr><th>Control</th><th>Check</th><th>Status</th><th>Evidence detail</th><th>Indicative framework crosswalk</th></tr></thead>
          <tbody>{trs}</tbody>
        </table>"""

    legend = "".join(
        f'<span class="badge" style="color:{STATUS_COLOR[s]};background:{STATUS_BG[s]};border:1px solid {STATUS_COLOR[s]}33;margin-right:8px;">{s}</span>'
        for s in (PASS, WARN, FAIL, INFO, MANUAL)
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>GRC Audit Report — {html.escape(report['hostname'])}</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Arial, sans-serif; background:#f7f8fa; color:#1a1a1a; margin:0; padding:0 0 60px; }}
  .header {{ background:#1f4e5f; color:#fff; padding:32px 40px; }}
  .header h1 {{ margin:0 0 6px; font-size:24px; }}
  .header p {{ margin:2px 0; opacity:0.9; font-size:14px; }}
  .container {{ max-width:1000px; margin:-20px auto 0; padding:0 20px; }}
  .summary {{ background:#fff; border-radius:10px; box-shadow:0 2px 10px rgba(0,0,0,0.08); padding:24px 28px; margin-bottom:28px; display:flex; align-items:center; gap:28px; }}
  .score-circle {{ font-size:34px; font-weight:700; color:{score_color}; border:6px solid {score_color}22; border-radius:50%; width:90px; height:90px; display:flex; align-items:center; justify-content:center; flex-shrink:0; }}
  h2 {{ font-size:16px; color:#1f4e5f; border-bottom:2px solid #d9e6ec; padding-bottom:6px; margin-top:34px; }}
  table {{ width:100%; border-collapse:collapse; background:#fff; box-shadow:0 1px 4px rgba(0,0,0,0.06); border-radius:6px; overflow:hidden; }}
  th, td {{ text-align:left; padding:10px 12px; font-size:13.5px; border-bottom:1px solid #eee; vertical-align:top; }}
  th {{ background:#eef3f6; color:#333; font-weight:600; }}
  .mono {{ font-family: Consolas, Menlo, monospace; font-weight:600; color:#1f4e5f; white-space:nowrap; }}
  .badge {{ display:inline-block; padding:2px 10px; border-radius:12px; font-size:11.5px; font-weight:700; letter-spacing:0.3px; }}
  .footer {{ text-align:center; color:#888; font-size:12px; margin-top:40px; }}
  .legend {{ margin-bottom: 6px; }}
</style>
</head>
<body>
  <div class="header">
    <h1>GRC Audit Report</h1>
    <p>Host: {html.escape(report['hostname'])} &nbsp;|&nbsp; Platform: {html.escape(str(report['platform']))}</p>
    <p>Generated: {html.escape(report['generated_utc'])} &nbsp;|&nbsp; Tool version {html.escape(report['version'])}</p>
  </div>
  <div class="container">
    <div class="summary">
      <div class="score-circle">{score_html}</div>
      <div>
        <div style="font-weight:700;font-size:16px;margin-bottom:4px;">Heuristic technical check score (not a compliance score)</div>
        <div class="legend">{legend}</div>
        <div style="color:#555;font-size:13px;">PASS / (PASS + WARN + FAIL). INFO and MANUAL are excluded. Assessment coverage: {report['assessment_coverage_percent']}%.</div>
        <div style="color:#555;font-size:13px;">Results: PASS {report['status_counts']['PASS']} | WARN {report['status_counts']['WARN']} | FAIL {report['status_counts']['FAIL']} | INFO {report['status_counts']['INFO']} | MANUAL {report['status_counts']['MANUAL']}</div>
        <div style="color:#555;font-size:13px;">Framework mappings are indicative crosswalks, not evidence of CIS Benchmark conformance or NIST CSF implementation.</div>
        <div style="color:#555;font-size:13px;">CIS Benchmark assessment: {html.escape(str(report.get('framework_metadata', {}).get('cis_benchmarks', {}).get('benchmark', report.get('framework_metadata', {}).get('cis_benchmarks', {}).get('assessment', 'not applicable'))))} — {html.escape(str(report.get('framework_metadata', {}).get('cis_benchmarks', {}).get('profile', 'not selected')))}. This is partial recommendation coverage, not a compliance determination.</div>
      </div>
    </div>
    {sections}
    <p class="footer">Generated by the open-source GRC Audit Tool. Checks run locally. Selected package-update checks may contact configured OS update repositories; reports are not uploaded. Framework references are indicative only; use official framework material and a defined asset profile for formal assessment.</p>
  </div>
</body>
</html>"""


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
