"""Windows Firewall profile status inspection."""


def windows_firewall_status_check(run, *, passed, failed, manual):
    """Preserve the legacy netsh-based profile status classification."""
    rc, out, _ = run("netsh advfirewall show allprofiles state")
    if rc == 0 and out:
        off = [
            line
            for line in out.splitlines()
            if "State" in line and "OFF" in line.upper()
        ]
        if off:
            return failed, "One or more Windows Firewall profiles are OFF."
        if "ON" in out.upper():
            return passed, "All Windows Firewall profiles report ON."
    return manual, "Could not determine Windows Firewall status."
