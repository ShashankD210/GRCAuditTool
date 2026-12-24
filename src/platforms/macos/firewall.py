"""macOS Application Firewall status inspection."""


def firewall_status_check(run, *, passed, failed, manual):
    """Classify the native Application Firewall global-state response."""
    rc, out, _ = run(
        "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate"
    )
    evidence = out.strip().lower()
    if rc != 0 or not evidence:
        return manual, "Could not query the macOS Application Firewall state."
    if "state = 1" in evidence or "firewall is enabled" in evidence:
        return passed, "macOS Application Firewall is enabled."
    if "state = 0" in evidence or "firewall is disabled" in evidence:
        return failed, "macOS Application Firewall is disabled."
    return manual, "Application Firewall returned an unrecognized state; verify manually."
