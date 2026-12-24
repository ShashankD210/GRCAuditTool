"""macOS System Integrity Protection status inspection."""


def sip_status_check(run, *, passed, failed, manual):
    """Classify csrutil status without changing System Integrity Protection."""
    rc, out, _ = run("csrutil status")
    evidence = out.strip().lower()
    if rc != 0 or not evidence:
        return manual, "Could not query System Integrity Protection status."
    if "system integrity protection is enabled" in evidence:
        return passed, "System Integrity Protection (SIP) is enabled."
    if "system integrity protection is disabled" in evidence:
        return failed, "System Integrity Protection (SIP) is disabled."
    return manual, "SIP returned an unrecognized state; verify manually."
