"""macOS System Integrity Protection status inspection."""


def sip_status_check(run, *, passed, failed, manual):
    """Classify csrutil status without changing System Integrity Protection."""
    rc, out, _ = run("csrutil status")
    evidence = out.strip().lower()
    if rc != 0 or not evidence:
        return manual, "Could not query System Integrity Protection status."

    # Current csrutil output uses "status: enabled/disabled". Accept the
    # older sentence form as well so existing callers and fixtures remain valid.
    if "system integrity protection status:" in evidence:
        state = evidence.split("system integrity protection status:", 1)[1].strip()
        if state.startswith("enabled"):
            return passed, "System Integrity Protection (SIP) is enabled."
        if state.startswith("disabled"):
            return failed, "System Integrity Protection (SIP) is disabled."
        return manual, "SIP returned an unrecognized state; verify manually."
    if "system integrity protection is enabled" in evidence:
        return passed, "System Integrity Protection (SIP) is enabled."
    if "system integrity protection is disabled" in evidence:
        return failed, "System Integrity Protection (SIP) is disabled."
    return manual, "SIP returned an unrecognized state; verify manually."
