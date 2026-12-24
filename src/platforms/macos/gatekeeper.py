"""macOS Gatekeeper assessment policy inspection."""


def gatekeeper_status_check(run, *, passed, failed, manual):
    """Classify the native spctl assessment status without changing policy."""
    rc, out, _ = run("spctl --status")
    evidence = out.strip().lower()
    if rc != 0 or not evidence:
        return manual, "Could not query Gatekeeper status."
    if "assessments enabled" in evidence:
        return passed, "Gatekeeper is enabled (app assessments enforced)."
    if "assessments disabled" in evidence:
        return failed, "Gatekeeper is disabled."
    return manual, "Gatekeeper returned an unrecognized state; verify app assessment policy manually."
