"""Linux Audit subsystem evidence checks."""


def auditd_status_check(which, run, *, manual, passed, warn, failed):
    """Inspect auditctl state, falling back to the auditd service state.

    A running/enabled subsystem does not prove rule coverage, forwarding,
    monitoring, or retention; the returned evidence deliberately says so.
    """
    if which("auditctl"):
        rc, out, _ = run("auditctl -s")
        if rc != 0:
            return manual, (
                "Could not query Linux Audit status; permissions or audit "
                "subsystem state may prevent verification."
            )
        normalized = out.replace("\\n", " ")
        if "enabled 1" in normalized:
            return passed, (
                "Linux Audit Framework reports enabled. Rule coverage, "
                "forwarding, monitoring, and retention are not verified."
            )
        if "enabled 0" in normalized:
            return warn, "Linux Audit Framework reports disabled."
        return manual, (
            "Linux Audit status output was not recognized; verify audit "
            "configuration manually."
        )

    rc, out, _ = run("systemctl is-active auditd")
    if rc == 0 and out.strip() == "active":
        return passed, (
            "auditd service is active. Rule coverage, forwarding, monitoring, "
            "and retention are not verified."
        )
    if rc == 3 or out.strip() in ("inactive", "failed"):
        return failed, "auditd service is not active."
    return manual, "Could not determine auditd service status; verify manually."
