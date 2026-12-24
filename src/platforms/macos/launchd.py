"""macOS launchd service policy checks."""

def launchd_service_disabled(run, service_label, service_title, *, passed, failed, manual):
    """Inspect launchd's system disabled-service list without changing policy."""
    rc, out, _ = run(["/bin/launchctl", "print-disabled", "system"])
    if rc != 0 or not out.strip():
        return manual, f"Could not query launchd policy for {service_title}."
    for line in out.splitlines():
        normalized = line.strip().lower()
        if service_label.lower() in normalized:
            if "=> disabled" in normalized:
                return passed, f"{service_title} is disabled in the system launchd policy."
            if "=> enabled" in normalized:
                return failed, f"{service_title} is enabled in the system launchd policy."
            return manual, f"{service_title} launchd state was not recognized."
    return manual, f"{service_title} was not present in the launchd disabled-service list."
