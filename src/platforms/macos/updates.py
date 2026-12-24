"""macOS software update availability and preference checks."""


def software_updates_installed(run, *, passed, failed, manual):
    """Inspect Apple's update listing without installing or changing updates."""
    rc, out, err = run(["/usr/sbin/softwareupdate", "-l"], timeout=45)
    evidence = (out + "\\n" + err).lower()
    if rc != 0:
        return manual, "Could not query Apple's Software Update service; check network access and permissions."
    if "no new software available" in evidence or "no updates are available" in evidence:
        return passed, "No Apple-provided software updates are currently pending."
    if "software update found the following new or updated software" in evidence or "label:" in evidence:
        return failed, "Apple-provided software updates are available and should be installed under the organization's patch policy."
    return manual, "Software Update returned output that could not be safely classified."


def macos_preference_bool(run, domain_path, key, *, passed, failed, manual):
    """Read a system-wide preference without changing its value."""
    rc, out, _ = run(["/usr/bin/defaults", "read", domain_path, key])
    if rc != 0:
        return manual, f"Could not read {key} from {domain_path}; managed or DDM policy may require manual review."
    value = out.strip().lower()
    if value in ("1", "true", "yes"):
        return passed, f"{key} is enabled in {domain_path}."
    if value in ("0", "false", "no"):
        return failed, f"{key} is disabled in {domain_path}."
    return manual, f"{key} in {domain_path} returned an unrecognized value."


def security_response_preferences_check(read_preference, *, passed, failed, manual):
    """Require both Apple security-response preference flags to be enabled."""
    first_status, first_detail = read_preference(
        "/Library/Preferences/com.apple.SoftwareUpdate", "ConfigDataInstall"
    )
    second_status, second_detail = read_preference(
        "/Library/Preferences/com.apple.SoftwareUpdate", "CriticalUpdateInstall"
    )
    if failed in (first_status, second_status):
        return failed, f"Security response preferences must both be enabled. {first_detail} {second_detail}"
    if first_status == passed and second_status == passed:
        return passed, "ConfigDataInstall and CriticalUpdateInstall are both enabled."
    return manual, f"Could not verify both security response preferences. {first_detail} {second_detail}"
