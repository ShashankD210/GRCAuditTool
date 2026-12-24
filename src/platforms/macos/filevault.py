"""macOS FileVault encryption status inspection."""


def filevault_status_check(run, *, passed, failed, manual):
    """Classify the native fdesetup status response without changing encryption."""
    rc, out, _ = run("fdesetup status")
    evidence = out.strip().lower()
    if rc != 0 or not evidence:
        return manual, "Could not query FileVault status."
    if "filevault is on" in evidence:
        return passed, "FileVault disk encryption is On."
    if "filevault is off" in evidence:
        return failed, "FileVault disk encryption is Off."
    return manual, "FileVault returned an unrecognized state; verify encryption manually."
