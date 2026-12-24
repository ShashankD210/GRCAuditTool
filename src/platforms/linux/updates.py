"""Linux package-update evidence checks."""


def pending_updates_check(which, run, *, manual, passed, warn):
    """Check package-manager update availability without installing anything.

    Package managers use different exit-code conventions: dnf/yum return 100
    when updates are available. Any unrecognized result fails closed to MANUAL.
    """
    if which("apt"):
        rc, out, _ = run(["apt", "list", "--upgradable"], timeout=20)
        if rc != 0:
            return manual, (
                f"Could not determine apt update status (exit code {rc}); "
                "repository metadata or permissions may have failed."
            )
        count = sum(
            1 for line in out.splitlines()
            if line.strip() and not line.startswith("Listing...")
        )
        if count == 0:
            return passed, "No pending apt package upgrades."
        return warn, f"{count} apt package(s) have pending upgrades."

    if which("dnf"):
        rc, _out, _ = run("dnf check-update -q", timeout=30)
        if rc == 100:
            return warn, "Pending dnf updates detected."
        if rc == 0:
            return passed, "No pending dnf updates detected."
        return manual, (
            f"Could not determine dnf update status (exit code {rc}); "
            "repo metadata refresh may have failed or timed out."
        )

    if which("yum"):
        rc, _out, _ = run("yum check-update -q", timeout=30)
        if rc == 100:
            return warn, "Pending yum updates detected."
        if rc == 0:
            return passed, "No pending yum updates detected."
        return manual, (
            f"Could not determine yum update status (exit code {rc}); "
            "repo metadata refresh may have failed or timed out."
        )

    return manual, "No supported package manager (apt/dnf/yum) detected for patch-status check."
