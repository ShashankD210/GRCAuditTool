"""Read-only Linux host firewall detection."""


def firewall_status_check(which, run, *, manual, passed, failed, warn):
    """Report firewall-manager evidence without assuming missing tools mean safe."""
    if which("ufw"):
        rc, out, _ = run(["ufw", "status"])
        status = next(
            (
                line.split(":", 1)[1].strip().lower()
                for line in out.splitlines()
                if line.strip().lower().startswith("status:")
            ),
            "",
        )
        if rc != 0:
            return manual, f"Could not determine UFW status (exit code {rc})."
        if status == "active":
            return passed, "UFW firewall is active."
        if status == "inactive":
            return failed, "UFW is installed but not active."
        return manual, f"Unrecognized UFW status: {status or 'not reported'}."

    if which("firewall-cmd"):
        rc, out, _ = run(["firewall-cmd", "--state"])
        state = out.strip().lower()
        if rc == 0 and state == "running":
            return passed, "firewalld is running."
        if state in ("not running", "stopped"):
            return failed, "firewalld is installed but not running."
        return manual, f"Could not determine firewalld status (exit code {rc})."

    rc, out, _ = run(["iptables", "-L", "-n"])
    if (
        rc == 0
        and out.strip()
        and "Chain INPUT (policy ACCEPT)" in out
        and out.count("\\n") <= 2
    ):
        return warn, (
            "No dedicated firewall manager (ufw/firewalld) found and "
            "iptables INPUT policy is ACCEPT with no rules."
        )
    return manual, (
        "No supported firewall manager (ufw/firewalld) detected. "
        "Verify iptables/nftables rules manually."
    )
