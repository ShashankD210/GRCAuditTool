"""Read-only Linux privileged-group membership inventory."""


def privileged_group_membership_check(run, *, info, manual):
    """Enumerate sudo and wheel group member lists using the system NSS view."""
    rc_sudo, out_sudo, _ = run("getent group sudo")
    rc_wheel, out_wheel, _ = run("getent group wheel")
    lines = []
    if rc_sudo == 0 and out_sudo.strip():
        lines.append(out_sudo.strip())
    if rc_wheel == 0 and out_wheel.strip():
        lines.append(out_wheel.strip())
    if lines:
        members = [line.split(":")[-1] for line in lines if line]
        return info, (
            "Privileged group membership: "
            f"{'; '.join(members) if any(members) else 'none listed'}"
        )
    return manual, "Could not enumerate sudo/wheel group membership."
