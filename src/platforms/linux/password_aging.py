"""Read-only Linux password-aging default inspection."""


def password_aging_policy_check(run, *, info, manual):
    """Report configured login.defs aging defaults as contextual information.

    This intentionally preserves the existing INFO classification: defaults in
    login.defs do not prove the effective aging settings of every local account.
    """
    rc, out, _ = run("grep -E '^(PASS_MAX_DAYS|PASS_MIN_DAYS)' /etc/login.defs")
    if rc == 0 and out:
        return info, out.replace("\n", "; ")
    return manual, "Could not read password aging policy from /etc/login.defs."
