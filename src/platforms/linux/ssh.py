"""Linux SSH server configuration checks.

This module deliberately receives command execution and status values from
its caller so platform checks remain independently testable and do not depend
on the CLI/reporting layer.
"""


def root_login_ssh_check(which, run, *, info, manual, passed, failed):
    """Evaluate sshd's effective settings for a representative root connection.

    sshd -T expands Include directives and applies Match blocks. The -C
    context makes the result meaningful for a root login from localhost;
    other source addresses/hosts may select different Match rules.
    """
    if not which("sshd"):
        return info, "OpenSSH server binary not found; SSH server may not be installed."

    rc, out, err = run(
        ["sshd", "-T", "-C", "user=root,host=localhost,addr=127.0.0.1"],
        timeout=15,
    )
    if rc != 0 or not out.strip():
        reason = err or f"sshd -T exited with code {rc}"
        return manual, (
            f"Could not evaluate effective SSH configuration ({reason}); "
            "verify with sshd -T using the actual connection context."
        )

    values = [
        line.split(None, 1)[1].strip().lower()
        for line in out.splitlines()
        if line.strip().lower().startswith("permitrootlogin ")
    ]
    if len(values) != 1 or values[0] not in {
        "yes", "no", "prohibit-password", "forced-commands-only"
    }:
        return manual, "sshd -T did not return one recognized effective PermitRootLogin value."

    value = values[0]
    if value == "no":
        return passed, (
            "Effective SSH configuration denies root login "
            "(PermitRootLogin no) for the evaluated localhost context."
        )
    if value == "prohibit-password":
        return passed, (
            "Effective SSH configuration restricts root login to non-password "
            "authentication for the evaluated localhost context."
        )
    return failed, (
        f"Effective SSH configuration permits root login ({value}) "
        "for the evaluated localhost context."
    )
