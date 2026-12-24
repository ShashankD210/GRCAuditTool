"""Linux root-filesystem encryption evidence checks."""

import json


def root_filesystem_encryption_check(run, *, manual, passed, warn):
    """Check whether the root block-device ancestry contains a LUKS layer.

    This is limited to the root filesystem and does not establish encryption
    for other mounted data volumes or validate cryptographic configuration.
    """
    rc, root_source, _ = run(
        ["findmnt", "-n", "-o", "SOURCE", "--target", "/"]
    )
    if rc != 0 or not root_source.startswith("/dev/"):
        return manual, (
            "Could not identify a block-device source for the root filesystem; "
            "verify encryption manually."
        )
    rc, out, _ = run([
        "lsblk", "--inverse", "--json", "--output",
        "NAME,TYPE,FSTYPE", root_source,
    ])
    if rc != 0 or not out.strip():
        return manual, (
            "Could not inspect the root filesystem block-device ancestry with lsblk."
        )
    try:
        devices = json.loads(out).get("blockdevices", [])

        def has_luks_ancestor(device):
            if str(device.get("fstype") or "").lower() == "crypto_luks":
                return True
            return any(
                has_luks_ancestor(child)
                for child in device.get("children", [])
            )

        if any(has_luks_ancestor(device) for device in devices):
            return passed, (
                "The root filesystem block-device ancestry includes a LUKS "
                "container. Other data volumes are not assessed."
            )
        return warn, (
            "No LUKS ancestor was identified for the root filesystem. Other "
            "data volumes are not assessed; verify policy requirements manually."
        )
    except (ValueError, TypeError, AttributeError):
        return manual, (
            "lsblk returned an unexpected JSON structure; verify root filesystem "
            "encryption manually."
        )
