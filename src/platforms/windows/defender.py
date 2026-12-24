"""Windows Defender and Security Center antivirus status inspection."""

import json


def windows_defender_status_check(powershell, *, passed, failed, info, manual):
    """Classify Defender and registered third-party antivirus without conflating them."""
    command = r"""
$defender = $null
try { $defender = Get-MpComputerStatus -ErrorAction Stop } catch {}
$products = @()
try {
  $products = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop |
    ForEach-Object {
      $state = [int]$_.productState
      $mode = ($state -shr 12) -band 0xF
      [pscustomobject]@{name=$_.displayName; state=$mode}
    })
} catch {}
[pscustomobject]@{
  defender_enabled = if ($null -ne $defender) { [bool]$defender.AntivirusEnabled } else { $null }
  third_party = @($products | Where-Object { $_.state -eq 6 } | ForEach-Object { $_.name })
  third_party_unknown = @($products | Where-Object { $_.state -notin @(4,6) } | ForEach-Object { $_.name })
} | ConvertTo-Json -Compress
"""
    rc, out, _ = powershell(command, timeout=20)
    if rc != 0 or not out.strip():
        return manual, "Could not query Defender and Windows Security Center antivirus inventory."
    try:
        data = json.loads(out)
        if not isinstance(data, dict):
            raise ValueError("unexpected response shape")
        third_party = [str(name) for name in data.get("third_party", []) if str(name).strip()]
        unknown = [str(name) for name in data.get("third_party_unknown", []) if str(name).strip()]
        defender_enabled = data.get("defender_enabled")
    except (ValueError, TypeError, AttributeError):
        return manual, "Antivirus inventory returned malformed data; verify Windows Security Center manually."
    if defender_enabled is True:
        return passed, "Microsoft Defender antivirus protection is enabled."
    if third_party:
        return info, "Microsoft Defender is not active; Windows Security Center reports active third-party antivirus: " + ", ".join(third_party) + ". Verify its protection and update health."
    if unknown:
        return manual, "Microsoft Defender is not confirmed active and third-party antivirus state is ambiguous for: " + ", ".join(unknown) + "."
    if defender_enabled is False:
        return failed, "Microsoft Defender antivirus is disabled and no active third-party antivirus was identified by Windows Security Center."
    return manual, "Could not establish whether Defender or a third-party antivirus product is providing protection."
