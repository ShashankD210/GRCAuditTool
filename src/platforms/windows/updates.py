"""Windows Update Agent pending-update inventory."""

import json


def pending_windows_updates_check(powershell, *, passed, warning, manual):
    """Report applicable, non-hidden updates using Windows Update Agent search results."""
    command = r"""
try {
  $session = New-Object -ComObject Microsoft.Update.Session
  $searcher = $session.CreateUpdateSearcher()
  $result = $searcher.Search("IsInstalled=0 and IsHidden=0")
  [pscustomobject]@{
    result_code = [int]$result.ResultCode
    count = [int]$result.Updates.Count
    titles = @($result.Updates | Select-Object -First 10 -ExpandProperty Title)
  } | ConvertTo-Json -Compress
} catch {
  Write-Error $_
  exit 1
}
"""
    rc, out, _ = powershell(command, timeout=60)
    if rc != 0 or not out.strip():
        return manual, "Could not query Windows Update Agent for pending updates; check service, network, and permissions."
    try:
        data = json.loads(out)
        if not isinstance(data, dict) or data.get("result_code") != 2:
            return manual, "Windows Update Agent did not complete its search successfully; pending-update status is unknown."
        count = int(data.get("count"))
        if count < 0:
            raise ValueError("negative update count")
        raw_titles = data.get("titles", [])
        if raw_titles is None:
            raw_titles = []
        elif isinstance(raw_titles, str):
            raw_titles = [raw_titles]
        elif not isinstance(raw_titles, list):
            raise ValueError("unexpected update title shape")
        titles = [str(title) for title in raw_titles if str(title).strip()]
    except (ValueError, TypeError, AttributeError):
        return manual, "Windows Update Agent returned malformed pending-update data."
    if count == 0:
        return passed, "Windows Update Agent reports no applicable, non-hidden updates pending installation."
    sample = "; ".join(titles[:5])
    suffix = f" Examples: {sample}." if sample else ""
    return warning, f"Windows Update Agent reports {count} applicable update(s) pending installation.{suffix}"
