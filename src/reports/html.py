import html

# --------------------------------------------------------------------------
# Report rendering
# --------------------------------------------------------------------------

STATUS_COLOR = {
    "PASS": "#1e7e34",
    "WARN": "#8a6100",
    "FAIL": "#b02a2a",
    "INFO": "#2b5f8a",
    "MANUAL": "#5a5a5a",
}
STATUS_BG = {
    "PASS": "#e6f4ea",
    "WARN": "#fff6e0",
    "FAIL": "#fbe9e9",
    "INFO": "#e8f1f8",
    "MANUAL": "#eeeeee",
}

def render_html(report):
    rows_by_cat = {}
    for r in report["results"]:
        rows_by_cat.setdefault(r["category"], []).append(r)

    score = report["score_percent"]
    score_html = f"{score}%" if score is not None else "N/A"
    score_color = "#1e7e34" if (score or 0) >= 80 else ("#8a6100" if (score or 0) >= 50 else "#b02a2a")

    sections = ""
    for cat, rows in rows_by_cat.items():
        trs = ""
        for r in rows:
            color = STATUS_COLOR.get(r["status"], "#333")
            bg = STATUS_BG.get(r["status"], "#fff")
            mapping = r.get("mappings", {})
            cis_refs = mapping.get("cis_controls_v8_1", [])
            cis_candidates = mapping.get("cis_controls_v8_1_candidates", [])
            nist_refs = mapping.get("nist_csf_2_0", [])
            cis_text = ", ".join(cis_refs) if cis_refs else ("conditional candidates: " + ", ".join(cis_candidates) if cis_candidates else "none assigned")
            nist_text = ", ".join(nist_refs) if nist_refs else "none assigned"
            mapping_status = mapping.get("mapping_status", "none")
            mapping_detail = f"CIS Controls v8.1: {cis_text}; NIST CSF 2.0: {nist_text}. {mapping.get('rationale', '')}"
            benchmark = r.get("benchmark", {})
            if benchmark:
                mapping_detail += f" CIS Benchmark {benchmark.get('profile', '')} recommendation {benchmark.get('recommendation_id', '')}; evidence: {benchmark.get('evidence_source', 'profile inventory')}."
            provenance_labels = (
                ("method", "Evidence method"),
                ("scope", "Evidence scope"),
                ("limitations", "Evidence limitations"),
            )
            provenance_html = "".join(
                f"; {html.escape(label)}: {html.escape(str(r.get('evidence', {}).get(key)))}"
                for key, label in provenance_labels
                if r.get("evidence", {}).get(key)
            )
            trs += f"""
            <tr>
              <td class="mono">{html.escape(r['control_id'])}</td>
              <td>{html.escape(r['title'])}</td>
              <td><span class="badge" style="color:{color};background:{bg};border:1px solid {color}33;">{r['status']}</span></td>
              <td>{html.escape(r['detail'])}<br><small>Evidence source: {html.escape(str(r.get('evidence', {}).get('source', 'not recorded')))}; captured: {html.escape(str(r.get('evidence', {}).get('captured_at_utc', 'not recorded')))}
                {provenance_html}
              </small></td>
              <td><span class="badge">{html.escape(mapping_status)}</span><br>{html.escape(mapping_detail)}</td>
            </tr>"""
        sections += f"""
        <h2>{html.escape(cat)}</h2>
        <table>
          <thead><tr><th>Control</th><th>Check</th><th>Status</th><th>Evidence detail</th><th>Indicative framework crosswalk</th></tr></thead>
          <tbody>{trs}</tbody>
        </table>"""

    legend = "".join(
        f'<span class="badge" style="color:{STATUS_COLOR[s]};background:{STATUS_BG[s]};border:1px solid {STATUS_COLOR[s]}33;margin-right:8px;">{s}</span>'
        for s in ("PASS", "WARN", "FAIL", "INFO", "MANUAL")
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>GRC Audit Report — {html.escape(report['hostname'])}</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Arial, sans-serif; background:#f7f8fa; color:#1a1a1a; margin:0; padding:0 0 60px; }}
  .header {{ background:#1f4e5f; color:#fff; padding:32px 40px; }}
  .header h1 {{ margin:0 0 6px; font-size:24px; }}
  .header p {{ margin:2px 0; opacity:0.9; font-size:14px; }}
  .container {{ max-width:1000px; margin:-20px auto 0; padding:0 20px; }}
  .summary {{ background:#fff; border-radius:10px; box-shadow:0 2px 10px rgba(0,0,0,0.08); padding:24px 28px; margin-bottom:28px; display:flex; align-items:center; gap:28px; }}
  .score-circle {{ font-size:34px; font-weight:700; color:{score_color}; border:6px solid {score_color}22; border-radius:50%; width:90px; height:90px; display:flex; align-items:center; justify-content:center; flex-shrink:0; }}
  h2 {{ font-size:16px; color:#1f4e5f; border-bottom:2px solid #d9e6ec; padding-bottom:6px; margin-top:34px; }}
  table {{ width:100%; border-collapse:collapse; background:#fff; box-shadow:0 1px 4px rgba(0,0,0,0.06); border-radius:6px; overflow:hidden; }}
  th, td {{ text-align:left; padding:10px 12px; font-size:13.5px; border-bottom:1px solid #eee; vertical-align:top; }}
  th {{ background:#eef3f6; color:#333; font-weight:600; }}
  .mono {{ font-family: Consolas, Menlo, monospace; font-weight:600; color:#1f4e5f; white-space:nowrap; }}
  .badge {{ display:inline-block; padding:2px 10px; border-radius:12px; font-size:11.5px; font-weight:700; letter-spacing:0.3px; }}
  .footer {{ text-align:center; color:#888; font-size:12px; margin-top:40px; }}
  .legend {{ margin-bottom: 6px; }}
</style>
</head>
<body>
  <div class="header">
    <h1>GRC Audit Report</h1>
    <p>Host: {html.escape(report['hostname'])} &nbsp;|&nbsp; Platform: {html.escape(str(report['platform']))}</p>
    <p>Generated: {html.escape(report['generated_utc'])} &nbsp;|&nbsp; Tool version {html.escape(report['version'])}</p>
  </div>
  <div class="container">
    <div class="summary">
      <div class="score-circle">{score_html}</div>
      <div>
        <div style="font-weight:700;font-size:16px;margin-bottom:4px;">Heuristic technical check score (not a compliance score)</div>
        <div class="legend">{legend}</div>
        <div style="color:#555;font-size:13px;">PASS / (PASS + WARN + FAIL). INFO and MANUAL are excluded. Assessment coverage: {report['assessment_coverage_percent']}%.</div>
        <div style="color:#555;font-size:13px;">Results: PASS {report['status_counts']['PASS']} | WARN {report['status_counts']['WARN']} | FAIL {report['status_counts']['FAIL']} | INFO {report['status_counts']['INFO']} | MANUAL {report['status_counts']['MANUAL']}</div>
        <div style="color:#555;font-size:13px;">Framework mappings are indicative crosswalks, not evidence of CIS Benchmark conformance or NIST CSF implementation.</div>
        <div style="color:#555;font-size:13px;">CIS Benchmark assessment: {html.escape(str(report.get('framework_metadata', {}).get('cis_benchmarks', {}).get('benchmark', report.get('framework_metadata', {}).get('cis_benchmarks', {}).get('assessment', 'not applicable'))))} — {html.escape(str(report.get('framework_metadata', {}).get('cis_benchmarks', {}).get('profile', 'not selected')))}. This is partial recommendation coverage, not a compliance determination.</div>
      </div>
    </div>
    {sections}
    <p class="footer">Generated by the open-source GRC Audit Tool. Checks run locally. Selected package-update checks may contact configured OS update repositories; reports are not uploaded. Framework references are indicative only; use official framework material and a defined asset profile for formal assessment.</p>
  </div>
</body>
</html>"""
