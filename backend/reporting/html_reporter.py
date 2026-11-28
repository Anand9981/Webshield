"""
WebShield — HTML Reporter
Self-contained standalone HTML report.
"""
import os
from datetime import datetime
from backend.core.models import ScanResult
from backend.config.settings import REPORTS_DIR, SEVERITY_COLORS


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>WebShield Report — {target}</title>
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
    background: #0A0E1A; color: #F1F5F9; padding: 32px; line-height: 1.6;
  }}
  .container {{ max-width: 1100px; margin: 0 auto; }}
  h1 {{ font-size: 1.75rem; margin-bottom: 4px; }}
  .subtitle {{ color: #94A3B8; font-size: 0.875rem; margin-bottom: 32px; }}
  .summary-grid {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
    gap: 12px; margin-bottom: 32px;
  }}
  .card {{
    background: #111827; border: 1px solid #1F2A3D; border-radius: 6px;
    padding: 16px; transition: all 0.2s;
  }}
  .card:hover {{ transform: translateY(-2px); border-color: #3B82F6; }}
  .card .label {{
    font-size: 0.7rem; text-transform: uppercase; color: #94A3B8;
    letter-spacing: 0.05em; margin-bottom: 6px;
  }}
  .card .value {{ font-size: 1.75rem; font-weight: 700; }}
  .pill {{
    display: inline-block; padding: 2px 8px; border-radius: 4px;
    font-size: 0.7rem; font-weight: 600; text-transform: uppercase;
  }}
  .finding {{
    background: #111827; border: 1px solid #1F2A3D; border-radius: 6px;
    padding: 16px 20px; margin-bottom: 12px; transition: all 0.2s;
  }}
  .finding:hover {{ border-color: #3B82F6; background: #1A2233; }}
  .finding-title {{ font-weight: 600; margin-bottom: 8px; }}
  .finding-meta {{ color: #94A3B8; font-size: 0.8rem; margin-bottom: 4px; }}
  .finding-meta strong {{ color: #F1F5F9; }}
  .code {{
    background: #0D1117; border: 1px solid #1F2A3D; border-radius: 4px;
    padding: 10px 14px; font-family: 'JetBrains Mono', monospace;
    font-size: 0.8rem; color: #FCA5A5; margin-top: 8px;
    word-break: break-all;
  }}
  .footer {{
    text-align: center; color: #64748B; font-size: 0.8rem;
    margin-top: 48px; padding-top: 24px; border-top: 1px solid #1F2A3D;
  }}
</style>
</head>
<body>
<div class="container">
  <h1>WebShield Security Report</h1>
  <p class="subtitle">Target: {target} &middot; Generated: {generated} &middot; Duration: {duration}s</p>

  <div class="summary-grid">
    <div class="card"><div class="label">Total</div><div class="value">{total}</div></div>
    <div class="card"><div class="label">Critical</div><div class="value" style="color:{c_critical}">{n_critical}</div></div>
    <div class="card"><div class="label">High</div><div class="value" style="color:{c_high}">{n_high}</div></div>
    <div class="card"><div class="label">Medium</div><div class="value" style="color:{c_medium}">{n_medium}</div></div>
    <div class="card"><div class="label">Low</div><div class="value" style="color:{c_low}">{n_low}</div></div>
    <div class="card"><div class="label">Info</div><div class="value" style="color:{c_info}">{n_info}</div></div>
  </div>

  <h2 style="margin-bottom:16px;font-size:1.25rem;">Findings</h2>
  {findings_html}

  <div class="footer">
    WebShield Toolkit v1.0 — Authorized Security Assessment
  </div>
</div>
</body>
</html>
"""


FINDING_TEMPLATE = """<div class="finding">
  <div class="finding-title">
    <span class="pill" style="background:{bg};color:{color}">{severity}</span>
    &nbsp; {fid} — {title}
  </div>
  <div class="finding-meta"><strong>Category:</strong> {category}</div>
  <div class="finding-meta"><strong>Endpoint:</strong> {endpoint}</div>
  <div class="finding-meta"><strong>Parameter:</strong> {parameter}</div>
  <div class="finding-meta"><strong>Confidence:</strong> {confidence}</div>
  {payload_html}
  <div class="code">Evidence: {evidence}</div>
  <div class="finding-meta" style="margin-top:8px;"><strong>Remediation:</strong> {remediation}</div>
</div>"""


def _severity_colors(severity: str):
    """Return (bg_rgba, text_color) for a severity."""
    color = SEVERITY_COLORS.get(severity, "#94A3B8")
    # simple rgba fallback
    bg_map = {
        "Critical": "rgba(220,38,38,0.15)",
        "High": "rgba(239,68,68,0.15)",
        "Medium": "rgba(245,158,11,0.15)",
        "Low": "rgba(59,130,246,0.15)",
        "Info": "rgba(6,182,212,0.15)",
    }
    text_map = {
        "Critical": "#FCA5A5",
        "High": "#FCA5A5",
        "Medium": "#FCD34D",
        "Low": "#93C5FD",
        "Info": "#67E8F9",
    }
    return bg_map.get(severity, "rgba(148,163,184,0.15)"), text_map.get(severity, "#94A3B8")


def _html_escape(text: str) -> str:
    """Escape HTML special chars to prevent XSS in the report itself."""
    if not text:
        return ""
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


def save_html(result: ScanResult, prefix: str = "report") -> str:
    """Save standalone HTML report. Returns file path."""
    os.makedirs(REPORTS_DIR, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(REPORTS_DIR, f"{prefix}_{ts}.html")

    counts = result.count_by_severity()

    findings_html = ""
    for f in result.findings:
        bg, color = _severity_colors(f.severity)
        payload_html = ""
        if f.payload and f.payload != "N/A":
            payload_html = f'<div class="code">Payload: {_html_escape(f.payload)}</div>'

        findings_html += FINDING_TEMPLATE.format(
            bg=bg, color=color,
            severity=_html_escape(f.severity),
            fid=_html_escape(f.finding_id),
            title=_html_escape(f.title),
            category=_html_escape(f.category),
            endpoint=_html_escape(f.endpoint),
            parameter=_html_escape(f.parameter),
            confidence=_html_escape(f.confidence),
            payload_html=payload_html,
            evidence=_html_escape(f.evidence),
            remediation=_html_escape(f.remediation),
        )

    if not result.findings:
        findings_html = '<div class="finding"><div class="finding-title">No vulnerabilities found.</div></div>'

    html = HTML_TEMPLATE.format(
        target=_html_escape(result.config.url),
        generated=result.started_at,
        duration=result.duration,
        total=len(result.findings),
        n_critical=counts.get("Critical", 0),
        n_high=counts.get("High", 0),
        n_medium=counts.get("Medium", 0),
        n_low=counts.get("Low", 0),
        n_info=counts.get("Info", 0),
        c_critical=SEVERITY_COLORS["Critical"],
        c_high=SEVERITY_COLORS["High"],
        c_medium=SEVERITY_COLORS["Medium"],
        c_low=SEVERITY_COLORS["Low"],
        c_info=SEVERITY_COLORS["Info"],
        findings_html=findings_html,
    )

    with open(path, "w", encoding="utf-8") as f:
        f.write(html)

    return path
