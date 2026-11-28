"""
WebShield — UI Formatters & Helpers
"""
from typing import Optional
import streamlit as st
from backend.config.settings import SEVERITY_COLORS
from backend.core.models import ScanConfig, ScanResult, Finding
from backend.core.database import get_scan, get_findings, list_scans


def severity_pill(severity: str) -> str:
    """Return HTML for a severity pill."""
    cls = f"pill-{severity.lower()}"
    return f'<span class="pill {cls}">{severity}</span>'


def severity_color(severity: str) -> str:
    """Return hex color for severity."""
    return SEVERITY_COLORS.get(severity, "#94A3B8")


def truncate(text: str, length: int = 80) -> str:
    """Truncate text with ellipsis."""
    if not text:
        return ""
    text = str(text)
    return text if len(text) <= length else text[:length] + "..."


def format_duration(seconds: float) -> str:
    """Format duration nicely."""
    if seconds < 1:
        return f"{int(seconds * 1000)}ms"
    return f"{seconds:.2f}s"


def escape_html(text: str) -> str:
    """Escape HTML special characters."""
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


@st.cache_data(show_spinner=False)
def _read_css_file(css_path: str) -> str:
    with open(css_path, "r", encoding="utf-8") as f:
        return f.read()


DARK_MODE_CSS = """
:root {
  --bg-canvas: #080C0A;
  --bg-surface: #111815;
  --bg-subtle: #16201C;
  --bg-tint: #182922;
  --border-soft: #1F2E27;
  --border-strong: #2B3F36;
  --forest: #2D6A4F;
  --forest-mid: #40916C;
  --sage: #52B788;
  --text-main: #EDF4F0;
  --text-secondary: #B9CCC2;
  --text-muted: #7C9488;
  --code-bg: #0C120F;
  --exec-bg: linear-gradient(135deg, #111915 0%, #14221B 60%, #192E24 100%);
  --kpi-bg: linear-gradient(180deg, #111815 0%, #0E1411 100%);
  --side-bg: linear-gradient(180deg, #0E1512 0%, #0A100D 100%);
  --dot-color: rgba(82, 183, 136, 0.14);
  --glow-1: rgba(82, 183, 136, 0.14);
  --glow-2: rgba(16, 185, 129, 0.08);
  --shadow-xs: 0 1px 2px rgba(0, 0, 0, 0.35);
  --shadow-sm: 0 4px 16px rgba(0, 0, 0, 0.42);
  --shadow-md: 0 8px 26px rgba(0, 0, 0, 0.50);
}

.stApp, .main, [data-testid="stAppViewContainer"] {
  background-color: #080C0A !important;
  background-image:
    radial-gradient(ellipse 70% 42% at 18% -8%, rgba(82, 183, 136, 0.14), transparent),
    radial-gradient(ellipse 55% 38% at 88% 4%, rgba(16, 185, 129, 0.08), transparent),
    radial-gradient(rgba(82, 183, 136, 0.14) 1px, transparent 1px) !important;
  background-size: 100% 100%, 100% 100%, 22px 22px !important;
  color: #EDF4F0 !important;
}

section[data-testid="stSidebar"] {
  background: linear-gradient(180deg, #0E1512 0%, #0A100D 100%) !important;
  border-right: 1px solid #1F2E27 !important;
}

section[data-testid="stSidebar"] label,
section[data-testid="stSidebar"] span,
section[data-testid="stSidebar"] p {
  color: #C7DBD0 !important;
}

.main div[data-baseweb="select"] > div,
section[data-testid="stSidebar"] div[data-baseweb="select"] > div {
  background-color: #111916 !important;
  border-color: #1F2E27 !important;
  color: #EDF4F0 !important;
}

.main div[data-baseweb="select"] span,
.main div[data-baseweb="select"] svg {
  color: #EDF4F0 !important;
  fill: #7C9488 !important;
}

div[role="listbox"] {
  background-color: #111916 !important;
  border: 1px solid #1F2E27 !important;
}

div[role="option"] {
  color: #EDF4F0 !important;
}

div[role="option"]:hover {
  background-color: #182922 !important;
}

.stCodeBlock pre, .stCodeBlock code {
  background-color: #0C1310 !important;
  color: #D8F3DC !important;
  border: 1px solid #1F2E27 !important;
}

div[data-testid="stExpander"] details summary {
  background: #111916 !important;
  color: #EDF4F0 !important;
}

section[data-testid="stSidebar"] .stButton > button:not([kind="primary"]) {
  background: #111815 !important;
  color: #EDF4F0 !important;
  border: 1px solid #1F2E27 !important;
}

section[data-testid="stSidebar"] .stButton > button:not([kind="primary"]):hover {
  background: #182922 !important;
  border-color: #52B788 !important;
  color: #52B788 !important;
}


.pill-critical { background: rgba(239, 68, 68, 0.16); color: #FCA5A5; border-color: rgba(239, 68, 68, 0.32); }
.pill-high     { background: rgba(249, 115, 22, 0.16); color: #FDBA74; border-color: rgba(249, 115, 22, 0.32); }
.pill-medium   { background: rgba(234, 179, 8, 0.14); color: #FDE047; border-color: rgba(234, 179, 8, 0.30); }
.pill-low      { background: rgba(56, 189, 248, 0.16); color: #7DD3FC; border-color: rgba(56, 189, 248, 0.30); }
.pill-info     { background: rgba(148, 163, 184, 0.16); color: #CBD5E1; border-color: rgba(148, 163, 184, 0.30); }

.stAlert {
  background-color: #111916 !important;
  border-color: #1F2E27 !important;
  color: #EDF4F0 !important;
}
"""


def load_css(css_path: str):
    """Load base CSS and optional Dark Mode overrides into Streamlit."""
    try:
        css = _read_css_file(css_path)
        if st.session_state.get("theme", "light") == "dark":
            css = css + "\n" + DARK_MODE_CSS
        st.markdown(f"<style>{css}</style>", unsafe_allow_html=True)
    except FileNotFoundError:
        st.warning(f"CSS file not found: {css_path}")


def hydrate_scan_from_db(scan_id: int) -> Optional[ScanResult]:
    """Reconstruct a ScanResult object from SQLite scan + findings rows."""
    meta = get_scan(scan_id)
    if not meta:
        return None
    rows = get_findings(scan_id)
    findings = [
        Finding(
            finding_id=r.get("finding_id") or "",
            title=r.get("title") or "",
            category=r.get("category") or "",
            severity=r.get("severity") or "Info",
            confidence=r.get("confidence") or "Medium",
            endpoint=r.get("endpoint") or "",
            method="GET",
            parameter=r.get("parameter") or "N/A",
            payload=r.get("payload") or "N/A",
            evidence=r.get("evidence") or "",
            remediation=r.get("remediation") or "",
        )
        for r in rows
    ]
    return ScanResult(
        config=ScanConfig(url=meta.get("target_url", "http://127.0.0.1:5000")),
        findings=findings,
        started_at=meta.get("started_at") or "",
        duration=float(meta.get("duration_seconds") or 0.0),
        total_requests=len(findings) * 2 if findings else 0,
        scan_id=meta.get("id"),
    )


def ensure_initial_scan_loaded():
    """Hydrate latest saved scan once on startup if session is empty."""
    if st.session_state.get("active_scan") is None and not st.session_state.get("_db_hydrated"):
        st.session_state._db_hydrated = True
        try:
            scans = list_scans()
            if scans:
                latest = hydrate_scan_from_db(scans[0]["id"])
                if latest is not None:
                    st.session_state.active_scan = latest
        except Exception:
            pass
