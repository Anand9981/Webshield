"""
WebShield — Executive PDF Report Generator (fpdf2)
"""
import os
from fpdf import FPDF, XPos, YPos

from backend.config.settings import REPORTS_DIR
from backend.core.models import ScanResult


def _safe_text(val: str, limit: int = 300) -> str:
    text = str(val or "").replace("\r", " ").replace("\n", " ")
    return text[:limit].encode("latin-1", "replace").decode("latin-1")


def save_pdf(result: ScanResult, prefix: str = "webshield_report") -> str:
    """Generate a branded executive PDF security report and return its file path."""
    os.makedirs(REPORTS_DIR, exist_ok=True)
    out_path = os.path.join(REPORTS_DIR, f"{prefix}.pdf")

    counts = result.count_by_severity()
    penalty = (
        counts.get("Critical", 0) * 20
        + counts.get("High", 0) * 12
        + counts.get("Medium", 0) * 5
        + counts.get("Low", 0) * 2
    )
    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 55 else "D" if score >= 35 else "F"

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    # Header Banner (Deep Forest #122C21)
    pdf.set_fill_color(18, 44, 33)
    pdf.rect(0, 0, 210, 34, "F")
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 18)
    pdf.set_xy(12, 9)
    pdf.cell(0, 8, "WebShield Enterprise - Executive Security Report", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 10)
    pdf.set_x(12)
    pdf.cell(0, 6, f"Target: {_safe_text(result.target_url, 90)}   |   Scan #{result.scan_id or 'N/A'}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.ln(14)
    pdf.set_text_color(18, 44, 33)
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 8, f"Posture Score: {score}/100 (Grade {grade})   |   Total Findings: {len(result.findings)}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(80, 95, 88)
    pdf.cell(
        0,
        6,
        f"Critical: {counts.get('Critical', 0)}   High: {counts.get('High', 0)}   "
        f"Medium: {counts.get('Medium', 0)}   Low: {counts.get('Low', 0)}   Info: {counts.get('Info', 0)}",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.ln(4)

    # Findings Section
    pdf.set_text_color(18, 44, 33)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Detected Security Findings", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(2)

    if not result.findings:
        pdf.set_font("Helvetica", "", 10)
        pdf.cell(0, 8, "No vulnerabilities detected. Target posture is clean.", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    else:
        for idx, f in enumerate(result.findings, start=1):
            pdf.set_x(pdf.l_margin)
            pdf.set_fill_color(246, 248, 244)
            pdf.set_font("Helvetica", "B", 10)
            pdf.set_text_color(18, 44, 33)
            pdf.multi_cell(
                pdf.epw,
                6,
                f"{idx}. [{_safe_text(f.severity, 16).upper()}] {_safe_text(f.title, 110)} ({_safe_text(f.category, 32)})",
                fill=True,
                new_x=XPos.LMARGIN,
                new_y=YPos.NEXT,
            )
            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "", 9)
            pdf.set_text_color(60, 72, 65)
            pdf.multi_cell(
                pdf.epw,
                5,
                f"Endpoint: {_safe_text(f.endpoint, 120)}  |  Param: {_safe_text(f.parameter, 40)}",
                new_x=XPos.LMARGIN,
                new_y=YPos.NEXT,
            )
            if f.remediation:
                pdf.set_x(pdf.l_margin)
                pdf.multi_cell(
                    pdf.epw,
                    5,
                    f"Fix: {_safe_text(f.remediation, 220)}",
                    new_x=XPos.LMARGIN,
                    new_y=YPos.NEXT,
                )
            pdf.ln(2)

    pdf.output(out_path)
    return out_path
