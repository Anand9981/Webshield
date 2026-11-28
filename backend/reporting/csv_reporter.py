"""
WebShield — CSV Reporter
Excel-ready flat summary.
"""
import csv
import os
from datetime import datetime
from backend.core.models import ScanResult
from backend.config.settings import REPORTS_DIR


def save_csv(result: ScanResult, prefix: str = "report") -> str:
    """Save scan result as CSV. Returns file path."""
    os.makedirs(REPORTS_DIR, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(REPORTS_DIR, f"{prefix}_{ts}.csv")

    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow([
            "finding_id", "severity", "confidence", "category",
            "title", "endpoint", "method", "parameter",
            "payload", "evidence", "remediation",
        ])
        for finding in result.findings:
            writer.writerow([
                finding.finding_id, finding.severity, finding.confidence,
                finding.category, finding.title, finding.endpoint,
                finding.method, finding.parameter, finding.payload,
                finding.evidence, finding.remediation,
            ])

    return path
