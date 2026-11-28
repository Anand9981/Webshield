"""
WebShield — JSON Reporter
Exports structured scan results.
"""
import json
import os
from datetime import datetime
from backend.core.models import ScanResult
from backend.config.settings import REPORTS_DIR


def save_json(result: ScanResult, prefix: str = "report") -> str:
    """Save scan result as JSON. Returns file path."""
    os.makedirs(REPORTS_DIR, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(REPORTS_DIR, f"{prefix}_{ts}.json")

    data = result.to_dict()
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

    return path


def load_report(path: str) -> dict:
    """Load a previous JSON report."""
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def compare_reports(old_path: str, new_result: ScanResult) -> dict:
    """Compare old JSON report with new ScanResult."""
    old = load_report(old_path)
    old_findings = old.get("findings", [])
    new_findings = [f.to_dict() for f in new_result.findings]

    def key(f):
        return (f.get("category", ""), f.get("endpoint", ""),
                f.get("parameter", ""), f.get("title", ""))

    old_set = {key(f) for f in old_findings}
    new_set = {key(f) for f in new_findings}

    resolved = old_set - new_set
    remaining = old_set & new_set
    new_issues = new_set - old_set

    return {
        "resolved": [{"category": k[0], "endpoint": k[1], "parameter": k[2], "title": k[3]} for k in resolved],
        "remaining": [{"category": k[0], "endpoint": k[1], "parameter": k[2], "title": k[3]} for k in remaining],
        "new": [{"category": k[0], "endpoint": k[1], "parameter": k[2], "title": k[3]} for k in new_issues],
        "counts": {
            "resolved": len(resolved),
            "remaining": len(remaining),
            "new": len(new_issues),
        },
    }
