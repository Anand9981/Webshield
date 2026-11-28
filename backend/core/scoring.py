"""
WebShield — Scoring, Dedupe & False-Positive Suppression
"""
from typing import List
from backend.core.models import Finding
from backend.config.settings import SEVERITY_ORDER


def dedupe(findings: List[Finding]) -> List[Finding]:
    """Remove duplicates by (category, endpoint, parameter, title)."""
    seen = set()
    unique = []
    for f in findings:
        key = (f.category, f.endpoint, f.parameter, f.title)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def assign_finding_ids(findings: List[Finding]) -> List[Finding]:
    """Assign WS-001, WS-002, ... IDs."""
    for i, f in enumerate(findings, start=1):
        f.finding_id = f"WS-{i:03d}"
    return findings


def sort_by_severity(findings: List[Finding]) -> List[Finding]:
    """Sort findings — Critical first, Info last."""
    def severity_key(f):
        try:
            return SEVERITY_ORDER.index(f.severity)
        except ValueError:
            return len(SEVERITY_ORDER)
    return sorted(findings, key=severity_key)


def filter_false_positives(findings: List[Finding], baseline: str) -> List[Finding]:
    """Suppress findings whose evidence already exists in baseline."""
    if not baseline:
        return findings
    result = []
    for f in findings:
        if f.evidence and f.evidence.strip() and f.evidence in baseline:
            continue
        result.append(f)
    return result


def count_by_severity(findings: List[Finding]) -> dict:
    """Count findings by severity."""
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        if f.severity in counts:
            counts[f.severity] += 1
    return counts
