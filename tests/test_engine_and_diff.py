"""
WebShield — Engine, Dedupe, DB & Diff tests.
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from backend.core.models import ScanConfig, Finding
from backend.core.engine import run_scan
from backend.core.scoring import dedupe, sort_by_severity, assign_finding_ids
from backend.core.database import save_scan, get_findings, list_scans, delete_scan
from backend.reporting.json_reporter import save_json, load_report, compare_reports


# ============== UNIT TESTS ==============
def test_dedupe_removes_duplicates():
    f1 = Finding("", "Title A", "Headers", "High", "High", "http://x", "GET", "N/A", "", "e", "r")
    f2 = Finding("", "Title A", "Headers", "High", "High", "http://x", "GET", "N/A", "", "e", "r")
    result = dedupe([f1, f2])
    assert len(result) == 1


def test_sort_by_severity_orders_correctly():
    findings = [
        Finding("", "Info", "X", "Info", "High", "e", "GET", "p", "", "", ""),
        Finding("", "Crit", "X", "Critical", "High", "e", "GET", "p", "", "", ""),
        Finding("", "High", "X", "High", "High", "e", "GET", "p", "", "", ""),
        Finding("", "Low", "X", "Low", "High", "e", "GET", "p", "", "", ""),
        Finding("", "Med", "X", "Medium", "High", "e", "GET", "p", "", "", ""),
    ]
    sorted_f = sort_by_severity(findings)
    assert [f.severity for f in sorted_f] == ["Critical", "High", "Medium", "Low", "Info"]


def test_assign_ids():
    findings = [
        Finding("", "A", "X", "High", "High", "e", "GET", "p", "", "", ""),
        Finding("", "B", "X", "Low", "High", "e", "GET", "p", "", "", ""),
    ]
    assigned = assign_finding_ids(findings)
    assert assigned[0].finding_id == "WS-001"
    assert assigned[1].finding_id == "WS-002"


# ============== ENGINE ==============
def test_engine_full_scan(vuln_server):
    cfg = ScanConfig(url=vuln_server, crawl=True)
    result = run_scan(cfg)
    assert result.duration > 0
    assert result.duration < 30, f"Too slow: {result.duration}s"
    assert len(result.findings) > 0
    counts = result.count_by_severity()
    assert counts["High"] + counts["Critical"] > 0


def test_engine_secure_zero_high(vuln_server, secure_server):
    cfg = ScanConfig(url=secure_server, crawl=True)
    result = run_scan(cfg)
    counts = result.count_by_severity()
    assert counts["High"] == 0, f"High remains: {[f.title for f in result.findings if f.severity == 'High']}"
    assert counts["Critical"] == 0


# ============== DATABASE ==============
def test_db_roundtrip(vuln_server):
    cfg = ScanConfig(url=vuln_server, crawl=False)
    result = run_scan(cfg)
    scan_id = save_scan(result)
    assert scan_id > 0

    scans = list_scans()
    assert any(s["id"] == scan_id for s in scans)

    findings = get_findings(scan_id)
    assert len(findings) == len(result.findings)

    # Cleanup
    delete_scan(scan_id)


# ============== JSON EXPORT & DIFF ==============
def test_json_export_and_diff(vuln_server):
    cfg = ScanConfig(url=vuln_server, crawl=False)
    result = run_scan(cfg)
    path = save_json(result, prefix="test_report")
    assert os.path.exists(path)

    loaded = load_report(path)
    assert loaded["target_url"] == vuln_server
    assert "findings" in loaded

    diff = compare_reports(path, result)
    assert diff["counts"]["resolved"] == 0  # same scan → nothing resolved
