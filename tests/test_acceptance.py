"""
WebShield — Complete Acceptance Criteria (AC-01 to AC-12).
"""
import sys
import os
import time
import subprocess
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
import requests
from backend.core.models import ScanConfig, ScanTarget
from backend.core.engine import run_scan
from backend.core.http_client import HttpClient
from backend.reporting.json_reporter import save_json, load_report, compare_reports
from backend.reporting.html_reporter import save_html

from backend.checks.csrf_check import CSRFCheck
from backend.checks.open_redirect_check import OpenRedirectCheck
from backend.checks.cors_check import CORSCheck
from backend.core.auth import AuthProfile, IDORProfile
from backend.checks.idor_check import IDORCheck
from backend.core.api_parser import detect_openapi, parse_openapi
from backend.core.jwt_analyzer import analyze_jwt, decode_jwt


def test_ac01_vulnerable_scan_detects_all(vuln_server):
    """AC-01: Full scan on vuln app detects all seeded issues."""
    try:
        requests.get(vuln_server + "/__set_mode/vuln", timeout=1)
    except Exception:
        pass
    cfg = ScanConfig(url=vuln_server, crawl=True)
    result = run_scan(cfg)

    titles = " ".join(f.title.lower() for f in result.findings)
    assert "content-security-policy" in titles, "CSP missing"
    assert "xss" in titles or "reflected" in titles, "XSS missing"
    assert "sql injection" in titles or "sqli" in titles, "SQLi missing"
    assert "httponly" in titles, "Cookie HttpOnly missing"


def test_ac02_secure_scan_drops_high_medium(vuln_server, secure_server):
    """AC-02: Secure mode drops High+Medium to 0."""
    try:
        requests.get(secure_server + "/__set_mode/secure", timeout=1)
    except Exception:
        pass
    cfg = ScanConfig(url=secure_server, crawl=True)
    result = run_scan(cfg)
    counts = result.count_by_severity()
    assert counts["High"] == 0, f"High remains: {counts}"
    assert counts["Critical"] == 0, f"Critical remains: {counts}"
    assert counts["Medium"] == 0, f"Medium remains: {counts}"


def test_ac03_dead_port_exits_cleanly():
    """AC-03: Dead port exits cleanly in < 10s (with 2s timeout)."""
    start = time.time()
    cfg = ScanConfig(url="http://127.0.0.1:59999", crawl=True, timeout=2.0)
    result = run_scan(cfg)
    elapsed = time.time() - start
    assert elapsed < 10, f"Too slow: {elapsed}s"
    assert len(result.findings) == 0


def test_ac04_exports_created(vuln_server):
    """AC-04: JSON + HTML created on disk."""
    cfg = ScanConfig(url=vuln_server, crawl=False)
    result = run_scan(cfg)
    json_path = save_json(result, prefix="ac_test")
    html_path = save_html(result, prefix="ac_test")

    assert os.path.exists(json_path), "JSON missing"
    assert os.path.exists(html_path), "HTML missing"

    with open(html_path, "r", encoding="utf-8") as f:
        content = f.read()
    assert "<html" in content.lower()
    assert "webshield" in content.lower() or "WebShield" in content


def test_ac05_fix_check_diff(vuln_server, secure_server):
    """AC-05: --fix-check diff shows resolved items."""
    try:
        requests.get(vuln_server + "/__set_mode/vuln", timeout=1)
    except Exception:
        pass
    old_result = run_scan(ScanConfig(url=vuln_server, crawl=False))
    old_path = save_json(old_result, prefix="ac_old")

    try:
        requests.get(secure_server + "/__set_mode/secure", timeout=1)
    except Exception:
        pass
    new_result = run_scan(ScanConfig(url=secure_server, crawl=False))

    diff = compare_reports(old_path, new_result)
    assert diff["counts"]["resolved"] > 0, f"Expected resolved > 0, got {diff['counts']}"


def test_ac06_csrf_analyzer_detects_missing_token(vuln_server):
    """AC-06: CSRF analyzer detects missing token on POST forms."""
    client = HttpClient(base_url=vuln_server)
    target = ScanTarget(endpoint=vuln_server + "/update", method="GET")
    findings = CSRFCheck().run(target, client)
    client.close()
    assert any("csrf" in f.title.lower() for f in findings)


def test_ac07_open_redirect_detects_param(vuln_server):
    """AC-07: Open Redirect detects ?next= or redirect parameters."""
    client = HttpClient(base_url=vuln_server)
    target = ScanTarget(endpoint=vuln_server + "/redirect", method="GET", params={"next": "/about"})
    findings = OpenRedirectCheck().run(target, client)
    client.close()
    assert any("redirect" in f.title.lower() for f in findings)


def test_ac08_cors_detects_reflected_origin(vuln_server):
    """AC-08: CORS detects reflected Origin and credentials."""
    client = HttpClient(base_url=vuln_server)
    target = ScanTarget(endpoint=vuln_server + "/api/data", method="GET")
    findings = CORSCheck().run(target, client)
    client.close()
    assert any("cors" in f.title.lower() for f in findings)


def test_ac09_idor_detects_horizontal_access(vuln_server):
    """AC-09: IDOR detects unauthorized horizontal access across user accounts."""
    client = HttpClient(base_url=vuln_server)
    target = ScanTarget(endpoint=vuln_server, method="GET")
    profile = IDORProfile(
        user_a=AuthProfile(
            login_url=f"{vuln_server}/api/login",
            username_field="username",
            password_field="password",
            username="alice",
            password="password123",
            success_indicator="alice",
            json_body=True,
        ),
        user_b=AuthProfile(
            login_url=f"{vuln_server}/api/login",
            username_field="username",
            password_field="password",
            username="bob",
            password="password123",
            success_indicator="bob",
            json_body=True,
        ),
        test_endpoints=[f"{vuln_server}/api/orders/1"]
    )
    findings = IDORCheck().run(target, client, idor_profile=profile)
    client.close()
    assert any(f.category == "IDOR" for f in findings)


def test_ac10_openapi_ingestion_extracts_routes(vuln_server):
    """AC-10: OpenAPI ingestion extracts documented paths from schema."""
    client = HttpClient(base_url=vuln_server)
    spec = detect_openapi(vuln_server, client)
    client.close()
    assert spec is not None
    targets = parse_openapi(spec, base_url=vuln_server)
    assert len(targets) >= 3


def test_ac11_jwt_inspector_flags_alg_none():
    """AC-11: JWT inspector flags insecure alg: none token."""
    header = {"alg": "none", "typ": "JWT"}
    payload = {"sub": "admin", "admin": True}
    findings = analyze_jwt(header, payload)
    assert any("none" in f.title.lower() for f in findings)


def test_ac12_fail_on_high_exits_correctly(vuln_server, secure_server):
    """AC-12: --fail-on high exits 1 on vuln target, 0 on secure target."""
    try:
        requests.get(vuln_server + "/__set_mode/vuln", timeout=1)
    except Exception:
        pass
    cmd_vuln = [sys.executable, "backend/scanner.py", "--url", vuln_server, "--fail-on", "high"]
    res_vuln = subprocess.run(cmd_vuln, capture_output=True, text=True)
    assert res_vuln.returncode == 1

    try:
        requests.get(secure_server + "/__set_mode/secure", timeout=1)
    except Exception:
        pass
    cmd_sec = [sys.executable, "backend/scanner.py", "--url", secure_server, "--fail-on", "high"]
    res_sec = subprocess.run(cmd_sec, capture_output=True, text=True)
    assert res_sec.returncode == 0
