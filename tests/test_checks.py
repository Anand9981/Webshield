"""
WebShield — Unit tests for individual checks.
Uses backend.* imports & exact titles from check implementations.
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from backend.core.http_client import HttpClient
from backend.core.models import ScanTarget
from backend.checks.headers_check import HeadersCheck
from backend.checks.cookies_check import CookiesCheck
from backend.checks.xss_check import XSSCheck
from backend.checks.sqli_check import SQLiCheck
from backend.checks.info_disclosure import InfoDisclosureCheck
from backend.checks.csrf_check import CSRFCheck
from backend.checks.open_redirect_check import OpenRedirectCheck
from backend.checks.cors_check import CORSCheck


# ============== HEADERS ==============
def test_headers_check_flags_missing(vuln_server):
    client = HttpClient(vuln_server)
    target = ScanTarget(endpoint=vuln_server + "/", method="GET")
    findings = HeadersCheck().run(target, client)
    client.close()

    titles = " ".join(f.title.lower() for f in findings)
    assert "content-security-policy" in titles
    assert "x-frame-options" in titles
    assert any(f.severity == "Medium" for f in findings)


def test_headers_check_clean_in_secure(secure_server):
    client = HttpClient(secure_server)
    target = ScanTarget(endpoint=secure_server + "/", method="GET")
    findings = HeadersCheck().run(target, client)
    client.close()

    medium_plus = [f for f in findings if f.severity in ("Medium", "High", "Critical")]
    assert len(medium_plus) == 0, f"Secure mode has header issues: {[f.title for f in medium_plus]}"


# ============== COOKIES ==============
def test_cookies_check_flags_httponly(vuln_server):
    client = HttpClient(vuln_server)
    target = ScanTarget(endpoint=vuln_server + "/login", method="GET")
    findings = CookiesCheck().run(target, client)
    client.close()

    titles = " ".join(f.title.lower() for f in findings)
    assert "httponly" in titles


def test_cookies_secure_mode_clean(secure_server):
    client = HttpClient(secure_server)
    target = ScanTarget(endpoint=secure_server + "/login", method="GET")
    findings = CookiesCheck().run(target, client)
    client.close()

    # In secure mode, cookie has HttpOnly + SameSite=Strict → no HttpOnly finding
    httponly_findings = [f for f in findings if "httponly" in f.title.lower()]
    assert len(httponly_findings) == 0


# ============== XSS ==============
def test_xss_check_detects_reflection(vuln_server):
    client = HttpClient(vuln_server)
    target = ScanTarget(endpoint=vuln_server + "/", method="GET", params={"q": ""})
    findings = XSSCheck().run(target, client)
    client.close()

    assert any(f.severity == "High" for f in findings), "XSS not detected"
    assert any("reflected xss" in f.title.lower() for f in findings)


def test_xss_check_silent_in_secure(secure_server):
    client = HttpClient(secure_server)
    target = ScanTarget(endpoint=secure_server + "/", method="GET", params={"q": ""})
    findings = XSSCheck().run(target, client)
    client.close()

    assert len(findings) == 0, f"XSS in secure mode: {[f.title for f in findings]}"


# ============== SQLI ==============
def test_sqli_check_detects_error(vuln_server):
    client = HttpClient(vuln_server)
    target = ScanTarget(endpoint=vuln_server + "/user", method="GET", params={"id": ""})
    findings = SQLiCheck().run(target, client)
    client.close()

    assert any(f.severity == "High" for f in findings), "SQLi not detected"
    assert any("sql injection" in f.title.lower() or "sqli" in f.title.lower() for f in findings)


def test_sqli_check_silent_in_secure(secure_server):
    client = HttpClient(secure_server)
    target = ScanTarget(endpoint=secure_server + "/user", method="GET", params={"id": ""})
    findings = SQLiCheck().run(target, client)
    client.close()

    high = [f for f in findings if f.severity == "High"]
    assert len(high) == 0, f"SQLi High in secure: {[f.title for f in high]}"


# ============== INFO DISCLOSURE ==============
def test_info_disclosure_detects_debug_comment(vuln_server):
    client = HttpClient(vuln_server)
    target = ScanTarget(endpoint=vuln_server + "/", method="GET")
    findings = InfoDisclosureCheck().run(target, client)
    client.close()

    titles = " ".join(f.title.lower() for f in findings)
    # Check title matches implementation: "Potential secret in HTML comment"
    assert "secret" in titles or "comment" in titles, f"Got: {titles}"


def test_info_disclosure_detects_env(vuln_server):
    client = HttpClient(vuln_server)
    target = ScanTarget(endpoint=vuln_server + "/", method="GET")
    findings = InfoDisclosureCheck().run(target, client)
    client.close()

    titles = " ".join(f.title.lower() for f in findings)
    assert ".env" in titles, f"Got: {titles}"


def test_info_disclosure_clean_in_secure(secure_server):
    client = HttpClient(secure_server)
    target = ScanTarget(endpoint=secure_server + "/", method="GET")
    findings = InfoDisclosureCheck().run(target, client)
    client.close()

    # .env returns 404 in secure mode → no Critical/High
    env_high = [f for f in findings if ".env" in f.title and f.severity in ("Critical", "High")]
    assert len(env_high) == 0


# ============== CSRF ==============
def test_csrf_detects_missing_token(vuln_server):
    client = HttpClient(vuln_server)
    target = ScanTarget(endpoint=vuln_server + "/update", method="GET")
    findings = CSRFCheck().run(target, client)
    client.close()

    assert len(findings) >= 1
    assert any("csrf" in f.title.lower() for f in findings)


def test_csrf_clean_in_secure(secure_server):
    client = HttpClient(secure_server)
    target = ScanTarget(endpoint=secure_server + "/update", method="GET")
    findings = CSRFCheck().run(target, client)
    client.close()

    assert len(findings) == 0, f"Unexpected CSRF findings in secure: {[f.title for f in findings]}"


# ============== OPEN REDIRECT ==============
def test_open_redirect_detects(vuln_server):
    client = HttpClient(vuln_server)
    target = ScanTarget(endpoint=vuln_server + "/redirect", method="GET", params={"next": "/about"})
    findings = OpenRedirectCheck().run(target, client)
    client.close()

    assert len(findings) >= 1
    assert any(f.severity == "High" and "redirect" in f.title.lower() for f in findings)


def test_open_redirect_clean_in_secure(secure_server):
    client = HttpClient(secure_server)
    target = ScanTarget(endpoint=secure_server + "/redirect", method="GET", params={"next": "/about"})
    findings = OpenRedirectCheck().run(target, client)
    client.close()

    assert len(findings) == 0, f"Unexpected redirect findings in secure: {[f.title for f in findings]}"


# ============== CORS ==============
def test_cors_misconfiguration(vuln_server):
    client = HttpClient(vuln_server)
    target = ScanTarget(endpoint=vuln_server + "/api/data", method="GET")
    findings = CORSCheck().run(target, client)
    client.close()

    assert len(findings) >= 1
    assert any(f.severity == "High" and "cors" in f.title.lower() for f in findings)


def test_cors_clean_in_secure(secure_server):
    client = HttpClient(secure_server)
    target = ScanTarget(endpoint=secure_server + "/api/data", method="GET")
    findings = CORSCheck().run(target, client)
    client.close()

    assert len(findings) == 0, f"Unexpected CORS findings in secure: {[f.title for f in findings]}"

