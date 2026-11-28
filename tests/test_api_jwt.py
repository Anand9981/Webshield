"""
WebShield — OpenAPI Ingestion, API Fuzzing & JWT Inspector Tests
Validates automated API route extraction, SQLi fuzzing on JSON APIs, and JWT misconfiguration detection.
"""
import base64
import json
from backend.core.http_client import HttpClient
from backend.core.models import ScanTarget
from backend.core.api_parser import detect_openapi, parse_openapi
from backend.core.jwt_analyzer import analyze_jwt, decode_jwt, find_jwts
from backend.checks.api_fuzz_check import APIFuzzCheck


def test_openapi_parser_extracts_routes(vuln_server):
    client = HttpClient(vuln_server)
    spec = detect_openapi(vuln_server, client)
    client.close()

    assert spec is not None, "Failed to auto-detect OpenAPI spec"
    targets = parse_openapi(spec, base_url=vuln_server)

    assert len(targets) >= 3, f"Expected at least 3 routes, extracted: {len(targets)}"
    assert any("/api/data" in t.endpoint for t in targets), "Missing /api/data target"
    assert any("/api/orders" in t.endpoint for t in targets), "Missing /api/orders target"


def test_api_fuzzer_detects_sqli(vuln_server):
    client = HttpClient(vuln_server)
    target = ScanTarget(endpoint=vuln_server + "/api/data", method="GET", params={"id": "1"}, source="openapi")
    findings = APIFuzzCheck().run(target, client)
    client.close()

    assert len(findings) >= 1, "API fuzzer failed to flag SQL injection on /api/data?id="
    assert any(f.severity == "High" and "SQL" in f.title for f in findings)


def test_jwt_inspector_alg_none():
    header = {"alg": "none", "typ": "JWT"}
    payload = {"sub": 1, "username": "alice"}
    findings = analyze_jwt(header, payload, endpoint="/api/login")

    assert len(findings) >= 1
    assert any(f.severity == "Critical" and "alg: none" in f.title for f in findings)


def test_jwt_inspector_missing_exp():
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"sub": 2, "username": "bob"}  # No exp claim
    findings = analyze_jwt(header, payload, endpoint="/api/token")

    assert any(f.severity == "Medium" and "exp" in f.title.lower() for f in findings)


def test_jwt_inspector_sensitive_payload():
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": 1,
        "username": "admin",
        "password": "cleartext_password_123",
        "api_key": "sec_live_999",
        "exp": 1999999999,
    }
    findings = analyze_jwt(header, payload, endpoint="/api/auth")

    assert any(f.severity == "High" and "sensitive" in f.title.lower() for f in findings)
