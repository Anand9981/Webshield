"""
WebShield — Authentication Engine & IDOR Differential Access Tests
Tests auto_login and IDORCheck for horizontal and vertical privilege escalation.
"""
from backend.core.http_client import HttpClient
from backend.core.models import ScanTarget
from backend.core.auth import AuthProfile, IDORProfile, auto_login
from backend.checks.idor_check import IDORCheck


def test_auth_engine_login_success(vuln_server):
    client = HttpClient(vuln_server)
    profile = AuthProfile(
        login_url=vuln_server + "/api/login",
        username="alice",
        password="password123",
        success_indicator="alice",
        json_body=True,
    )
    success, cookie = auto_login(profile, client)
    client.close()

    assert success is True
    assert "session_token" in cookie


def test_auth_engine_login_fail(vuln_server):
    client = HttpClient(vuln_server)
    profile = AuthProfile(
        login_url=vuln_server + "/api/login",
        username="alice",
        password="wrong_password_xyz",
        json_body=True,
    )
    success, cookie = auto_login(profile, client)
    client.close()

    assert success is False
    assert cookie == ""


def test_idor_detects_horizontal(vuln_server):
    client = HttpClient(vuln_server)
    user_a = AuthProfile(
        login_url=vuln_server + "/api/login",
        username="alice",
        password="password123",
        json_body=True,
    )
    user_b = AuthProfile(
        login_url=vuln_server + "/api/login",
        username="bob",
        password="password123",
        json_body=True,
    )
    idor_prof = IDORProfile(
        user_a=user_a,
        user_b=user_b,
        test_endpoints=[vuln_server + "/api/orders/1"],
    )

    check = IDORCheck(idor_profile=idor_prof)
    target = ScanTarget(endpoint=vuln_server + "/api/orders/1")
    findings = check.run(target, client, idor_profile=idor_prof)
    client.close()

    assert len(findings) >= 1
    assert any(f.severity == "High" and "horizontal" in f.title.lower() for f in findings)


def test_idor_detects_vertical(vuln_server):
    client = HttpClient(vuln_server)
    user_a = AuthProfile(
        login_url=vuln_server + "/api/login",
        username="alice",
        password="password123",
        json_body=True,
    )
    user_b = AuthProfile(
        login_url=vuln_server + "/api/login",
        username="bob",
        password="password123",
        json_body=True,
    )
    idor_prof = IDORProfile(
        user_a=user_a,
        user_b=user_b,
        test_endpoints=[vuln_server + "/api/me"],
    )

    check = IDORCheck(idor_profile=idor_prof)
    target = ScanTarget(endpoint=vuln_server + "/api/me")
    findings = check.run(target, client, idor_profile=idor_prof)
    client.close()

    assert len(findings) >= 1
    assert any(f.severity == "Critical" and "vertical" in f.title.lower() for f in findings)


def test_idor_secure_mode_clean(secure_server):
    client = HttpClient(secure_server)
    user_a = AuthProfile(
        login_url=secure_server + "/api/login",
        username="alice",
        password="password123",
        json_body=True,
    )
    user_b = AuthProfile(
        login_url=secure_server + "/api/login",
        username="bob",
        password="password123",
        json_body=True,
    )
    idor_prof = IDORProfile(
        user_a=user_a,
        user_b=user_b,
        test_endpoints=[
            secure_server + "/api/me",
            secure_server + "/api/orders/1",
        ],
    )

    check = IDORCheck(idor_profile=idor_prof)
    target = ScanTarget(endpoint=secure_server + "/api/me")
    findings = check.run(target, client, idor_profile=idor_prof)
    client.close()

    assert len(findings) == 0, f"Expected 0 IDOR findings in secure mode, got: {[f.title for f in findings]}"
