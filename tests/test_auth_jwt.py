"""
WebShield — JWT Auth, RBAC & Audit Log Tests
"""
import uuid
from fastapi.testclient import TestClient
from backend.api.main import app

client = TestClient(app)


def test_unauthenticated_scan_rejected(vuln_server):
    res = client.post("/api/scan", json={"url": vuln_server, "crawl": False, "checks_enabled": ["Headers"]})
    assert res.status_code == 401

    list_res = client.get("/api/scans")
    assert list_res.status_code == 401


def test_register_login_refresh_and_rbac(vuln_server):
    suffix = uuid.uuid4().hex[:8]
    user_email = f"operator_{suffix}@webshield.local"

    # 1. Register Operator
    reg_res = client.post("/api/auth/register", json={
        "name": "Operator User",
        "email": user_email,
        "password": "StrongPassword123!",
    })
    assert reg_res.status_code == 200
    assert reg_res.json()["role"] == "Operator"
    assert "access_token" in reg_res.json()
    assert "refresh_token" in reg_res.json()

    # 2. Login + refresh token
    login_res = client.post("/api/auth/login", json={
        "email": user_email,
        "password": "StrongPassword123!",
    })
    assert login_res.status_code == 200
    refresh_token = login_res.json()["refresh_token"]

    ref_res = client.post("/api/auth/refresh", json={"refresh_token": refresh_token})
    assert ref_res.status_code == 200
    new_access = ref_res.json()["access_token"]
    headers = {"Authorization": f"Bearer {new_access}"}

    # 3. Any authenticated operator can read, trigger scans & view audit logs
    assert client.get("/api/scans", headers=headers).status_code == 200
    scan_res = client.post(
        "/api/scan",
        json={"url": vuln_server, "crawl": False, "checks_enabled": ["Headers"]},
        headers=headers,
    )
    assert scan_res.status_code in (200, 202)

    logs_res = client.get("/api/auth/audit-logs", headers=headers)
    assert logs_res.status_code == 200
    logs = logs_res.json()
    assert any(l["action"] in ("SCAN_QUEUED", "SCAN_TRIGGERED") and l["user_email"] == user_email for l in logs)


def test_forgot_and_reset_password_with_otp():
    email = f"reset_{uuid.uuid4().hex[:8]}@webshield.local"
    client.post("/api/auth/register", json={
        "name": "Reset User",
        "email": email,
        "password": "OldPassword123!",
        "role": "Admin",
    })

    # Request OTP
    fp = client.post("/api/auth/forgot-password", json={"email": email})
    assert fp.status_code == 200
    otp = fp.json()["dev_otp"]
    assert len(otp) == 6

    # Wrong OTP fails
    bad = client.post("/api/auth/reset-password", json={
        "email": email,
        "otp": "000000",
        "new_password": "NewPassword123!",
    })
    assert bad.status_code == 400

    # Valid OTP resets password
    ok = client.post("/api/auth/reset-password", json={
        "email": email,
        "otp": otp,
        "new_password": "NewPassword123!",
    })
    assert ok.status_code == 200

    # Login with new password succeeds (no OTP required on login)
    login = client.post("/api/auth/login", json={"email": email, "password": "NewPassword123!"})
    assert login.status_code == 200
    assert "access_token" in login.json()


def test_cloud_mode_prevents_admin_escalation_and_dev_otp(monkeypatch):
    monkeypatch.setenv("WEBSHIELD_CLOUD_MODE", "1")
    suffix = uuid.uuid4().hex[:8]
    # Ensure at least one user exists first, then register a new user requesting Admin
    first_email = f"first_{suffix}@webshield.local"
    client.post("/api/auth/register", json={
        "name": "First",
        "email": first_email,
        "password": "Password123!",
        "role": "Admin",
    })
    second_email = f"second_{suffix}@webshield.local"
    res = client.post("/api/auth/register", json={
        "name": "Second",
        "email": second_email,
        "password": "Password123!",
        "role": "Admin",
    })
    assert res.status_code == 200
    assert res.json()["role"] == "Operator"

    forgot = client.post("/api/auth/forgot-password", json={"email": second_email})
    assert forgot.status_code == 200
    assert "dev_otp" not in forgot.json()
