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
    admin_email = f"admin_{suffix}@webshield.local"
    viewer_email = f"viewer_{suffix}@webshield.local"

    # 1. Register Admin & Viewer
    reg_admin = client.post("/api/auth/register", json={
        "name": "Admin User",
        "email": admin_email,
        "password": "StrongPassword123!",
        "role": "Admin",
    })
    assert reg_admin.status_code == 200
    assert reg_admin.json()["role"] == "Admin"
    assert "access_token" in reg_admin.json()
    assert "refresh_token" in reg_admin.json()

    reg_viewer = client.post("/api/auth/register", json={
        "name": "Viewer User",
        "email": viewer_email,
        "password": "ViewerPassword123!",
        "role": "Viewer",
    })
    assert reg_viewer.status_code == 200
    viewer_token = reg_viewer.json()["access_token"]
    viewer_headers = {"Authorization": f"Bearer {viewer_token}"}

    # 2. Viewer can read scans, but CANNOT trigger or delete scans (403 Forbidden)
    assert client.get("/api/scans", headers=viewer_headers).status_code == 200
    assert client.post(
        "/api/scan",
        json={"url": vuln_server, "crawl": False, "checks_enabled": ["Headers"]},
        headers=viewer_headers,
    ).status_code == 403

    # 3. Admin login + refresh token
    login_res = client.post("/api/auth/login", json={
        "email": admin_email,
        "password": "StrongPassword123!",
    })
    assert login_res.status_code == 200
    refresh_token = login_res.json()["refresh_token"]

    ref_res = client.post("/api/auth/refresh", json={"refresh_token": refresh_token})
    assert ref_res.status_code == 200
    new_access = ref_res.json()["access_token"]
    admin_headers = {"Authorization": f"Bearer {new_access}"}

    # 4. Admin can trigger scan + creates audit log entry
    scan_res = client.post(
        "/api/scan",
        json={"url": vuln_server, "crawl": False, "checks_enabled": ["Headers"]},
        headers=admin_headers,
    )
    assert scan_res.status_code in (200, 202)

    logs_res = client.get("/api/auth/audit-logs", headers=admin_headers)
    assert logs_res.status_code == 200
    logs = logs_res.json()
    assert any(l["action"] in ("SCAN_QUEUED", "SCAN_TRIGGERED") and l["user_email"] == admin_email for l in logs)
