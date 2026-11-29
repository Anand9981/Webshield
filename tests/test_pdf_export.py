"""
WebShield — Executive PDF Export Tests
"""
import uuid
from fastapi.testclient import TestClient
from backend.api.main import app
from backend.core.limiter import limiter

client = TestClient(app)


def test_export_pdf_returns_valid_pdf_bytes(vuln_server):
    limiter.reset()
    email = f"pdf_{uuid.uuid4().hex[:8]}@webshield.local"
    reg = client.post("/api/auth/register", json={
        "name": "PDF Tester",
        "email": email,
        "password": "StrongPassword123!",
        "role": "Admin",
    })
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    scan_res = client.post(
        "/api/scan",
        json={"url": vuln_server, "crawl": False, "async_mode": False, "checks_enabled": ["Headers"]},
        headers=headers,
    )
    scan_id = scan_res.json()["scan_id"]

    res = client.get(f"/api/scans/{scan_id}/export/pdf", headers=headers)
    assert res.status_code == 200
    assert "application/pdf" in res.headers.get("content-type", "")
    assert res.content.startswith(b"%PDF-")
    limiter.reset()
