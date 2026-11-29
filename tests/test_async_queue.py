"""
WebShield — Async Scan Queue (202 Accepted + Background Worker) Tests
"""
import uuid
from fastapi.testclient import TestClient

from backend.api.main import app
from backend.core.limiter import limiter

client = TestClient(app)


def test_async_scan_returns_202_and_completes(vuln_server):
    limiter.reset()
    email = f"async_{uuid.uuid4().hex[:8]}@webshield.local"
    reg = client.post("/api/auth/register", json={
        "name": "Async Admin",
        "email": email,
        "password": "StrongPassword123!",
        "role": "Admin",
    })
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    # Default async_mode=True returns 202 Accepted + queued immediately
    res = client.post(
        "/api/scan",
        json={"url": vuln_server, "crawl": False, "checks_enabled": ["Headers"]},
        headers=headers,
    )
    assert res.status_code == 202
    data = res.json()
    assert data["status"] == "queued"
    scan_id = data["scan_id"]
    assert isinstance(scan_id, int)

    # TestClient runs FastAPI BackgroundTasks before returning, so scan is persisted
    detail = client.get(f"/api/scans/{scan_id}", headers=headers)
    assert detail.status_code == 200
    assert detail.json()["status"] == "completed"
    assert detail.json()["total_findings"] > 0
    limiter.reset()
