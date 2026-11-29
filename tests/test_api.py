"""
WebShield — Integration Tests for FastAPI Endpoints (Section 12.5)
Tests:
- GET /api/health
- POST /api/scan
- GET /api/scans
- GET /api/scans/{id}
- GET /api/scans/{id}/export/json
- GET /api/scans/{id}/export/html
- GET /api/scans/{id}/export/csv
- GET /api/scans/compare
- GET /api/fingerprint
- GET /api/surface
- /ws/scan/{id} WebSocket progress
"""
import json
import pytest
from fastapi.testclient import TestClient
from backend.api.main import app
from backend.core.limiter import limiter

client = TestClient(app)


@pytest.fixture(autouse=True)
def _reset_rate_limiter():
    limiter.reset()
    yield
    limiter.reset()


def _auth_headers():
    creds = {"name": "Test Admin", "email": "test_admin@webshield.local", "password": "TestPassword123!"}
    res = client.post("/api/auth/login", json=creds)
    if res.status_code == 401:
        res = client.post("/api/auth/register", json={**creds, "role": "Admin"})
    token = res.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_api_health():
    """Verify /api/health responds with 200 and version 3.0."""
    res = client.get("/api/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "ok"
    assert data["version"] == "3.0"


def test_api_scan_trigger(vuln_server):
    """Verify POST /api/scan executes audit against vuln target and returns scan_id."""
    payload = {
        "url": vuln_server,
        "crawl": False,
        "async_mode": False,
        "checks_enabled": ["Headers", "Cookies", "XSS"]
    }
    res = client.post("/api/scan", json=payload, headers=_auth_headers())
    assert res.status_code == 200
    data = res.json()
    assert "scan_id" in data
    assert data["target_url"] == vuln_server
    assert len(data["findings"]) > 0


def test_api_list_scans():
    """Verify GET /api/scans returns an array of scan summaries."""
    res = client.get("/api/scans", headers=_auth_headers())
    assert res.status_code == 200
    scans = res.json()
    assert isinstance(scans, list)
    if scans:
        assert "id" in scans[0] or "scan_id" in scans[0]
        assert "target_url" in scans[0]


def test_api_scan_detail(vuln_server):
    """Verify GET /api/scans/{id} returns full scan results with findings."""
    headers = _auth_headers()
    scan_res = client.post("/api/scan", json={"url": vuln_server, "crawl": False, "async_mode": False, "checks_enabled": ["Headers"]}, headers=headers)
    scan_id = scan_res.json()["scan_id"]

    res = client.get(f"/api/scans/{scan_id}", headers=headers)
    assert res.status_code == 200
    detail = res.json()
    assert detail["scan_id"] == scan_id
    assert "findings" in detail
    assert "score" in detail


def test_api_export_json(vuln_server):
    """Verify GET /api/scans/{id}/export/json generates valid JSON export."""
    headers = _auth_headers()
    scan_res = client.post("/api/scan", json={"url": vuln_server, "crawl": False, "async_mode": False, "checks_enabled": ["Headers"]}, headers=headers)
    scan_id = scan_res.json()["scan_id"]

    res = client.get(f"/api/scans/{scan_id}/export/json", headers=headers)
    assert res.status_code == 200
    data = json.loads(res.text)
    assert "findings" in data or "target_url" in data


def test_api_export_html(vuln_server):
    """Verify GET /api/scans/{id}/export/html generates valid HTML content."""
    headers = _auth_headers()
    scan_res = client.post("/api/scan", json={"url": vuln_server, "crawl": False, "async_mode": False, "checks_enabled": ["Headers"]}, headers=headers)
    scan_id = scan_res.json()["scan_id"]

    res = client.get(f"/api/scans/{scan_id}/export/html", headers=headers)
    assert res.status_code == 200
    assert "<!DOCTYPE html>" in res.text or "<html" in res.text


def test_api_export_csv(vuln_server):
    """Verify GET /api/scans/{id}/export/csv generates valid CSV lines."""
    headers = _auth_headers()
    scan_res = client.post("/api/scan", json={"url": vuln_server, "crawl": False, "async_mode": False, "checks_enabled": ["Headers"]}, headers=headers)
    scan_id = scan_res.json()["scan_id"]

    res = client.get(f"/api/scans/{scan_id}/export/csv", headers=headers)
    assert res.status_code == 200
    text_lower = res.text.lower()
    assert "severity" in text_lower or "finding_id" in text_lower or "category" in text_lower


def test_api_compare(vuln_server):
    """Verify GET /api/scans/compare compares two scans."""
    headers = _auth_headers()
    scan_1 = client.post("/api/scan", json={"url": vuln_server, "crawl": False, "async_mode": False, "checks_enabled": ["Headers", "Cookies"]}, headers=headers).json()["scan_id"]
    scan_2 = client.post("/api/scan", json={"url": vuln_server, "crawl": False, "async_mode": False, "checks_enabled": ["Headers"]}, headers=headers).json()["scan_id"]

    res = client.get(f"/api/scans/compare?a={scan_1}&b={scan_2}", headers=headers)
    assert res.status_code == 200
    diff = res.json()
    assert "baseline" in diff
    assert "target" in diff
    assert "resolved" in diff
    assert "persistent" in diff
    assert "regressions" in diff


def test_api_fingerprint(vuln_server):
    """Verify GET /api/fingerprint extracts server and framework tech stack."""
    res = client.get(f"/api/fingerprint?url={vuln_server}", headers=_auth_headers())
    assert res.status_code == 200
    data = res.json()
    assert "fingerprint" in data
    fp = data["fingerprint"]
    assert "server" in fp
    assert "framework" in fp


def test_api_surface(vuln_server):
    """Verify GET /api/surface returns attack surface routes and forms."""
    res = client.get(f"/api/surface?url={vuln_server}", headers=_auth_headers())
    assert res.status_code == 200
    data = res.json()
    assert "routes" in data
    assert "forms" in data


def test_ws_progress():
    """Verify /ws/scan/{id} WebSocket connection accepts and communicates."""
    with client.websocket_connect("/ws/scan/12345") as ws:
        msg = ws.receive_json()
        assert msg["event"] == "connected"
        assert msg.get("scan_id") == 12345 or msg.get("channel_id") == 12345
