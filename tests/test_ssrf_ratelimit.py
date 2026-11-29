"""
WebShield — SSRF Protection & Rate Limiting Tests
"""
import uuid
import pytest
from fastapi.testclient import TestClient

from backend.api.main import app
from backend.core.limiter import limiter
from backend.core.validator import enforce_safety, ValidationError

client = TestClient(app)


def test_ssrf_blocks_metadata_and_private_ips():
    with pytest.raises(ValidationError):
        enforce_safety("http://169.254.169.254/latest/meta-data/", allow_remote=True)

    with pytest.raises(ValidationError):
        enforce_safety("http://10.0.0.1/admin", allow_remote=True)

    with pytest.raises(ValidationError):
        enforce_safety("http://192.168.1.1/", allow_remote=True)


def test_ssrf_blocks_localhost_in_cloud_mode(monkeypatch):
    monkeypatch.setenv("WEBSHIELD_CLOUD_MODE", "1")
    with pytest.raises(ValidationError):
        enforce_safety("http://127.0.0.1:5000", allow_remote=True)
    with pytest.raises(ValidationError):
        enforce_safety("http://localhost:8000", allow_remote=True)


def test_rate_limit_5_per_minute_on_scan(vuln_server):
    limiter.reset()
    email = f"ratelimit_{uuid.uuid4().hex[:8]}@webshield.local"
    reg = client.post("/api/auth/register", json={
        "name": "RL Admin",
        "email": email,
        "password": "StrongPassword123!",
        "role": "Admin",
    })
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    for _ in range(5):
        res = client.post(
            "/api/scan",
            json={"url": vuln_server, "crawl": False, "checks_enabled": ["Headers"]},
            headers=headers,
        )
        assert res.status_code in (200, 202)

    # 6th request within 1 minute must be rate-limited (429 Too Many Requests)
    res_6 = client.post(
        "/api/scan",
        json={"url": vuln_server, "crawl": False, "checks_enabled": ["Headers"]},
        headers=headers,
    )
    assert res_6.status_code == 429
    limiter.reset()
