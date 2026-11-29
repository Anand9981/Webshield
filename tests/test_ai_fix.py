"""
WebShield — AI Remediation Endpoint Tests
"""
import uuid
from fastapi.testclient import TestClient
from backend.api.main import app

client = TestClient(app)


def test_ai_fix_requires_auth():
    res = client.post("/api/ai/fix", json={"finding": {"category": "XSS", "title": "Reflected XSS"}, "tech_stack": "Flask"})
    assert res.status_code == 401


def test_ai_fix_returns_stack_patch():
    email = f"ai_{uuid.uuid4().hex[:8]}@webshield.local"
    reg = client.post("/api/auth/register", json={
        "name": "AI Tester",
        "email": email,
        "password": "StrongPassword123!",
        "role": "Admin",
    })
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    res = client.post(
        "/api/ai/fix",
        json={
            "finding": {
                "category": "SQLi",
                "title": "SQL Injection on /user",
                "severity": "Critical",
                "endpoint": "/user",
                "parameter": "id",
            },
            "tech_stack": "Flask",
        },
        headers=headers,
    )
    assert res.status_code == 200
    data = res.json()
    assert "explanation" in data and len(data["explanation"]) > 10
    assert "code_patch" in data and "execute" in data["code_patch"]
    assert data["tech_stack"] == "Flask"
