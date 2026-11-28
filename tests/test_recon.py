"""
WebShield — Reconnaissance, Fingerprinting & Attack Surface Map Tests
Validates technology stack identification (Flask, Express) and attack surface compilation (Forms, JS endpoints).
"""
from backend.core.http_client import HttpClient
from backend.core.fingerprint import detect_tech_stack
from backend.core.surface_mapper import build_surface_map, extract_js_endpoints


def test_fingerprint_detects_flask(vuln_server):
    client = HttpClient(vuln_server)
    res = detect_tech_stack(vuln_server, client)
    client.close()

    assert res["language"]["name"] == "Python"
    assert res["framework"]["name"] == "Flask"
    assert res["language"]["confidence"] == "High"


def test_fingerprint_detects_express():
    class MockExpressClient:
        def get(self, url):
            class MockResp:
                headers = {
                    "X-Powered-By": "Express",
                    "Server": "cloudflare",
                    "cf-ray": "123456789",
                }
                cookies = {"connect.sid": "s%3Aabc123"}
                text = "<html><body>Express Application</body></html>"
            return MockResp()

    res = detect_tech_stack("http://mock-express.local", MockExpressClient())

    assert res["language"]["name"] == "Node.js"
    assert res["framework"]["name"] == "Express"
    assert res["cdn"]["name"] == "Cloudflare"


def test_surface_map_extracts_js_endpoints(vuln_server):
    client = HttpClient(vuln_server)
    res = build_surface_map(vuln_server, client)
    client.close()

    assert res["total_js_endpoints"] >= 1, f"Expected JS endpoints, found: {res['js_endpoints']}"
    assert any("/api/data" in ep or "/api/v1/metrics" in ep for ep in res["js_endpoints"])


def test_surface_map_includes_forms(vuln_server):
    client = HttpClient(vuln_server)
    res = build_surface_map(vuln_server, client)
    client.close()

    assert res["total_forms"] >= 1, "Expected at least 1 form discovered"
    assert any("q" in f["input_names"] for f in res["forms"]), "Missing search input 'q' in discovered forms"
