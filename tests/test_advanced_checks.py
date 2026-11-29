"""
WebShield — Unit Tests for 4 Advanced Analyzers (SSL/TLS, LFI, SSRF, DNSRecon)
"""
from types import SimpleNamespace

from backend.checks.ssl_tls_check import SSLTLSCheck
from backend.checks.lfi_check import LFICheck
from backend.checks.ssrf_check import SSRFCheck
from backend.checks.dns_recon_check import DNSReconCheck
from backend.core.models import ScanTarget


class _MockClient:
    def __init__(self, responder):
        self._responder = responder

    def get(self, url, params=None, headers=None):
        return self._responder(url, params or {})


def test_ssl_tls_flags_plain_http():
    chk = SSLTLSCheck()
    target = ScanTarget(endpoint="http://example.com")
    findings = chk.run(target, _MockClient(lambda u, p: None))
    assert len(findings) == 1
    assert findings[0].category == "SSL_TLS"
    assert findings[0].severity == "Medium"


def test_lfi_detects_etc_passwd():
    chk = LFICheck()
    target = ScanTarget(endpoint="http://127.0.0.1:5000/view", params={"file": "readme.txt"})

    def responder(url, params):
        if "etc/passwd" in params.get("file", ""):
            return SimpleNamespace(status_code=200, text="root:x:0:0:root:/root:/bin/bash")
        return SimpleNamespace(status_code=200, text="normal page")

    findings = chk.run(target, _MockClient(responder), baseline="normal page")
    assert len(findings) == 1
    assert findings[0].category == "LFI"
    assert findings[0].severity == "Critical"


def test_ssrf_detects_metadata_leak():
    chk = SSRFCheck()
    target = ScanTarget(endpoint="http://127.0.0.1:5000/fetch", params={"url": "https://example.com"})

    def responder(url, params):
        if "169.254.169.254" in params.get("url", ""):
            return SimpleNamespace(status_code=200, text="ami-id: ami-0abcdef1234567890")
        return SimpleNamespace(status_code=200, text="ok")

    findings = chk.run(target, _MockClient(responder), baseline="ok")
    assert len(findings) == 1
    assert findings[0].category == "SSRF"
    assert findings[0].severity == "Critical"


def test_dns_recon_reports_missing_security_txt_and_dns():
    chk = DNSReconCheck()
    target = ScanTarget(endpoint="http://127.0.0.1:5000")
    client = _MockClient(lambda u, p: SimpleNamespace(status_code=404, text="Not Found"))
    findings = chk.run(target, client)
    titles = [f.title for f in findings]
    assert any("security.txt" in t for t in titles)
    assert any("DNS Resolution" in t for t in titles)
