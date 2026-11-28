"""
WebShield — SEC-CSRF: Cross-Site Request Forgery Protection Check
Inspects POST forms for anti-CSRF tokens and audits Set-Cookie SameSite attributes.
"""
from typing import List, Optional
from bs4 import BeautifulSoup

from backend.checks.base_check import BaseCheck
from backend.core.models import ScanTarget, Finding
from backend.core.http_client import HttpClient
from backend.config.payloads import CSRF_TOKEN_NAMES


class CSRFCheck(BaseCheck):
    """Detects POST forms lacking anti-CSRF tokens and weak SameSite cookie settings."""

    category = "CSRF"

    def run(self, target: ScanTarget, client: HttpClient,
            baseline: Optional[str] = None) -> List[Finding]:
        findings: List[Finding] = []
        resp = client.get(target.endpoint, params=target.params or None)
        if not resp:
            return findings

        # 1. Inspect HTML POST forms for anti-CSRF tokens
        soup = BeautifulSoup(resp.text or "", "html.parser")
        for idx, form in enumerate(soup.find_all("form")):
            method = (form.get("method") or "GET").strip().upper()
            if method != "POST":
                continue

            form_id = form.get("id") or form.get("action") or f"form#{idx + 1}"
            input_names = {
                (inp.get("name") or "").strip().lower()
                for inp in form.find_all("input")
                if inp.get("name")
            }

            has_token = any(name in CSRF_TOKEN_NAMES for name in input_names)
            if not has_token:
                snippet = str(form)[:180].replace("\n", " ").strip()
                findings.append(self._make_finding(
                    title="POST form without anti-CSRF token",
                    severity="Medium",
                    confidence="High",
                    endpoint=target.endpoint,
                    method="POST",
                    parameter=f"form:{form_id}",
                    payload="N/A",
                    evidence=snippet,
                    remediation="Add hidden <input type='hidden' name='csrf_token' value='...'> and validate server-side",
                ))

        # 2. Check Set-Cookie SameSite behavior related to CSRF
        raw_headers = []
        if hasattr(resp.raw, "headers") and hasattr(resp.raw.headers, "getlist"):
            raw_headers = resp.raw.headers.getlist("Set-Cookie")
        if not raw_headers and "Set-Cookie" in resp.headers:
            raw_headers = [resp.headers["Set-Cookie"]]

        for cookie_hdr in raw_headers:
            lower = cookie_hdr.lower()
            cookie_name = cookie_hdr.split("=", 1)[0].strip()
            if "samesite=none" in lower and "secure" not in lower:
                findings.append(self._make_finding(
                    title=f"Cookie '{cookie_name}' sets SameSite=None without Secure",
                    severity="Medium",
                    confidence="High",
                    endpoint=target.endpoint,
                    method="GET",
                    parameter=cookie_name,
                    payload="N/A",
                    evidence=f"Set-Cookie: {cookie_hdr}",
                    remediation="Set SameSite=Lax or SameSite=Strict, or add Secure flag when SameSite=None is required",
                ))

        return findings
