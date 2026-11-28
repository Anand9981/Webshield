"""
WebShield — Cookie Security Check
"""
from typing import List, Optional
from backend.checks.base_check import BaseCheck
from backend.core.models import ScanTarget, Finding
from backend.core.http_client import HttpClient


class CookiesCheck(BaseCheck):
    category = "Cookies"

    def run(self, target: ScanTarget, client: HttpClient,
            baseline: Optional[str] = None) -> List[Finding]:
        findings: List[Finding] = []
        resp = client.get(target.endpoint)
        if resp is None:
            return findings

        # Extract all Set-Cookie headers
        cookies = []
        if hasattr(resp.raw, "headers") and hasattr(resp.raw.headers, "getlist"):
            cookies = resp.raw.headers.getlist("Set-Cookie")
        if not cookies:
            sc = resp.headers.get("Set-Cookie")
            if sc:
                cookies = [sc]

        for cookie_str in cookies:
            parts = [p.strip() for p in cookie_str.split(";")]
            if not parts:
                continue
            cookie_name = parts[0].split("=")[0].strip()
            attrs = [p.lower() for p in parts[1:]]

            # ===== HttpOnly =====
            if not any(a == "httponly" for a in attrs):
                findings.append(self._make_finding(
                    title=f"Cookie '{cookie_name}' missing HttpOnly flag",
                    severity="Medium",
                    confidence="High",
                    endpoint=target.endpoint,
                    method="GET",
                    parameter=cookie_name,
                    payload="N/A",
                    evidence=f"Set-Cookie: {cookie_str}",
                    remediation=f"Set-Cookie: {cookie_name}=...; HttpOnly; SameSite=Strict",
                ))

            # ===== Secure (only on HTTPS) =====
            if target.endpoint.startswith("https://") and not any(a == "secure" for a in attrs):
                findings.append(self._make_finding(
                    title=f"Cookie '{cookie_name}' missing Secure flag",
                    severity="Medium",
                    confidence="High",
                    endpoint=target.endpoint,
                    method="GET",
                    parameter=cookie_name,
                    payload="N/A",
                    evidence=f"Set-Cookie: {cookie_str}",
                    remediation=f"Set-Cookie: {cookie_name}=...; Secure; HttpOnly",
                ))

            # ===== SameSite =====
            samesite = next((a for a in attrs if a.startswith("samesite")), None)
            if not samesite or samesite in ("samesite=none", "samesite=lax"):
                findings.append(self._make_finding(
                    title=f"Cookie '{cookie_name}' has weak/missing SameSite",
                    severity="Low",
                    confidence="Medium",
                    endpoint=target.endpoint,
                    method="GET",
                    parameter=cookie_name,
                    payload="N/A",
                    evidence=f"Set-Cookie: {cookie_str}",
                    remediation=f"Set-Cookie: {cookie_name}=...; SameSite=Strict",
                ))

        return findings
