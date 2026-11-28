"""
WebShield — IDOR Differential Authorization Analyzer
Compares User A, User B, and Unauthenticated states to detect horizontal and vertical access control flaws.
"""
import hashlib
from typing import List, Optional
from backend.checks.base_check import BaseCheck
from backend.core.models import ScanTarget, Finding
from backend.core.http_client import HttpClient
from backend.core.auth import IDORProfile, auto_login


class IDORCheck(BaseCheck):
    """Detects horizontal and vertical IDOR vulnerabilities via multi-session differential testing."""

    category = "IDOR"

    def __init__(self, idor_profile: Optional[IDORProfile] = None):
        self.idor_profile = idor_profile

    def run(self, target: ScanTarget, client: HttpClient,
            baseline: Optional[str] = None,
            idor_profile: Optional[IDORProfile] = None) -> List[Finding]:
        findings: List[Finding] = []
        profile = idor_profile or self.idor_profile
        if not profile:
            return findings

        # Collect endpoints to evaluate
        endpoints_to_test = list(profile.test_endpoints) if profile.test_endpoints else []
        if target and target.endpoint and target.endpoint not in endpoints_to_test:
            endpoints_to_test.append(target.endpoint)

        if not endpoints_to_test:
            return findings

        # 1. Login User A
        client.clear_cookie()
        success_a, cookie_a = auto_login(profile.user_a, client)

        # 2. Login User B
        client.clear_cookie()
        success_b, cookie_b = auto_login(profile.user_b, client)

        user_a_marker = (profile.user_a.username or "alice").lower()

        for ep in endpoints_to_test:
            # 3. Request with Cookie A
            client.set_cookie(cookie_a)
            resp_a = client.get(ep)
            if not resp_a or resp_a.status_code >= 400:
                continue

            text_a = resp_a.text
            hash_a = hashlib.md5(text_a.encode("utf-8")).hexdigest()

            # 4. Request with Cookie B (Horizontal IDOR)
            client.set_cookie(cookie_b)
            resp_b = client.get(ep)

            # 5. Request with No Cookie (Vertical IDOR / Broken Access Control)
            client.clear_cookie()
            resp_unauth = client.get(ep)

            # === Check: Horizontal IDOR ===
            if resp_b and resp_b.status_code == 200:
                text_b = resp_b.text
                hash_b = hashlib.md5(text_b.encode("utf-8")).hexdigest()

                # Flag if B gets identical body hash on user-scoped endpoints or sees A's data
                has_same_hash = (hash_b == hash_a)
                sees_user_a_data = (user_a_marker in text_b.lower() and
                                    (not profile.user_b.username or profile.user_b.username.lower() not in text_b.lower()))

                if has_same_hash or sees_user_a_data:
                    findings.append(self._make_finding(
                        title=f"Horizontal IDOR: User B can access User A resource at '{ep}'",
                        severity="High",
                        confidence="High",
                        endpoint=ep,
                        method="GET",
                        parameter="session / id",
                        payload=f"Cookie User B: {cookie_b[:25]}...",
                        evidence=f"User B received HTTP 200 exposing User A resource (hash={hash_b[:8]}).",
                        remediation="Enforce object-level access control: verify resource ownership against authenticated session identity.",
                    ))

            # === Check: Vertical IDOR (Unauthenticated access) ===
            if resp_unauth and resp_unauth.status_code == 200:
                text_u = resp_unauth.text
                sensitive_markers = [user_a_marker, "order", "email", "secret", "profile", "account", "token", "password"]
                if any(m in text_u.lower() for m in sensitive_markers):
                    findings.append(self._make_finding(
                        title=f"Vertical IDOR / Broken Authentication: Unauthenticated access to '{ep}'",
                        severity="Critical",
                        confidence="High",
                        endpoint=ep,
                        method="GET",
                        parameter="authorization",
                        payload="No Cookie",
                        evidence=f"Unauthenticated request received HTTP 200 containing protected data (len={len(text_u)}).",
                        remediation="Require authentication on sensitive endpoints; return HTTP 401 Unauthorized for unauthenticated requests.",
                    ))

        # Reset client cookies
        client.clear_cookie()
        return findings
