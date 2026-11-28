"""
WebShield — SEC-RDR: Open Redirect Vulnerability Check
Tests redirect-like parameters with an external canary domain (non-following).
"""
import re
from typing import List, Optional

from backend.checks.base_check import BaseCheck
from backend.core.models import ScanTarget, Finding
from backend.core.http_client import HttpClient
from backend.config.payloads import (
    REDIRECT_PARAM_NAMES,
    REDIRECT_CANARY,
    REDIRECT_CANARY_HOST,
)


_META_REFRESH_RE = re.compile(
    r'<meta[^>]+http-equiv=["\']?refresh["\']?[^>]+content=["\'][^"\']*url\s*=\s*([^"\'>\s]+)',
    re.IGNORECASE,
)


class OpenRedirectCheck(BaseCheck):
    """Detects unvalidated HTTP 3xx or meta-refresh open redirects."""

    category = "OpenRedirect"

    def run(self, target: ScanTarget, client: HttpClient,
            baseline: Optional[str] = None) -> List[Finding]:
        findings: List[Finding] = []
        if not target.params:
            return findings

        for param_name in target.params:
            if param_name.strip().lower() not in REDIRECT_PARAM_NAMES:
                continue

            test_params = dict(target.params)
            test_params[param_name] = REDIRECT_CANARY

            resp = client.get(target.endpoint, params=test_params, allow_redirects=False)
            if not resp:
                continue

            location = resp.headers.get("Location", "")
            if resp.status_code in (301, 302, 303, 307, 308) and REDIRECT_CANARY_HOST in location.lower():
                findings.append(self._make_finding(
                    title=f"Open redirect on parameter '{param_name}'",
                    severity="High",
                    confidence="High",
                    endpoint=target.endpoint,
                    method="GET",
                    parameter=param_name,
                    payload=REDIRECT_CANARY,
                    evidence=f"HTTP {resp.status_code} Location: {location}",
                    remediation="Validate redirect targets against an allowlist of same-origin paths",
                ))
                continue

            # Check meta-refresh redirect fallback
            match = _META_REFRESH_RE.search(resp.text or "")
            if match and REDIRECT_CANARY_HOST in match.group(1).lower():
                findings.append(self._make_finding(
                    title=f"Meta-refresh open redirect on parameter '{param_name}'",
                    severity="High",
                    confidence="High",
                    endpoint=target.endpoint,
                    method="GET",
                    parameter=param_name,
                    payload=REDIRECT_CANARY,
                    evidence=f"Meta refresh target: {match.group(1)}",
                    remediation="Validate redirect targets against an allowlist of same-origin paths",
                ))

        return findings
