"""
WebShield — Information Disclosure Check
Detects stack traces, secret comments & sensitive paths (max 8).
"""
from typing import List, Optional
from backend.checks.base_check import BaseCheck
from backend.core.models import ScanTarget, Finding
from backend.core.http_client import HttpClient
from backend.config.payloads import (
    STACK_TRACE_PATTERNS, SECRET_COMMENT_PATTERNS, SENSITIVE_PATHS
)


class InfoDisclosureCheck(BaseCheck):
    category = "InfoDisclosure"

    def run(self, target: ScanTarget, client: HttpClient,
            baseline: Optional[str] = None) -> List[Finding]:
        findings: List[Finding] = []

        # ===== Check base endpoint =====
        resp = client.get(target.endpoint)
        if resp is not None:
            body = resp.text

            # Stack traces
            for pattern in STACK_TRACE_PATTERNS:
                match = pattern.search(body)
                if match and (not baseline or match.group() not in baseline):
                    snippet = body[max(0, match.start() - 50):match.start() + 150]
                    findings.append(self._make_finding(
                        title="Stack trace exposed in response",
                        severity="Medium",
                        confidence="High",
                        endpoint=target.endpoint,
                        method="GET",
                        parameter="N/A",
                        payload="N/A",
                        evidence=f"...{snippet}...",
                        remediation="Disable debug mode in production. Use generic error pages.",
                    ))
                    break

            # Secret comments
            for pattern in SECRET_COMMENT_PATTERNS:
                match = pattern.search(body)
                if match:
                    snippet = body[max(0, match.start() - 30):match.start() + 100]
                    findings.append(self._make_finding(
                        title="Potential secret in HTML comment",
                        severity="Medium",
                        confidence="Medium",
                        endpoint=target.endpoint,
                        method="GET",
                        parameter="N/A",
                        payload="N/A",
                        evidence=f"...{snippet}...",
                        remediation="Remove debug comments and secrets from production HTML.",
                    ))
                    break

        # ===== Sensitive paths (max 8) =====
        for path_cfg in SENSITIVE_PATHS[:8]:
            path = path_cfg["path"]
            r = client.get(path)
            if r is None or r.status_code != 200:
                continue

            body = r.text
            matched_keywords = [kw for kw in path_cfg["keywords"] if kw.lower() in body.lower()]
            if matched_keywords:
                findings.append(self._make_finding(
                    title=f"Sensitive path exposed: {path}",
                    severity=path_cfg["severity"],
                    confidence="High" if len(matched_keywords) > 1 else "Medium",
                    endpoint=target.endpoint.rstrip("/") + path,
                    method="GET",
                    parameter="N/A",
                    payload="N/A",
                    evidence=f"HTTP 200 — keywords matched: {', '.join(matched_keywords)}",
                    remediation=f"Restrict access to {path} via server config (.htaccess / nginx deny).",
                ))

        return findings
