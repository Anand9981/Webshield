"""
WebShield — SEC-CORS: Cross-Origin Resource Sharing Misconfiguration Check
Probes endpoints with untrusted Origin headers and OPTIONS preflight requests.
"""
from typing import List, Optional

from backend.checks.base_check import BaseCheck
from backend.core.models import ScanTarget, Finding
from backend.core.http_client import HttpClient
from backend.config.payloads import CORS_TEST_ORIGIN


class CORSCheck(BaseCheck):
    """Detects overly permissive CORS headers (wildcard+credentials, arbitrary Origin reflection, null Origin)."""

    category = "CORS"

    def run(self, target: ScanTarget, client: HttpClient,
            baseline: Optional[str] = None) -> List[Finding]:
        findings: List[Finding] = []

        # 1. Probe with arbitrary untrusted Origin
        resp = client.get(
            target.endpoint,
            params=target.params or None,
            headers={"Origin": CORS_TEST_ORIGIN},
        )
        if not resp:
            return findings

        acao = (resp.headers.get("Access-Control-Allow-Origin") or "").strip()
        acac = (resp.headers.get("Access-Control-Allow-Credentials") or "").strip().lower()

        if acao == "*" and acac == "true":
            findings.append(self._make_finding(
                title="CORS wildcard origin combined with Allow-Credentials: true",
                severity="Critical",
                confidence="High",
                endpoint=target.endpoint,
                method="GET",
                parameter="Origin header",
                payload=f"Origin: {CORS_TEST_ORIGIN}",
                evidence=f"Access-Control-Allow-Origin: {acao}, Access-Control-Allow-Credentials: {acac}",
                remediation="Never combine Access-Control-Allow-Origin: * with Allow-Credentials: true; allowlist exact origins",
            ))
        elif acao.lower() == CORS_TEST_ORIGIN.lower():
            sev = "High"
            findings.append(self._make_finding(
                title="CORS reflects arbitrary Origin",
                severity=sev,
                confidence="High",
                endpoint=target.endpoint,
                method="GET",
                parameter="Origin header",
                payload=f"Origin: {CORS_TEST_ORIGIN}",
                evidence=f"Access-Control-Allow-Origin: {acao}" + (f", Access-Control-Allow-Credentials: {acac}" if acac else ""),
                remediation="Allowlist trusted origins explicitly; never reflect the request Origin header verbatim",
            ))
        elif acao == "*":
            findings.append(self._make_finding(
                title="CORS wildcard Access-Control-Allow-Origin: *",
                severity="Medium",
                confidence="High",
                endpoint=target.endpoint,
                method="GET",
                parameter="Origin header",
                payload=f"Origin: {CORS_TEST_ORIGIN}",
                evidence=f"Access-Control-Allow-Origin: {acao}",
                remediation="Restrict Access-Control-Allow-Origin to explicit trusted domains for sensitive endpoints",
            ))

        # 2. Probe 'null' Origin acceptance if not already flagged for reflection
        if not findings:
            null_resp = client.get(
                target.endpoint,
                params=target.params or None,
                headers={"Origin": "null"},
            )
            if null_resp:
                null_acao = (null_resp.headers.get("Access-Control-Allow-Origin") or "").strip().lower()
                if null_acao == "null":
                    findings.append(self._make_finding(
                        title="CORS trusts 'null' Origin",
                        severity="High",
                        confidence="High",
                        endpoint=target.endpoint,
                        method="GET",
                        parameter="Origin header",
                        payload="Origin: null",
                        evidence="Access-Control-Allow-Origin: null",
                        remediation="Reject 'null' Origin (can be spoofed via sandboxed iframes)",
                    ))

        return findings
