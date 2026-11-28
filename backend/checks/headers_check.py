"""
WebShield — HTTP Security Headers Check
"""
from typing import List, Optional
from backend.checks.base_check import BaseCheck
from backend.core.models import ScanTarget, Finding
from backend.core.http_client import HttpClient
from backend.config.payloads import SECURITY_HEADERS, VERBOSE_SERVER_KEYWORDS


class HeadersCheck(BaseCheck):
    category = "Headers"

    def run(self, target: ScanTarget, client: HttpClient,
            baseline: Optional[str] = None) -> List[Finding]:
        findings: List[Finding] = []
        resp = client.get(target.endpoint)
        if resp is None:
            return findings

        headers = resp.headers

        # ===== Missing security headers =====
        for header_name, config in SECURITY_HEADERS.items():
            if header_name not in headers:
                findings.append(self._make_finding(
                    title=f"Missing {header_name} header",
                    severity=config["severity"],
                    confidence="High",
                    endpoint=target.endpoint,
                    method="GET",
                    parameter="N/A",
                    payload="N/A",
                    evidence=f"Header '{header_name}' not present in response",
                    remediation=config["remediation"],
                ))

        # ===== Verbose Server banner =====
        server = headers.get("Server", "")
        if server and any(kw in server for kw in VERBOSE_SERVER_KEYWORDS):
            findings.append(self._make_finding(
                title="Verbose Server header (version disclosure)",
                severity="Low",
                confidence="High",
                endpoint=target.endpoint,
                method="GET",
                parameter="N/A",
                payload="N/A",
                evidence=f"Server: {server}",
                remediation="Suppress version banner. Set Server: webserver (remove version/OS info).",
            ))

        # ===== X-Powered-By disclosure =====
        xpb = headers.get("X-Powered-By", "")
        if xpb:
            findings.append(self._make_finding(
                title="X-Powered-By header discloses technology stack",
                severity="Low",
                confidence="High",
                endpoint=target.endpoint,
                method="GET",
                parameter="N/A",
                payload="N/A",
                evidence=f"X-Powered-By: {xpb}",
                remediation="Remove X-Powered-By header from all responses.",
            ))

        return findings
