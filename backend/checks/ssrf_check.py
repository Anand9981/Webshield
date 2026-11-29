"""
WebShield — Server-Side Request Forgery (SSRF) Analyzer
Probes URL-accepting parameters with cloud metadata endpoints to detect server-side fetching.
"""
from typing import List, Optional

from backend.checks.base_check import BaseCheck
from backend.core.http_client import HttpClient
from backend.core.models import ScanTarget, Finding

SSRF_PAYLOADS = [
    "http://169.254.169.254/latest/meta-data/",
    "http://metadata.google.internal/computeMetadata/v1/",
]

SSRF_SIGNATURES = [
    "ami-id",
    "instance-id",
    "security-credentials",
    "computeMetadata",
    "latest/meta-data",
]

URL_PARAM_CANDIDATES = ["url", "target", "next", "redirect", "dest", "fetch", "callback"]


class SSRFCheck(BaseCheck):
    category = "SSRF"

    def run(
        self,
        target: ScanTarget,
        client: HttpClient,
        baseline: Optional[str] = None,
    ) -> List[Finding]:
        findings: List[Finding] = []
        base_text = baseline or ""

        candidate_params = list(target.params.keys())
        if not candidate_params:
            candidate_params = URL_PARAM_CANDIDATES[:3]

        for param in candidate_params:
            for payload in SSRF_PAYLOADS:
                test_params = dict(target.params)
                test_params[param] = payload
                resp = client.get(target.endpoint, params=test_params)
                if not resp or not resp.text:
                    continue

                for sig in SSRF_SIGNATURES:
                    if sig in resp.text and sig not in base_text:
                        findings.append(
                            self._make_finding(
                                title=f"Potential Server-Side Request Forgery (SSRF) via '{param}'",
                                severity="Critical",
                                confidence="Firm",
                                endpoint=target.endpoint,
                                method="GET",
                                parameter=param,
                                payload=payload,
                                evidence=f"Cloud metadata signature '{sig}' observed in server response.",
                                remediation="Validate outbound URLs against an explicit domain allowlist and block link-local (169.254.0.0/16) and private IPs.",
                            )
                        )
                        return findings

        return findings
