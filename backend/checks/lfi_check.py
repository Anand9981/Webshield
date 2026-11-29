"""
WebShield — Local File Inclusion (LFI) / Path Traversal Analyzer
Probes query/form parameters with traversal payloads and inspects for OS file signatures.
"""
from typing import List, Optional

from backend.checks.base_check import BaseCheck
from backend.core.http_client import HttpClient
from backend.core.models import ScanTarget, Finding

LFI_PAYLOADS = [
    "../../etc/passwd",
    "../../../etc/passwd",
    "....//....//etc/passwd",
    "../../windows/win.ini",
]

LFI_SIGNATURES = [
    "root:x:0:0:",
    "daemon:x:1:1:",
    "/bin/bash",
    "[extensions]",
    "[fonts]",
    "; for 16-bit app support",
]

DEFAULT_FILE_PARAMS = ["file", "path", "page", "template", "doc"]


class LFICheck(BaseCheck):
    category = "LFI"

    def run(
        self,
        target: ScanTarget,
        client: HttpClient,
        baseline: Optional[str] = None,
    ) -> List[Finding]:
        findings: List[Finding] = []
        base_text = baseline or ""

        params_to_test = list(target.params.keys()) if target.params else DEFAULT_FILE_PARAMS[:2]

        for param in params_to_test:
            for payload in LFI_PAYLOADS:
                test_params = dict(target.params)
                test_params[param] = payload
                resp = client.get(target.endpoint, params=test_params)
                if not resp or not resp.text:
                    continue

                for sig in LFI_SIGNATURES:
                    if sig in resp.text and sig not in base_text:
                        findings.append(
                            self._make_finding(
                                title=f"Local File Inclusion / Path Traversal in '{param}'",
                                severity="Critical",
                                confidence="Certain",
                                endpoint=target.endpoint,
                                method="GET",
                                parameter=param,
                                payload=payload,
                                evidence=f"Matched sensitive OS file signature '{sig}' in response body.",
                                remediation="Never pass user input directly to filesystem APIs. Use an explicit allowlist of file IDs and canonicalize paths.",
                            )
                        )
                        return findings

        return findings
