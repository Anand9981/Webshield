"""
WebShield — Reflected XSS Check
Two-step safe canary + unescaped tag reflection.
"""
from typing import List, Optional
from backend.checks.base_check import BaseCheck
from backend.core.models import ScanTarget, Finding
from backend.core.http_client import HttpClient
from backend.config.payloads import XSS_CANARY, XSS_TAG_PROBE, XSS_CONTEXT_CHARS


class XSSCheck(BaseCheck):
    category = "XSS"

    def run(self, target: ScanTarget, client: HttpClient,
            baseline: Optional[str] = None) -> List[Finding]:
        findings: List[Finding] = []
        if not target.params:
            return findings

        for param_name in target.params.keys():
            # ===== Probe 1: Canary reflection =====
            test_params = dict(target.params)
            test_params[param_name] = XSS_CANARY
            resp = client.get(target.endpoint, params=test_params)
            if resp is None:
                continue

            if XSS_CANARY not in resp.text:
                continue  # Not reflected, safe

            # ===== Probe 2: Tag reflection =====
            test_params[param_name] = XSS_TAG_PROBE
            resp2 = client.get(target.endpoint, params=test_params)
            if resp2 is None:
                continue

            if "<ws_test_tag>" in resp2.text:
                # Unescaped — XSS confirmed
                idx = resp2.text.find("<ws_test_tag>")
                start = max(0, idx - XSS_CONTEXT_CHARS // 2)
                end = min(len(resp2.text), idx + len("<ws_test_tag>") + XSS_CONTEXT_CHARS // 2)
                snippet = resp2.text[start:end]

                findings.append(self._make_finding(
                    title=f"Reflected XSS on parameter '{param_name}'",
                    severity="High",
                    confidence="High",
                    endpoint=target.endpoint,
                    method=target.method,
                    parameter=param_name,
                    payload=XSS_TAG_PROBE,
                    evidence=f"...{snippet}...",
                    remediation="Escape user input with html.escape() or enable framework auto-escaping.",
                ))
            # If canary reflected but tag escaped → safe (no finding)

        return findings
