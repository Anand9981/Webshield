"""
WebShield — Error-Based SQL Injection Check
Non-destructive probes + regex DB error matching.
"""
from typing import List, Optional
from backend.checks.base_check import BaseCheck
from backend.core.models import ScanTarget, Finding
from backend.core.http_client import HttpClient
from backend.config.payloads import SQLI_PROBES, SQLI_COMPILED


class SQLiCheck(BaseCheck):
    category = "SQLi"

    def run(self, target: ScanTarget, client: HttpClient,
            baseline: Optional[str] = None) -> List[Finding]:
        findings: List[Finding] = []
        if not target.params:
            return findings

        for param_name in target.params.keys():
            for probe in SQLI_PROBES:
                test_params = dict(target.params)
                test_params[param_name] = probe
                resp = client.get(target.endpoint, params=test_params)
                if resp is None:
                    continue

                body = resp.text
                matched = False

                # ===== Check DB error signatures =====
                for db, patterns in SQLI_COMPILED.items():
                    for regex in patterns:
                        match = regex.search(body)
                        if match:
                            idx = match.start()
                            snippet = body[max(0, idx - 50):idx + 150]
                            findings.append(self._make_finding(
                                title=f"Error-based SQL injection on '{param_name}' ({db})",
                                severity="High",
                                confidence="High",
                                endpoint=target.endpoint,
                                method=target.method,
                                parameter=param_name,
                                payload=probe,
                                evidence=f"Status {resp.status_code} — matched: {match.group()} — ...{snippet}...",
                                remediation="Use parameterized queries / prepared statements. Never concatenate user input into SQL.",
                            ))
                            matched = True
                            break
                    if matched:
                        break

                # ===== 500 without DB signature → Medium =====
                if not matched and resp.status_code == 500:
                    snippet = body[:200] if body else "(empty)"
                    findings.append(self._make_finding(
                        title=f"Unhandled server error on malformed input '{param_name}'",
                        severity="Medium",
                        confidence="Medium",
                        endpoint=target.endpoint,
                        method=target.method,
                        parameter=param_name,
                        payload=probe,
                        evidence=f"HTTP 500 — ...{snippet}...",
                        remediation="Validate input & handle exceptions gracefully. Return 400 for bad input.",
                    ))
                    break  # one 500 finding per param is enough

        return findings
