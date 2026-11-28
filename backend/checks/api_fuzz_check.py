"""
WebShield — API Parameter Fuzzing Analyzer
Injects structured SQLi and XSS payloads into OpenAPI query and JSON body parameters.
"""
from typing import List, Optional, Dict
from backend.checks.base_check import BaseCheck
from backend.core.models import ScanTarget, Finding
from backend.core.http_client import HttpClient
from backend.config.payloads import (
    SQLI_PROBES, SQLI_COMPILED, XSS_TAG_PROBE
)


class APIFuzzCheck(BaseCheck):
    """Fuzzes REST API parameters for injection flaws (SQLi & Reflected XSS)."""

    category = "API"

    def run(self, target: ScanTarget, client: HttpClient,
            baseline: Optional[str] = None,
            openapi_spec: Optional[Dict] = None) -> List[Finding]:
        findings: List[Finding] = []
        if not target.params:
            return findings

        method = target.method.upper()

        for param_name in target.params:
            # 1. SQL Injection Fuzzing
            for probe in SQLI_PROBES:
                test_params = dict(target.params)
                test_params[param_name] = probe

                if method == "POST":
                    resp = client.post(target.endpoint, json=test_params)
                elif method == "PUT":
                    resp = client._request("PUT", target.endpoint, json=test_params)
                else:
                    resp = client.get(target.endpoint, params=test_params)

                if resp is None or not resp.text:
                    continue

                for db_name, compiled_patterns in SQLI_COMPILED.items():
                    for pattern in compiled_patterns:
                        match = pattern.search(resp.text)
                        if match:
                            findings.append(self._make_finding(
                                title=f"API SQL Injection on parameter '{param_name}'",
                                severity="High",
                                confidence="High",
                                endpoint=target.endpoint,
                                method=method,
                                parameter=param_name,
                                payload=probe,
                                evidence=f"Database error signature ({db_name}): '{match.group(0)}'",
                                remediation="Use parameterized prepared statements or secure ORM bindings for API requests.",
                            ))
                            break
                    if any(f.parameter == param_name and f.title.startswith("API SQL") for f in findings):
                        break

            # 2. XSS Reflection Fuzzing
            test_params = dict(target.params)
            test_params[param_name] = XSS_TAG_PROBE
            if method in ("POST", "PUT"):
                resp = client.post(target.endpoint, json=test_params)
            else:
                resp = client.get(target.endpoint, params=test_params)

            if resp is not None and XSS_TAG_PROBE in resp.text:
                findings.append(self._make_finding(
                    title=f"API Unescaped Parameter Reflection on '{param_name}'",
                    severity="Medium",
                    confidence="High",
                    endpoint=target.endpoint,
                    method=method,
                    parameter=param_name,
                    payload=XSS_TAG_PROBE,
                    evidence=f"Payload reflected verbatim in API response: '{XSS_TAG_PROBE}'",
                    remediation="Sanitize and contextualize API response encoding to prevent client-side interpretation.",
                ))

        return findings
