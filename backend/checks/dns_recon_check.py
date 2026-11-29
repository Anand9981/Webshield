"""
WebShield — DNS & security.txt Reconnaissance Analyzer
Checks /.well-known/security.txt (RFC 9116) and resolves target DNS records.
"""
import socket
from typing import List, Optional
from urllib.parse import urlparse

from backend.checks.base_check import BaseCheck
from backend.core.http_client import HttpClient
from backend.core.models import ScanTarget, Finding


class DNSReconCheck(BaseCheck):
    category = "DNSRecon"

    def run(
        self,
        target: ScanTarget,
        client: HttpClient,
        baseline: Optional[str] = None,
    ) -> List[Finding]:
        findings: List[Finding] = []
        target_url = target.endpoint
        parsed = urlparse(target_url)
        base_root = f"{parsed.scheme}://{parsed.netloc}"
        host = parsed.hostname or ""

        # 1. Check RFC 9116 security.txt
        sec_found = False
        for path in ("/.well-known/security.txt", "/security.txt"):
            resp = client.get(f"{base_root}{path}")
            if resp and resp.status_code == 200 and ("contact:" in resp.text.lower() or "expires:" in resp.text.lower()):
                sec_found = True
                break

        if not sec_found:
            findings.append(
                self._make_finding(
                    title="Missing security.txt Disclosure Policy (RFC 9116)",
                    severity="Info",
                    confidence="Certain",
                    endpoint=f"{base_root}/.well-known/security.txt",
                    method="GET",
                    parameter="N/A",
                    payload="/.well-known/security.txt",
                    evidence="Neither /.well-known/security.txt nor /security.txt returned a valid disclosure file.",
                    remediation="Publish a security.txt file at /.well-known/security.txt with Contact and Expires directives.",
                )
            )

        # 2. Resolve DNS A/AAAA records
        if host:
            try:
                infos = socket.getaddrinfo(host, None)
                ips = sorted({info[4][0] for info in infos})
                if ips:
                    findings.append(
                        self._make_finding(
                            title=f"DNS Resolution Profile ({len(ips)} IP address(es))",
                            severity="Info",
                            confidence="Certain",
                            endpoint=target_url,
                            method="DNS",
                            parameter="hostname",
                            payload=host,
                            evidence=f"Resolved {host} -> {', '.join(ips[:5])}",
                            remediation="Ensure unused DNS records are pruned and origin IPs are shielded behind a WAF/CDN if applicable.",
                        )
                    )
            except socket.gaierror:
                pass

        return findings
