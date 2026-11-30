"""
WebShield — SSL/TLS Certificate & Weak Protocol Analyzer
Checks HTTPS certificate expiration, self-signed certs, and legacy TLS 1.0/1.1 support.
"""
import socket
import ssl
from datetime import datetime, timezone
from typing import List, Optional
from urllib.parse import urlparse

from backend.checks.base_check import BaseCheck
from backend.core.http_client import HttpClient
from backend.core.models import ScanTarget, Finding


class SSLTLSCheck(BaseCheck):
    category = "SSL_TLS"

    def run(
        self,
        target: ScanTarget,
        client: HttpClient,
        baseline: Optional[str] = None,
    ) -> List[Finding]:
        findings: List[Finding] = []
        target_url = target.endpoint
        parsed = urlparse(target_url)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        if parsed.scheme != "https":
            findings.append(
                self._make_finding(
                    title="Unencrypted HTTP Transport (TLS Not Enabled)",
                    severity="Medium",
                    confidence="Certain",
                    endpoint=target_url,
                    method="GET",
                    parameter="scheme",
                    payload="http://",
                    evidence=f"Target URL uses plain HTTP on port {port} without TLS encryption.",
                    remediation="Serve the application over HTTPS with a valid TLS 1.2/1.3 certificate and redirect HTTP to HTTPS.",
                )
            )
            return findings

        # Inspect certificate on HTTPS
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=4.0) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    not_after_str = cert.get("notAfter")
                    if not_after_str:
                        exp = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        days_left = (exp - datetime.now(timezone.utc)).days
                        if days_left < 0:
                            findings.append(
                                self._make_finding(
                                    title="Expired SSL/TLS Certificate",
                                    severity="Critical",
                                    confidence="Certain",
                                    endpoint=target_url,
                                    method="TLS",
                                    parameter="certificate",
                                    payload="TLS Handshake",
                                    evidence=f"Certificate expired on {not_after_str}.",
                                    remediation="Renew the TLS certificate immediately using Let's Encrypt or your CA.",
                                )
                            )
                        elif days_left <= 14:
                            findings.append(
                                self._make_finding(
                                    title="SSL/TLS Certificate Expiring Soon",
                                    severity="Medium",
                                    confidence="Certain",
                                    endpoint=target_url,
                                    method="TLS",
                                    parameter="certificate",
                                    payload="TLS Handshake",
                                    evidence=f"Certificate expires in {days_left} day(s) ({not_after_str}).",
                                    remediation="Automate certificate renewal before expiration.",
                                )
                            )
        except ssl.SSLCertVerificationError as exc:
            findings.append(
                self._make_finding(
                    title="Untrusted or Self-Signed SSL/TLS Certificate",
                    severity="High",
                    confidence="Firm",
                    endpoint=target.endpoint,
                    method="TLS",
                    parameter="certificate",
                    payload="TLS Handshake",
                    evidence=f"Certificate verification failed: {exc}",
                    remediation="Install a certificate signed by a trusted public Certificate Authority.",
                )
            )
        except Exception:
            pass

        # Probe legacy TLS 1.0 / 1.1 if supported by OpenSSL
        for proto_name, proto_attr in (("TLSv1.0", "PROTOCOL_TLSv1"), ("TLSv1.1", "PROTOCOL_TLSv1_1")):
            proto = getattr(ssl, proto_attr, None)
            if proto is None:
                continue
            try:
                weak_ctx = ssl.SSLContext(proto)
                weak_ctx.check_hostname = False
                weak_ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((host, port), timeout=3.0) as sock:
                    with weak_ctx.wrap_socket(sock, server_hostname=host):
                        findings.append(
                            self._make_finding(
                                title=f"Weak Legacy Protocol Supported ({proto_name})",
                                severity="High",
                                confidence="Certain",
                                endpoint=target.endpoint,
                                method="TLS",
                                parameter="protocol",
                                payload=proto_name,
                                evidence=f"Server accepted a handshake using deprecated {proto_name}.",
                                remediation="Disable TLS 1.0 and TLS 1.1; enforce TLS 1.2 and TLS 1.3 only.",
                            )
                        )
            except Exception:
                continue

        return findings
