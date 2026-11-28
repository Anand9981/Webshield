"""
WebShield — Abstract Check Interface
"""
from abc import ABC, abstractmethod
from typing import List, Optional
from backend.core.models import ScanTarget, Finding
from backend.core.http_client import HttpClient


class BaseCheck(ABC):
    """All checks implement this interface."""

    category: str = "Unknown"

    @abstractmethod
    def run(self, target: ScanTarget, client: HttpClient,
            baseline: Optional[str] = None) -> List[Finding]:
        """Execute check, return findings."""
        pass

    def _make_finding(self, title: str, severity: str, confidence: str,
                      endpoint: str, method: str, parameter: str,
                      payload: str, evidence: str, remediation: str) -> Finding:
        return Finding(
            finding_id="",
            title=title,
            category=self.category,
            severity=severity,
            confidence=confidence,
            endpoint=endpoint,
            method=method,
            parameter=parameter,
            payload=payload,
            evidence=evidence,
            remediation=remediation,
        )
