"""
WebShield — Data Models
All dataclasses used across the app.
"""
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any
from datetime import datetime


@dataclass
class ScanConfig:
    """Configuration for a scan run."""
    url: str
    params: Dict[str, str] = field(default_factory=dict)
    method: str = "GET"
    cookie: Optional[str] = None
    delay: float = 0.1
    timeout: float = 5.0
    insecure: bool = False
    crawl: bool = True
    checks_enabled: List[str] = field(default_factory=lambda: [
        "Headers", "Cookies", "XSS", "SQLi", "InfoDisclosure",
        "CSRF", "OpenRedirect", "CORS",
    ])
    auth_profile: Optional[Any] = None
    idor_profile: Optional[Any] = None
    openapi_path: Optional[str] = None
    api_auto_detect: bool = False
    jwt_scan: bool = True


@dataclass
class ScanTarget:
    """A single endpoint to test."""
    endpoint: str
    method: str = "GET"
    params: Dict[str, str] = field(default_factory=dict)
    source: str = "manual"


@dataclass
class Finding:
    """A single vulnerability finding."""
    finding_id: str
    title: str
    category: str
    severity: str
    confidence: str
    endpoint: str
    method: str
    parameter: str
    payload: str
    evidence: str
    remediation: str

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "confidence": self.confidence,
            "endpoint": self.endpoint,
            "method": self.method,
            "parameter": self.parameter,
            "payload": self.payload,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


@dataclass
class ScanResult:
    """Complete scan result."""
    config: ScanConfig
    findings: List[Finding] = field(default_factory=list)
    duration: float = 0.0
    started_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())
    total_requests: int = 0
    scan_id: Optional[int] = None
    fingerprint: Optional[Dict[str, Any]] = None
    surface_map: Optional[Dict[str, Any]] = None

    @property
    def target_url(self) -> str:
        return self.config.url if self.config else ""

    def count_by_severity(self) -> Dict[str, int]:
        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for f in self.findings:
            if f.severity in counts:
                counts[f.severity] += 1
        return counts

    def to_dict(self) -> dict:
        return {
            "scan_id": self.scan_id,
            "target_url": self.config.url,
            "started_at": self.started_at,
            "duration": self.duration,
            "total_requests": self.total_requests,
            "counts": self.count_by_severity(),
            "total_findings": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }
