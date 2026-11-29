"""
WebShield API — Pydantic Request & Response Schemas
"""
from typing import List, Dict, Optional, Any
from pydantic import BaseModel, Field

from backend.config.settings import CATEGORIES


class AuthProfileSchema(BaseModel):
    login_url: str
    username_field: str = "username"
    password_field: str = "password"
    username: str
    password: str
    success_indicator: str = ""
    csrf_token_field: str = ""


class IDORProfileSchema(BaseModel):
    user_a: AuthProfileSchema
    user_b: AuthProfileSchema
    test_endpoints: List[str] = Field(default_factory=list)


class ScanRequest(BaseModel):
    url: str = Field(default="http://127.0.0.1:5000", description="Authorized target URL")
    params: str = Field(default="", description="Comma-separated query params, e.g. q=test,id=1")
    checks_enabled: List[str] = Field(default_factory=lambda: list(CATEGORIES))
    cookie: Optional[str] = None
    delay: float = Field(default=0.02, ge=0.0, le=5.0)
    timeout: float = Field(default=5.0, ge=1.0, le=30.0)
    crawl: bool = True
    insecure: bool = False
    allow_remote: bool = False
    auth_profile: Optional[AuthProfileSchema] = None
    idor_profile: Optional[IDORProfileSchema] = None
    openapi_path: Optional[str] = None
    job_id: Optional[int] = Field(default=None, description="Optional client channel ID for WebSocket progress")
    async_mode: bool = Field(default=True, description="Queue scan in background and return 202 Accepted")


class FindingSchema(BaseModel):
    finding_id: str
    title: str
    category: str
    severity: str
    confidence: str
    endpoint: str
    method: str = "GET"
    parameter: str = ""
    payload: str = ""
    evidence: str = ""
    remediation: str = ""


class ScanResponse(BaseModel):
    scan_id: Optional[int] = None
    target_url: str
    started_at: str = ""
    duration: float = 0.0
    total_requests: int = 0
    total_findings: int = 0
    counts: Dict[str, int] = Field(default_factory=dict)
    score: int = 100
    grade: str = "A"
    grade_label: str = "Hardened"
    status: str = "completed"
    findings: List[FindingSchema] = Field(default_factory=list)


class ScanSummary(BaseModel):
    id: int
    target_url: str
    started_at: Optional[str] = None
    duration_seconds: float = 0.0
    total_findings: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_info_count: int = 0
    score: int = 100
    grade: str = "A"


class DiffResponse(BaseModel):
    baseline: Dict[str, Any]
    target: Dict[str, Any]
    delta_score: int = 0
    counts: Dict[str, int]
    resolved: List[Dict[str, Any]] = Field(default_factory=list)
    persistent: List[Dict[str, Any]] = Field(default_factory=list)
    regressions: List[Dict[str, Any]] = Field(default_factory=list)


class FingerprintResponse(BaseModel):
    target_url: str
    server: Optional[Dict[str, Any]] = None
    language: Optional[Dict[str, Any]] = None
    framework: Optional[Dict[str, Any]] = None
    database: Optional[Dict[str, Any]] = None
    cdn: Optional[str] = None
    waf: Optional[str] = None


class SurfaceMapResponse(BaseModel):
    base_url: str
    total_routes: int = 0
    routes: List[Dict[str, Any]] = Field(default_factory=list)
    js_endpoints: List[str] = Field(default_factory=list)
    forms: List[Dict[str, Any]] = Field(default_factory=list)
