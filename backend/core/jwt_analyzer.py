"""
WebShield — JWT Security Inspector
Analyzes JSON Web Tokens for dangerous configurations (alg: none, missing exp, sensitive claims, weak algs).
"""
import re
import json
import base64
import time
from typing import List, Dict, Optional, Tuple, Any
from backend.core.models import Finding

JWT_REGEX = re.compile(
    r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*\b"
)

SENSITIVE_KEYWORD_PATTERNS = [
    re.compile(r"password", re.IGNORECASE),
    re.compile(r"secret", re.IGNORECASE),
    re.compile(r"api[_-]?key", re.IGNORECASE),
    re.compile(r"private[_-]?key", re.IGNORECASE),
    re.compile(r"ssn|credit_card", re.IGNORECASE),
    re.compile(r"access[_-]?token", re.IGNORECASE),
]


def find_jwts(source: Any) -> List[str]:
    """
    Scan string, dict, or requests.Response object for JWT tokens.
    """
    tokens: List[str] = []
    if source is None:
        return tokens

    text_to_scan = ""
    if isinstance(source, str):
        text_to_scan = source
    elif hasattr(source, "headers") and hasattr(source, "text"):
        # requests.Response
        headers_str = " ".join([f"{k}: {v}" for k, v in source.headers.items()])
        cookies_str = " ".join([f"{k}={v}" for k, v in getattr(source, "cookies", {}).items()])
        text_to_scan = f"{headers_str}\n{cookies_str}\n{source.text}"
    elif isinstance(source, dict):
        text_to_scan = json.dumps(source)

    for match in JWT_REGEX.findall(text_to_scan):
        clean_token = match.strip().rstrip(".")
        if clean_token not in tokens:
            tokens.append(clean_token)

    return tokens


def _b64_url_decode(segment: str) -> Optional[Dict[str, Any]]:
    """Base64 URL decode a JWT segment into a JSON dict."""
    try:
        rem = len(segment) % 4
        if rem > 0:
            segment += "=" * (4 - rem)
        decoded_bytes = base64.urlsafe_b64decode(segment)
        return json.loads(decoded_bytes.decode("utf-8", errors="ignore"))
    except Exception:
        return None


def decode_jwt(token: str) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """
    Split and decode JWT into (header_dict, payload_dict).
    """
    parts = token.strip().split(".")
    if len(parts) < 2:
        return None, None

    header = _b64_url_decode(parts[0])
    payload = _b64_url_decode(parts[1])
    return header, payload


def analyze_jwt(header: Optional[Dict[str, Any]],
                payload: Optional[Dict[str, Any]],
                endpoint: str = "/",
                token_sample: str = "") -> List[Finding]:
    """
    Audit decoded JWT header and payload claims against security best practices.
    """
    findings: List[Finding] = []
    if not header or not payload:
        return findings

    sample = token_sample[:30] + "..." if token_sample else "JWT"

    # 1. alg: none or missing
    alg = str(header.get("alg", "")).lower()
    if alg in ("none", ""):
        findings.append(Finding(
            finding_id="",
            title="JWT Unsigned Token Vulnerability (alg: none)",
            category="JWT",
            severity="Critical",
            confidence="High",
            endpoint=endpoint,
            method="GET",
            parameter="Authorization / Cookie",
            payload=sample,
            evidence=f"JWT header specifies '{header.get('alg')}' algorithm, permitting signature bypass.",
            remediation="Reject tokens with 'alg: none' and enforce strong cryptographic signature verification (e.g. RS256/ES256).",
        ))

    # 2. alg: HS256 (symmetric key vs asymmetric)
    if alg == "hs256":
        findings.append(Finding(
            finding_id="",
            title="JWT Uses Symmetric HS256 Algorithm",
            category="JWT",
            severity="Medium",
            confidence="Medium",
            endpoint=endpoint,
            method="GET",
            parameter="Authorization / Cookie",
            payload=sample,
            evidence="JWT header uses HMAC-SHA256 (HS256). Secret sharing across microservices exposes signing keys.",
            remediation="Migrate to asymmetric cryptography (e.g., RS256, Ed25519) where only the issuer holds private signing keys.",
        ))

    # 3. Missing exp claim
    now = int(time.time())
    if "exp" not in payload:
        findings.append(Finding(
            finding_id="",
            title="JWT Missing Expiration Claim ('exp')",
            category="JWT",
            severity="Medium",
            confidence="High",
            endpoint=endpoint,
            method="GET",
            parameter="Authorization / Cookie",
            payload=sample,
            evidence="JWT payload does not include an 'exp' claim, creating permanent tokens that cannot expire.",
            remediation="Set a strict expiration time ('exp') on all issued JWT tokens (e.g., 15-60 minutes).",
        ))
    else:
        # 4. exp > 1 year in future
        exp_val = payload.get("exp")
        try:
            exp_int = int(exp_val)
            one_year_seconds = 365 * 24 * 3600
            if (exp_int - now) > one_year_seconds:
                findings.append(Finding(
                    finding_id="",
                    title="JWT Excessive Expiration Lifetime (> 1 Year)",
                    category="JWT",
                    severity="Low",
                    confidence="Medium",
                    endpoint=endpoint,
                    method="GET",
                    parameter="Authorization / Cookie",
                    payload=sample,
                    evidence=f"JWT expiration is set {int((exp_int - now)/86400)} days into the future.",
                    remediation="Reduce token lifetime to short windows (e.g. 15-60 minutes) combined with refresh tokens.",
                ))
        except (ValueError, TypeError):
            pass

    # 5. Sensitive data in payload
    sensitive_keys_found = []
    payload_str = json.dumps(payload)
    for pat in SENSITIVE_KEYWORD_PATTERNS:
        match = pat.search(payload_str)
        if match:
            sensitive_keys_found.append(match.group(0))

    if sensitive_keys_found:
        findings.append(Finding(
            finding_id="",
            title="JWT Payload Contains Sensitive Information",
            category="JWT",
            severity="High",
            confidence="High",
            endpoint=endpoint,
            method="GET",
            parameter="Authorization / Cookie",
            payload=sample,
            evidence=f"JWT claims include sensitive fields: {', '.join(set(sensitive_keys_found))}.",
            remediation="Never store sensitive or confidential data (passwords, secrets, keys) in unencrypted JWT payloads.",
        ))

    return findings
