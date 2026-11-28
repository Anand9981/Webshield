"""
WebShield — Input Validation & Safety Guards
"""
from urllib.parse import urlparse
from typing import Dict
from backend.config.settings import LOCALHOST_PATTERNS


class ValidationError(Exception):
    """Raised on invalid input."""
    pass


def validate_url(url: str) -> str:
    """Validate & normalize URL."""
    url = url.strip()
    if not url:
        raise ValidationError("URL cannot be empty")

    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        raise ValidationError(f"Invalid URL (missing scheme or host): {url}")

    if parsed.scheme not in ("http", "https"):
        raise ValidationError(f"Unsupported scheme: {parsed.scheme}")

    return url.rstrip("/")


def is_localhost(url: str) -> bool:
    """Check if URL points to localhost."""
    parsed = urlparse(url)
    host = parsed.hostname or ""
    return any(p in host for p in LOCALHOST_PATTERNS)


def parse_params(param_str: str) -> Dict[str, str]:
    """Parse 'q=test,id=1' → {'q': 'test', 'id': '1'}."""
    if not param_str or not param_str.strip():
        return {}

    result = {}
    for pair in param_str.split(","):
        pair = pair.strip()
        if not pair:
            continue
        if "=" in pair:
            k, v = pair.split("=", 1)
            result[k.strip()] = v.strip()
        else:
            result[pair] = ""
    return result


def enforce_safety(url: str, allow_remote: bool = False) -> None:
    """Refuse non-localhost unless explicitly allowed."""
    if not allow_remote and not is_localhost(url):
        raise ValidationError(
            f"Refusing to scan non-localhost URL: {url}\n"
            f"Only localhost/authorized targets allowed."
        )
