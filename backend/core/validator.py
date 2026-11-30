"""
WebShield — Input Validation & SSRF Safety Guards
"""
import ipaddress
import os
import socket
from urllib.parse import urlparse
from typing import Dict
from backend.config.settings import LOCALHOST_PATTERNS


class ValidationError(Exception):
    """Raised on invalid input or blocked SSRF target."""
    pass


BLOCKED_METADATA_HOSTS = {
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
    "100.100.100.200",
}


def is_cloud_environment() -> bool:
    """Detect whether WebShield is running in a cloud deployment (Render / Railway)."""
    return bool(
        os.environ.get("RENDER")
        or os.environ.get("RAILWAY_ENVIRONMENT")
        or os.environ.get("WEBSHIELD_CLOUD_MODE") == "1"
    )


def validate_url(url: str) -> str:
    """Validate & normalize URL (auto-prepends https:// for bare domains, http:// for localhost)."""
    url = url.strip()
    if not url:
        raise ValidationError("URL cannot be empty")

    if "://" not in url:
        lower = url.lower()
        if lower.startswith(("localhost", "127.0.0.1", "0.0.0.0", "[::1]")):
            url = f"http://{url}"
        else:
            url = f"https://{url}"

    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        raise ValidationError(f"Invalid URL (missing scheme or host): {url}")

    if parsed.scheme not in ("http", "https"):
        raise ValidationError(f"Unsupported scheme: {parsed.scheme}")

    return url.rstrip("/")


def is_localhost(url: str) -> bool:
    """Check if URL points to localhost."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    return any(p in host for p in LOCALHOST_PATTERNS)


def _check_ssrf_ip(ip_str: str, cloud_mode: bool) -> None:
    """Block cloud metadata, link-local, RFC1918 private IPs, and loopback in cloud mode."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return

    if ip_obj.is_link_local or str(ip_obj) in BLOCKED_METADATA_HOSTS:
        raise ValidationError(f"SSRF protection: blocked link-local/metadata IP ({ip_str}).")

    if ip_obj.is_private and not ip_obj.is_loopback:
        raise ValidationError(f"SSRF protection: blocked internal/private network IP ({ip_str}).")

    if ip_obj.is_multicast or ip_obj.is_reserved:
        raise ValidationError(f"SSRF protection: blocked reserved IP ({ip_str}).")

    if cloud_mode and (ip_obj.is_loopback or ip_obj.is_unspecified):
        raise ValidationError(
            f"SSRF protection: localhost/loopback ({ip_str}) is blocked in cloud mode. Provide a public URL."
        )


def enforce_ssrf_protection(url: str) -> None:
    """Block internal IPs, cloud metadata endpoints, and localhost when deployed in cloud."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().strip()
    cloud_mode = is_cloud_environment()

    if host in BLOCKED_METADATA_HOSTS or host.endswith(".internal") or host.endswith(".local"):
        raise ValidationError(f"SSRF protection: blocked internal/metadata host '{host}'.")

    if cloud_mode and (host in ("localhost", "127.0.0.1", "::1", "0.0.0.0") or is_localhost(url)):
        raise ValidationError(
            "SSRF protection: localhost targets are blocked in cloud deployments. Enter a public URL."
        )

    # Check direct IP literal
    _check_ssrf_ip(host, cloud_mode)

    # Resolve hostname if not an IP literal (best-effort; ignore offline DNS errors)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None)
            for info in infos:
                resolved_ip = info[4][0]
                _check_ssrf_ip(resolved_ip, cloud_mode)
        except socket.gaierror:
            pass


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


def is_target_allowed(target_url: str) -> bool:
    """Return False if target is outside ALLOWED_TARGETS or blocked in WEBSHIELD_CLOUD_MODE=1."""
    url = target_url.strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    allowed_raw = os.getenv("ALLOWED_TARGETS", "").strip()
    if allowed_raw:
        allowed_hosts = {h.strip().lower() for h in allowed_raw.split(",") if h.strip()}
        hostname = (urlparse(url).hostname or "").lower()
        if not hostname or hostname not in allowed_hosts:
            return False

    if not is_cloud_environment():
        return True
    try:
        enforce_ssrf_protection(url)
        return True
    except ValidationError:
        return False


def enforce_safety(url: str, allow_remote: bool = False) -> None:
    """Enforce SSRF protection and refuse non-localhost unless explicitly allowed."""
    enforce_ssrf_protection(url)
    if not allow_remote and not is_localhost(url):
        raise ValidationError(
            f"Refusing to scan non-localhost URL: {url}\n"
            f"Only localhost/authorized targets allowed."
        )
