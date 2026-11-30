"""
WebShield — Endpoint Discovery
Parse HTML forms, inputs, and links into ScanTargets.
"""
from typing import List
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
from backend.core.models import ScanTarget
from backend.core.http_client import HttpClient


def _same_site(netloc_a: str, netloc_b: str) -> bool:
    a = netloc_a.lower().lstrip("www.")
    b = netloc_b.lower().lstrip("www.")
    return bool(a) and a == b


def discover_targets(base_url: str, client: HttpClient, initial_resp=None, max_targets: int = 25) -> List[ScanTarget]:
    """Discover forms, links, and inline API endpoints from base page (redirect-aware)."""
    targets: List[ScanTarget] = []

    resp = initial_resp if initial_resp is not None else client.get("/")
    if resp is None:
        return targets

    effective_base = getattr(resp, "url", None) or base_url
    content_type = resp.headers.get("Content-Type", "")
    if "html" not in content_type.lower():
        print(f"[i] Non-HTML response ({content_type}), skipping discovery")
        return targets

    try:
        soup = BeautifulSoup(resp.text, "html.parser")
    except Exception as e:
        print(f"[!] HTML parse error: {e}")
        return targets

    # ===== Parse forms =====
    for form in soup.find_all("form"):
        action = form.get("action", "")
        method = form.get("method", "GET").upper()
        action_url = urljoin(effective_base, action) if action else effective_base

        params = {}
        for input_tag in form.find_all(["input", "textarea", "select"]):
            name = input_tag.get("name")
            if name:
                input_type = input_tag.get("type", "text").lower()
                if input_type in ("submit", "button", "reset", "hidden", "file"):
                    continue
                params[name] = ""

        if params:
            targets.append(ScanTarget(
                endpoint=action_url,
                method=method,
                params=params,
                source="form"
            ))

    # ===== Parse links (same site, redirect-aware) =====
    base_parsed = urlparse(effective_base)
    seen_links = set()
    for anchor in soup.find_all("a", href=True):
        href = anchor["href"]
        if href.startswith(("#", "mailto:", "tel:", "javascript:")):
            continue
        full_url = urljoin(effective_base, href)
        parsed = urlparse(full_url)
        if _same_site(parsed.netloc, base_parsed.netloc) and full_url not in seen_links:
            seen_links.add(full_url)
            query_params = {}
            if parsed.query:
                for qp in parsed.query.split("&"):
                    if "=" in qp:
                        k, v = qp.split("=", 1)
                        query_params[k] = ""
            targets.append(ScanTarget(
                endpoint=f"{parsed.scheme}://{parsed.netloc}{parsed.path}",
                method="GET",
                params=query_params,
                source="link"
            ))

    # ===== Dedupe =====
    seen = set()
    unique = []
    for t in targets:
        key = (t.endpoint, t.method, tuple(sorted(t.params.keys())))
        if key not in seen:
            seen.add(key)
            unique.append(t)

    unique = unique[:max_targets]
    print(f"[i] Discovered {len(unique)} target(s) — "
          f"{sum(1 for t in unique if t.source == 'form')} forms, "
          f"{sum(1 for t in unique if t.source == 'link')} links")
    return unique
