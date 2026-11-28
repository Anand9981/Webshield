"""
WebShield — Attack Surface Mapper & JavaScript Endpoint Extractor
Maps web & API attack surfaces by compiling discovered routes, HTML forms, and client-side JS endpoints.
"""
import re
from typing import List, Dict, Any, Optional
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
from backend.core.models import ScanTarget
from backend.core.api_parser import parse_openapi

JS_ENDPOINT_REGEX = re.compile(
    r"""['"]((?:/api/|/v[0-9]+/|/rest/)[a-zA-Z0-9_\-\./]+)['"]""",
    re.IGNORECASE
)


def extract_js_endpoints(html_content: str, base_url: str, client) -> List[str]:
    """
    Extracts API endpoints from inline script tags and linked .js script assets.
    """
    endpoints: List[str] = []
    if not html_content:
        return endpoints

    soup = BeautifulSoup(html_content, "html.parser")

    # 1. Inline scripts
    for script_tag in soup.find_all("script"):
        script_text = script_tag.string or script_tag.text or ""
        for match in JS_ENDPOINT_REGEX.findall(script_text):
            ep = match.strip()
            if ep not in endpoints:
                endpoints.append(ep)

    # 2. External script references (<script src="...">)
    base_domain = urlparse(base_url).netloc
    script_urls: List[str] = []
    for script_tag in soup.find_all("script", src=True):
        src = script_tag.get("src", "").strip()
        if not src:
            continue
        full_url = urljoin(base_url, src)
        parsed_src = urlparse(full_url)
        # Only inspect scripts from same origin / domain
        if parsed_src.netloc == base_domain and full_url not in script_urls:
            script_urls.append(full_url)

    # Fetch up to 5 external scripts to avoid latency
    for s_url in script_urls[:5]:
        try:
            r = client.get(s_url)
            if r and r.text:
                for match in JS_ENDPOINT_REGEX.findall(r.text):
                    ep = match.strip()
                    if ep not in endpoints:
                        endpoints.append(ep)
        except Exception:
            continue

    return sorted(endpoints)


def extract_forms(html_content: str, base_url: str) -> List[Dict[str, Any]]:
    """
    Parses all HTML <form> definitions and their input schemas.
    """
    forms: List[Dict[str, Any]] = []
    if not html_content:
        return forms

    soup = BeautifulSoup(html_content, "html.parser")
    for form in soup.find_all("form"):
        action = form.get("action", "") or "/"
        method = (form.get("method") or "GET").upper()
        full_action = urljoin(base_url, action)

        inputs = []
        for inp in form.find_all(["input", "textarea", "select"]):
            name = inp.get("name")
            if not name:
                continue
            inputs.append({
                "name": name,
                "type": inp.get("type", "text"),
                "value": inp.get("value", "")
            })

        forms.append({
            "action": full_action,
            "method": method,
            "inputs": inputs,
            "input_names": [i["name"] for i in inputs]
        })

    return forms


def build_surface_map(base_url: str,
                      client,
                      targets: Optional[List[ScanTarget]] = None,
                      openapi_spec: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Constructs an Attack Surface Map combining discovered targets, OpenAPI specs, HTML forms, and JS routes.
    """
    routes_map: Dict[str, Dict[str, Any]] = {}

    # 1. Fetch baseline HTML for forms & scripts
    resp = client.get("/")
    html_text = resp.text if resp else ""

    forms = extract_forms(html_text, base_url)
    js_endpoints = extract_js_endpoints(html_text, base_url, client)

    # 2. Add targets from crawler / engine
    if targets:
        for t in targets:
            ep = t.endpoint
            if ep not in routes_map:
                routes_map[ep] = {
                    "endpoint": ep,
                    "methods": set(),
                    "params": {},
                    "source": t.source
                }
            routes_map[ep]["methods"].add(t.method.upper())
            routes_map[ep]["params"].update(t.params)

    # 3. Add OpenAPI routes
    if openapi_spec:
        api_targets = parse_openapi(openapi_spec, base_url=base_url)
        for at in api_targets:
            ep = at.endpoint
            if ep not in routes_map:
                routes_map[ep] = {
                    "endpoint": ep,
                    "methods": set(),
                    "params": {},
                    "source": "openapi"
                }
            routes_map[ep]["methods"].add(at.method.upper())
            routes_map[ep]["params"].update(at.params)

    # 4. Integrate forms into routes
    for f in forms:
        ep = f["action"]
        if ep not in routes_map:
            routes_map[ep] = {
                "endpoint": ep,
                "methods": set(),
                "params": {},
                "source": "form"
            }
        routes_map[ep]["methods"].add(f["method"])
        for inp in f["inputs"]:
            routes_map[ep]["params"][inp["name"]] = inp.get("value", "test")

    # 5. Integrate JS endpoints
    for js_ep in js_endpoints:
        full_ep = urljoin(base_url, js_ep)
        if full_ep not in routes_map:
            routes_map[full_ep] = {
                "endpoint": full_ep,
                "methods": {"GET"},
                "params": {},
                "source": "javascript"
            }

    # Format routes list
    formatted_routes = []
    by_method: Dict[str, int] = {}

    for ep, rdata in sorted(routes_map.items()):
        methods_list = sorted(list(rdata["methods"]))
        for m in methods_list:
            by_method[m] = by_method.get(m, 0) + 1

        formatted_routes.append({
            "endpoint": ep,
            "methods": methods_list,
            "params": list(rdata["params"].keys()),
            "source": rdata["source"]
        })

    return {
        "base_url": base_url,
        "total_routes": len(formatted_routes),
        "total_forms": len(forms),
        "total_js_endpoints": len(js_endpoints),
        "methods_distribution": by_method,
        "routes": formatted_routes,
        "forms": forms,
        "js_endpoints": js_endpoints,
    }
