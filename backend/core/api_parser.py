"""
WebShield — OpenAPI / Swagger Specification Parser
Discovers and extracts API endpoints, HTTP methods, and parameter schemas for targeted auditing.
"""
import json
import re
from typing import List, Dict, Optional, Any
from urllib.parse import urljoin
from backend.core.models import ScanTarget

OPENAPI_PROBE_PATHS = [
    "/openapi.json",
    "/swagger.json",
    "/api/openapi.json",
    "/api/v1/openapi.json",
    "/v2/api-docs",
    "/api/docs",
]


def detect_openapi(base_url: str, client) -> Optional[Dict[str, Any]]:
    """
    Probe common endpoints on target host to locate OpenAPI/Swagger specification.
    Returns parsed dictionary if found, else None.
    """
    for path in OPENAPI_PROBE_PATHS:
        url = urljoin(base_url, path)
        try:
            resp = client.get(url)
            if not resp or resp.status_code != 200:
                continue

            content_type = resp.headers.get("Content-Type", "").lower()
            if "json" in content_type or resp.text.strip().startswith("{"):
                data = json.loads(resp.text)
                if isinstance(data, dict) and ("openapi" in data or "swagger" in data or "paths" in data):
                    return data
        except Exception:
            continue
    return None


def parse_openapi(spec: Dict[str, Any], base_url: str = "") -> List[ScanTarget]:
    """
    Parse OpenAPI 3.x / Swagger 2.0 schema and extract actionable ScanTargets.
    """
    targets: List[ScanTarget] = []
    if not isinstance(spec, dict) or "paths" not in spec:
        return targets

    base_path = ""
    # Swagger 2.0 basePath
    if "basePath" in spec and isinstance(spec["basePath"], str):
        base_path = spec["basePath"].rstrip("/")

    # OpenAPI 3.x servers
    if "servers" in spec and isinstance(spec["servers"], list) and spec["servers"]:
        srv_url = spec["servers"][0].get("url", "")
        if srv_url and not srv_url.startswith(("http://", "https://")):
            base_path = srv_url.rstrip("/")

    for raw_path, path_item in spec["paths"].items():
        if not isinstance(path_item, dict):
            continue

        full_path = f"{base_path}/{raw_path.lstrip('/')}" if base_path else raw_path

        for method in ["get", "post", "put", "delete", "patch"]:
            operation = path_item.get(method)
            if not isinstance(operation, dict):
                continue

            params: Dict[str, str] = {}
            path_params: Dict[str, str] = {}

            # Parse parameters (path, query, body)
            all_params = list(path_item.get("parameters", [])) + list(operation.get("parameters", []))
            for p in all_params:
                if not isinstance(p, dict):
                    continue
                p_name = p.get("name", "")
                p_in = p.get("in", "")
                if not p_name:
                    continue

                example_val = "1" if "id" in p_name.lower() else "test"
                if p_in == "path":
                    path_params[p_name] = example_val
                elif p_in in ("query", "formData"):
                    params[p_name] = example_val

            # RequestBody (OpenAPI 3.x)
            req_body = operation.get("requestBody")
            if isinstance(req_body, dict):
                content = req_body.get("content", {})
                json_content = content.get("application/json", {})
                schema = json_content.get("schema", {})
                props = schema.get("properties", {})
                if isinstance(props, dict):
                    for prop_name in props:
                        params[prop_name] = "test"

            # Substitute path params {param} or :param
            resolved_path = full_path
            for p_name, p_val in path_params.items():
                resolved_path = resolved_path.replace(f"{{{p_name}}}", p_val)
                resolved_path = resolved_path.replace(f":{p_name}", p_val)

            # Clean unresolved {param} placeholders to safe defaults
            resolved_path = re.sub(r"\{[^\}]+\}", "1", resolved_path)

            endpoint = urljoin(base_url, resolved_path) if base_url else resolved_path

            targets.append(ScanTarget(
                endpoint=endpoint,
                method=method.upper(),
                params=params,
                source="openapi",
            ))

    return targets
