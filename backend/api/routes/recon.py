"""
WebShield API — Reconnaissance & Attack Surface Mapping Routes
Provides tech stack fingerprinting and full surface mapping endpoints.
"""
from typing import Any, Dict
from fastapi import APIRouter, Depends, HTTPException, Query
from backend.core.validator import validate_url, enforce_safety, is_target_allowed, ValidationError
from backend.core.security import get_current_user
from backend.core.http_client import HttpClient
from backend.core.fingerprint import detect_tech_stack
from backend.core.surface_mapper import build_surface_map
from backend.core.api_parser import detect_openapi

router = APIRouter(prefix="/api", tags=["Recon"])


@router.get("/fingerprint")
def get_fingerprint(
    url: str = Query(..., description="Target URL to fingerprint"),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """
    Passively fingerprints the web server, framework, language, database hints, and CDN/WAF.
    """
    try:
        clean_url = validate_url(url)
        enforce_safety(clean_url, allow_remote=True)
    except ValidationError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if not is_target_allowed(clean_url):
        raise HTTPException(status_code=403, detail="Target URL is not in ALLOWED_TARGETS or is blocked in Cloud Mode.")

    client = HttpClient(base_url=clean_url, timeout=4.0)
    try:
        result = detect_tech_stack(clean_url, client)
        return {
            "target": clean_url,
            "fingerprint": result
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Fingerprinting failed: {e}")
    finally:
        client.close()


@router.get("/surface")
def get_surface_map(
    url: str = Query(..., description="Target URL to map attack surface"),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """
    Constructs an interactive attack surface map combining discovered routes, forms, and JS endpoints.
    """
    try:
        clean_url = validate_url(url)
        enforce_safety(clean_url, allow_remote=True)
    except ValidationError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if not is_target_allowed(clean_url):
        raise HTTPException(status_code=403, detail="Target URL is not in ALLOWED_TARGETS or is blocked in Cloud Mode.")

    client = HttpClient(base_url=clean_url, timeout=4.0)
    try:
        # Check for OpenAPI documentation on target
        spec = detect_openapi(clean_url, client)
        surface_map = build_surface_map(clean_url, client, openapi_spec=spec)
        return surface_map
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Surface mapping failed: {e}")
    finally:
        client.close()
