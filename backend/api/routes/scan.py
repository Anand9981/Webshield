"""
WebShield API — Scan, History & Diff Routes
"""
import asyncio
import logging
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, Response

from backend.config.settings import CATEGORIES
from backend.core.models import ScanConfig, ScanResult, Finding
from backend.core.validator import validate_url, parse_params, enforce_safety, is_target_allowed, ValidationError
from backend.core.engine import run_scan
from backend.core.database import (
    save_scan,
    create_pending_scan,
    list_scans,
    get_scan,
    get_findings,
    delete_scan,
    create_audit_log,
)
from backend.worker import run_scan_worker
from backend.core.limiter import limiter
from backend.core.security import get_current_user, require_role
from backend.api.ws import broadcast_progress
from backend.api.schemas import (
    ScanRequest,
    ScanResponse,
    ScanSummary,
    FindingSchema,
    DiffResponse,
)

logger = logging.getLogger("webshield.api.scan")
router = APIRouter(prefix="/api", tags=["Scans"])


def compute_posture(counts: Dict[str, int]) -> Dict[str, Any]:
    """Compute 0-100 posture score and A-F letter grade from severity counts."""
    penalty = (
        counts.get("Critical", 0) * 20
        + counts.get("High", 0) * 12
        + counts.get("Medium", 0) * 5
        + counts.get("Low", 0) * 2
    )
    score = max(0, min(100, 100 - penalty))
    if score >= 90:
        grade, label = "A", "Hardened"
    elif score >= 75:
        grade, label = "B", "Moderate Risk"
    elif score >= 55:
        grade, label = "C", "Needs Hardening"
    elif score >= 35:
        grade, label = "D", "Elevated Risk"
    else:
        grade, label = "F", "Critical Exposure"
    return {"score": score, "grade": grade, "grade_label": label}


def hydrate_scan_result(scan_id: int) -> Optional[ScanResult]:
    """Reconstruct ScanResult from SQLite metadata + findings rows."""
    try:
        meta = get_scan(scan_id)
        if not meta:
            return None
        rows = get_findings(scan_id)
    except Exception as exc:
        logger.exception("Database read error for scan %s", scan_id)
        raise HTTPException(status_code=500, detail=f"Database error: {exc}")

    findings = [
        Finding(
            finding_id=r.get("finding_id") or "",
            title=r.get("title") or "",
            category=r.get("category") or "",
            severity=r.get("severity") or "Info",
            confidence=r.get("confidence") or "Medium",
            endpoint=r.get("endpoint") or "",
            method="GET",
            parameter=r.get("parameter") or "N/A",
            payload=r.get("payload") or "N/A",
            evidence=r.get("evidence") or "",
            remediation=r.get("remediation") or "",
        )
        for r in rows
    ]
    res_obj = ScanResult(
        config=ScanConfig(url=meta.get("target_url", "http://127.0.0.1:5000")),
        findings=findings,
        started_at=meta.get("started_at") or "",
        duration=float(meta.get("duration_seconds") or 0.0),
        total_requests=len(findings) * 2 if findings else 0,
        scan_id=meta.get("id"),
    )
    res_obj.status = meta.get("status") or "completed"
    return res_obj


def _to_scan_response(res: ScanResult, status: str = "completed") -> ScanResponse:
    counts = res.count_by_severity()
    posture = compute_posture(counts)
    return ScanResponse(
        scan_id=res.scan_id,
        target_url=res.target_url,
        started_at=res.started_at,
        duration=res.duration,
        total_requests=res.total_requests,
        total_findings=len(res.findings),
        counts=counts,
        score=posture["score"],
        grade=posture["grade"],
        grade_label=posture["grade_label"],
        status=status,
        findings=[FindingSchema(**f.to_dict()) for f in res.findings],
    )


def _finding_key(f: Finding):
    return (f.category, f.endpoint, f.parameter or "", f.title)


@router.get("/allowed-targets")
def list_allowed_targets(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Return configured ALLOWED_TARGETS hostnames for UI quick-pick."""
    import os
    raw = os.getenv("ALLOWED_TARGETS", "").strip()
    targets = [h.strip() for h in raw.split(",") if h.strip()] if raw else []
    return {"targets": targets}


@router.post("/scan", response_model=ScanResponse)
@limiter.limit("5/minute")
async def trigger_scan(
    req: ScanRequest,
    request: Request,
    response: Response,
    background_tasks: BackgroundTasks,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Validate target URL, queue scan in background (202 Accepted) or run sync if async_mode=False."""
    try:
        clean_url = validate_url(req.url)
        enforce_safety(clean_url, allow_remote=req.allow_remote)
        parsed_params = parse_params(req.params)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    if not is_target_allowed(clean_url):
        raise HTTPException(
            status_code=403,
            detail="Target URL is not in ALLOWED_TARGETS or is blocked in Cloud Mode.",
        )

    checks = [c for c in req.checks_enabled if c in CATEGORIES]
    if not checks:
        raise HTTPException(status_code=400, detail="At least one valid check module must be enabled.")

    cfg = ScanConfig(
        url=clean_url,
        params=parsed_params,
        cookie=req.cookie.strip() if req.cookie and req.cookie.strip() else None,
        delay=req.delay,
        timeout=req.timeout,
        insecure=req.insecure,
        crawl=req.crawl,
        checks_enabled=checks,
    )

    channel_id = req.job_id if req.job_id is not None else 0

    if req.async_mode:
        started_at = datetime.now(timezone.utc).isoformat()
        scan_id = create_pending_scan(clean_url, started_at)
        background_tasks.add_task(
            create_audit_log,
            user_id=current_user["id"],
            user_email=current_user["email"],
            action="SCAN_QUEUED",
            target_url=clean_url,
            ip_address=request.client.host if request.client else None,
        )
        background_tasks.add_task(run_scan_worker, scan_id, cfg, channel_id)
        response.status_code = 202
        return ScanResponse(
            scan_id=scan_id,
            target_url=clean_url,
            started_at=started_at,
            status="queued",
        )

    loop = asyncio.get_running_loop()

    def _cb(module: str, pct: int, message: str):
        event_type = "saving" if module == "done" else "check_started"
        safe_pct = 98 if module == "done" else pct
        payload = {
            "event": event_type,
            "module": module,
            "check": module,
            "progress": safe_pct,
            "pct": safe_pct,
            "message": "Saving scan results..." if module == "done" else message,
        }
        asyncio.run_coroutine_threadsafe(broadcast_progress(channel_id, payload), loop)

    result = await loop.run_in_executor(None, run_scan, cfg, _cb)

    try:
        save_scan(result)
        create_audit_log(
            user_id=current_user["id"],
            user_email=current_user["email"],
            action="SCAN_TRIGGERED",
            target_url=clean_url,
            ip_address=request.client.host if request.client else None,
        )
    except Exception as exc:
        logger.exception("Failed to persist scan result")
        raise HTTPException(status_code=500, detail=f"Database error: {exc}")

    await broadcast_progress(channel_id, {
        "event": "scan_completed",
        "scan_id": result.scan_id,
        "total_findings": len(result.findings),
        "duration": result.duration,
        "progress": 100,
    })

    return _to_scan_response(result, "completed")


@router.get("/scans", response_model=List[ScanSummary])
def get_scans(current_user: Dict[str, Any] = Depends(get_current_user)):
    """List all saved scans (newest first)."""
    try:
        rows = list_scans()
    except Exception as exc:
        logger.exception("Failed to list scans")
        raise HTTPException(status_code=500, detail=f"Database error: {exc}")

    summaries: List[ScanSummary] = []
    for row in rows:
        approx_counts = {
            "Critical": 0,
            "High": row.get("high_count", 0),
            "Medium": row.get("medium_count", 0),
            "Low": row.get("low_info_count", 0),
            "Info": 0,
        }
        posture = compute_posture(approx_counts)
        summaries.append(ScanSummary(
            id=row["id"],
            target_url=row["target_url"],
            started_at=row.get("started_at"),
            duration_seconds=float(row.get("duration_seconds") or 0.0),
            total_findings=int(row.get("total_findings") or 0),
            high_count=int(row.get("high_count") or 0),
            medium_count=int(row.get("medium_count") or 0),
            low_info_count=int(row.get("low_info_count") or 0),
            score=posture["score"],
            grade=posture["grade"],
        ))
    return summaries


@router.get("/scans/compare", response_model=DiffResponse)
def compare_scans(
    a: int = Query(..., description="Baseline (Before) scan ID"),
    b: int = Query(..., description="Target (After) scan ID"),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Compare two scans and return resolved, persistent, and regression findings."""
    res_a = hydrate_scan_result(a)
    res_b = hydrate_scan_result(b)
    if res_a is None or res_b is None:
        raise HTTPException(status_code=404, detail="One or both scan IDs were not found.")

    posture_a = compute_posture(res_a.count_by_severity())
    posture_b = compute_posture(res_b.count_by_severity())

    map_a = {_finding_key(f): f for f in res_a.findings}
    map_b = {_finding_key(f): f for f in res_b.findings}

    keys_a = set(map_a.keys())
    keys_b = set(map_b.keys())

    resolved = [map_a[k].to_dict() for k in sorted(keys_a - keys_b, key=lambda x: x[3])]
    persistent = [map_b[k].to_dict() for k in sorted(keys_a & keys_b, key=lambda x: x[3])]
    regressions = [map_b[k].to_dict() for k in sorted(keys_b - keys_a, key=lambda x: x[3])]

    return DiffResponse(
        baseline={
            "scan_id": a,
            "target_url": res_a.target_url,
            "started_at": res_a.started_at,
            "total_findings": len(res_a.findings),
            **posture_a,
        },
        target={
            "scan_id": b,
            "target_url": res_b.target_url,
            "started_at": res_b.started_at,
            "total_findings": len(res_b.findings),
            **posture_b,
        },
        delta_score=posture_b["score"] - posture_a["score"],
        counts={
            "resolved": len(resolved),
            "persistent": len(persistent),
            "regressions": len(regressions),
        },
        resolved=resolved,
        persistent=persistent,
        regressions=regressions,
    )


@router.get("/scans/{scan_id}", response_model=ScanResponse)
def get_scan_detail(
    scan_id: int,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Fetch full scan metadata and all findings for a given scan_id."""
    res = hydrate_scan_result(scan_id)
    if res is None:
        raise HTTPException(status_code=404, detail=f"Scan #{scan_id} not found.")
    return _to_scan_response(res, getattr(res, "status", "completed"))


@router.delete("/scans/{scan_id}")
def remove_scan(
    scan_id: int,
    request: Request,
    background_tasks: BackgroundTasks,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Delete a scan and its associated findings (audited)."""
    try:
        from backend.core.database import _LIST_SCANS_CACHE, _SCAN_META_CACHE
        target_label = f"scan#{scan_id}"
        cached_meta = _SCAN_META_CACHE.get(scan_id)
        if cached_meta:
            target_label = cached_meta[1].get("target_url") or target_label
        elif _LIST_SCANS_CACHE:
            for item in _LIST_SCANS_CACHE[1]:
                if item.get("id") == scan_id:
                    target_label = item.get("target_url") or target_label
                    break
        deleted = delete_scan(scan_id)
        if deleted:
            background_tasks.add_task(
                create_audit_log,
                user_id=current_user["id"],
                user_email=current_user["email"],
                action="SCAN_DELETED",
                target_url=target_label,
                ip_address=request.client.host if request.client else None,
            )
    except Exception as exc:
        logger.exception("Failed to delete scan %s", scan_id)
        raise HTTPException(status_code=500, detail=f"Database error: {exc}")

    if not deleted:
        raise HTTPException(status_code=404, detail=f"Scan #{scan_id} not found.")
    return {"deleted": True, "scan_id": scan_id}
