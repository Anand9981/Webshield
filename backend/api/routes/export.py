"""
WebShield API — Report Export Routes (JSON, HTML, CSV)
"""
import os
import logging
from typing import Any, Dict
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse

from backend.api.routes.scan import hydrate_scan_result
from backend.core.security import get_current_user
from backend.reporting.json_reporter import save_json
from backend.reporting.html_reporter import save_html
from backend.reporting.csv_reporter import save_csv
from backend.reporting.pdf_reporter import save_pdf

logger = logging.getLogger("webshield.api.export")
router = APIRouter(prefix="/api", tags=["Exports"])


def _export_or_404(scan_id: int, exporter, media_type: str) -> FileResponse:
    res = hydrate_scan_result(scan_id)
    if res is None:
        raise HTTPException(status_code=404, detail=f"Scan #{scan_id} not found.")
    try:
        path = exporter(res, prefix=f"webshield_scan_{scan_id}")
    except Exception as exc:
        logger.exception("Failed to export report for scan %s", scan_id)
        raise HTTPException(status_code=500, detail=f"Export error: {exc}")
    return FileResponse(path=path, media_type=media_type, filename=os.path.basename(path))


@router.get("/scans/{scan_id}/export/json")
def export_json(scan_id: int, current_user: Dict[str, Any] = Depends(get_current_user)):
    """Generate and download a JSON report for a scan."""
    return _export_or_404(scan_id, save_json, "application/json")


@router.get("/scans/{scan_id}/export/html")
def export_html(scan_id: int, current_user: Dict[str, Any] = Depends(get_current_user)):
    """Generate and download a standalone HTML report for a scan."""
    return _export_or_404(scan_id, save_html, "text/html")


@router.get("/scans/{scan_id}/export/csv")
def export_csv(scan_id: int, current_user: Dict[str, Any] = Depends(get_current_user)):
    """Generate and download a CSV report for a scan."""
    return _export_or_404(scan_id, save_csv, "text/csv")


@router.get("/scans/{scan_id}/export/pdf")
def export_pdf(scan_id: int, current_user: Dict[str, Any] = Depends(get_current_user)):
    """Generate and download an executive PDF report for a scan."""
    return _export_or_404(scan_id, save_pdf, "application/pdf")
