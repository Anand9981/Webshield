"""
WebShield — Async Background Scan Worker
Executes queued scans in a threadpool, updates DB, and broadcasts WebSocket completion.
"""
import asyncio
import logging

from backend.core.models import ScanConfig
from backend.core.engine import run_scan
from backend.core.database import set_scan_status, update_scan_result
from backend.api.ws import broadcast_progress

logger = logging.getLogger("webshield.worker")


async def run_scan_worker(scan_id: int, cfg: ScanConfig, channel_id: int = 0) -> None:
    """Background worker task that executes a queued scan and updates DB + WebSocket."""
    loop = asyncio.get_running_loop()
    set_scan_status(scan_id, "running")

    def _cb(module: str, pct: int, message: str):
        event_type = "saving" if module == "done" else "check_started"
        safe_pct = 98 if module == "done" else pct
        payload = {
            "event": event_type,
            "scan_id": scan_id,
            "module": module,
            "check": module,
            "progress": safe_pct,
            "pct": safe_pct,
            "message": "Saving scan results..." if module == "done" else message,
        }
        asyncio.run_coroutine_threadsafe(broadcast_progress(scan_id, payload), loop)
        if channel_id != scan_id:
            asyncio.run_coroutine_threadsafe(broadcast_progress(channel_id, payload), loop)

    try:
        result = await loop.run_in_executor(None, run_scan, cfg, _cb)
        update_scan_result(scan_id, result, status="completed")
        done_payload = {
            "event": "completed",
            "scan_id": scan_id,
            "total_findings": len(result.findings),
            "duration": result.duration,
            "progress": 100,
            "pct": 100,
        }
        await broadcast_progress(scan_id, done_payload)
        if channel_id != scan_id:
            await broadcast_progress(channel_id, done_payload)
    except Exception as exc:
        logger.exception("Background worker failed for scan #%s", scan_id)
        set_scan_status(scan_id, "failed")
        err_payload = {"event": "failed", "scan_id": scan_id, "message": str(exc)}
        await broadcast_progress(scan_id, err_payload)
        if channel_id != scan_id:
            await broadcast_progress(channel_id, err_payload)
