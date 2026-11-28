"""
WebShield API — WebSocket Live Progress Broadcaster
"""
from collections import defaultdict
from typing import Dict, List
from fastapi import APIRouter, WebSocket, WebSocketDisconnect

router = APIRouter(tags=["WebSocket"])

# Map scan_id -> list of active WebSocket connections
active_connections: Dict[int, List[WebSocket]] = defaultdict(list)


async def broadcast_progress(scan_id: int, event: dict) -> None:
    """Broadcast a JSON progress event to all WebSocket clients subscribed to scan_id (and channel 0)."""
    targets = set(active_connections.get(scan_id, []))
    if scan_id != 0:
        targets.update(active_connections.get(0, []))

    if not targets:
        return

    dead: List[WebSocket] = []
    for ws in list(targets):
        try:
            await ws.send_json(event)
        except Exception:
            dead.append(ws)

    if dead:
        for sid, conns in list(active_connections.items()):
            for ws in dead:
                if ws in conns:
                    conns.remove(ws)
            if not conns:
                active_connections.pop(sid, None)


@router.websocket("/ws/scan/{scan_id}")
async def scan_progress_ws(websocket: WebSocket, scan_id: int):
    """WebSocket endpoint for real-time scan progress updates."""
    await websocket.accept()
    active_connections[scan_id].append(websocket)
    try:
        await websocket.send_json({"event": "connected", "scan_id": scan_id})
        while True:
            await websocket.receive_text()
    except (WebSocketDisconnect, Exception):
        pass
    finally:
        conns = active_connections.get(scan_id)
        if conns and websocket in conns:
            conns.remove(websocket)
        if conns is not None and len(conns) == 0:
            active_connections.pop(scan_id, None)
