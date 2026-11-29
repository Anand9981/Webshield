"""
WebShield API — FastAPI Gateway Entry Point
"""
import os
from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from backend.core.database import init_db
from backend.api.routes import scan_router, export_router, recon_router, rules_router
from backend.api.routes.auth import router as auth_router
from backend.api.ws import router as ws_router


app = FastAPI(
    title="WebShield API",
    version="3.0",
    description="REST & WebSocket Gateway for WebShield Security Audit Platform",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ],
    allow_origin_regex=r"https://.*\.(onrender\.com|up\.railway\.app)",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def on_startup():
    """Initialize SQLite database tables on gateway startup."""
    init_db()


@app.get("/api/health", tags=["Health"])
def health_check():
    """Health check endpoint."""
    return {"status": "ok", "version": "3.0"}


@app.get("/demo", tags=["Demo Preview"])
def demo_preview():
    """Serves the standalone SecureX visual theme preview."""
    demo_file = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "demo_preview.html"))
    if os.path.exists(demo_file):
        return FileResponse(demo_file, media_type="text/html")
    return {"error": "demo_preview.html not found"}


app.include_router(scan_router)
app.include_router(export_router)
app.include_router(recon_router)
app.include_router(rules_router)
app.include_router(auth_router)
app.include_router(ws_router)

# Mount production frontend bundle if built
dist_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "frontend_new", "dist"))
if os.path.exists(dist_dir):
    app.mount("/", StaticFiles(directory=dist_dir, html=True), name="static_frontend")
