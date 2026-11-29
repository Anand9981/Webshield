"""
WebShield API — FastAPI Gateway Entry Point
"""
import logging
import os
import backend.config.settings  # noqa: F401 — loads .env before reading env vars
import sentry_sdk
from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware

from backend.core.database import init_db
from backend.core.limiter import limiter
from backend.api.routes import scan_router, export_router, recon_router, rules_router
from backend.api.routes.auth import router as auth_router
from backend.api.routes.ai import router as ai_router
from backend.api.ws import router as ws_router

logger = logging.getLogger("webshield.api")

SENTRY_DSN = os.environ.get("SENTRY_DSN", "").strip()
if SENTRY_DSN:
    try:
        sentry_sdk.init(
            dsn=SENTRY_DSN,
            traces_sample_rate=0.2,
            environment=os.environ.get("WEBSHIELD_ENV", "production"),
        )
    except Exception as exc:
        logger.warning("Skipping invalid SENTRY_DSN: %s", exc)

app = FastAPI(
    title="WebShield API",
    version="3.0",
    description="REST & WebSocket Gateway for WebShield Security Audit Platform",
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(SlowAPIMiddleware)

extra_origins = [o.strip() for o in os.environ.get("ALLOWED_ORIGINS", "").split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
        *extra_origins,
    ],
    allow_origin_regex=r"https://.*\.(onrender\.com|up\.railway\.app)",
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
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
app.include_router(ai_router)
app.include_router(ws_router)

# Mount production frontend bundle if built
dist_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "frontend_new", "dist"))
if os.path.exists(dist_dir):
    app.mount("/", StaticFiles(directory=dist_dir, html=True), name="static_frontend")
