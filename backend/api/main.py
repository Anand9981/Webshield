"""
WebShield API — FastAPI Gateway Entry Point
"""
import logging
import os
import backend.config.settings  # noqa: F401 — loads .env before reading env vars
import sentry_sdk
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware

from backend.core.database import init_db
from backend.core.limiter import limiter
from backend.core.validator import is_cloud_environment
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

_cloud = is_cloud_environment()

app = FastAPI(
    title="WebShield API",
    version="3.0",
    description="REST & WebSocket Gateway for WebShield Security Audit Platform",
    docs_url=None if _cloud else "/docs",
    redoc_url=None if _cloud else "/redoc",
    openapi_url=None if _cloud else "/openapi.json",
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(SlowAPIMiddleware)

extra_origins = [o.strip() for o in os.environ.get("ALLOWED_ORIGINS", "").split(",") if o.strip()]
render_url = os.environ.get("RENDER_EXTERNAL_URL", "").strip()
if render_url and render_url not in extra_origins:
    extra_origins.append(render_url)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
        *extra_origins,
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def security_hardening_middleware(request: Request, call_next):
    """Enforce security headers, block dotfile probes, and harden responses."""
    path_low = request.url.path.lower()
    if path_low.startswith("/.") and not path_low.startswith("/.well-known/"):
        return JSONResponse(status_code=404, content={"detail": "Not found"})

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com data:; "
        "img-src 'self' data: blob:; "
        "connect-src 'self' ws: wss:; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    )
    if is_cloud_environment() or request.url.scheme == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.on_event("startup")
def on_startup():
    """Initialize database tables and warm connection pool + scan cache on startup."""
    init_db()
    try:
        from backend.core.database import list_scans
        list_scans(limit=100)
    except Exception:
        pass


@app.get("/api/health", tags=["Health"])
def health_check():
    """Health check endpoint."""
    return {"status": "ok", "version": "3.0"}


@app.get("/.well-known/security.txt", include_in_schema=False)
def security_txt():
    """RFC 9116 security contact disclosure."""
    return PlainTextResponse(
        "Contact: mailto:parmanandsahu2005@gmail.com\nPreferred-Languages: en, hi\n"
    )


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
