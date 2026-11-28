"""
WebShield API — FastAPI Dependencies
"""
from typing import Generator, Optional
from backend.core.database import _get_conn


def get_db() -> Generator:
    """Yield a SQLite connection and ensure it closes after request."""
    conn = _get_conn()
    try:
        yield conn
    finally:
        conn.close()


def get_current_user() -> Optional[dict]:
    """Placeholder dependency for authenticated user context (Part 6)."""
    return None
