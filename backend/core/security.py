"""
WebShield — JWT Security, Password Hashing & Role-Based Access Control (RBAC)
"""
import hashlib
import os
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Dict, Any

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from backend.core.database import get_user_by_id

JWT_SECRET = os.environ.get("JWT_SECRET") or secrets.token_hex(32)
JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 15
REFRESH_TOKEN_EXPIRE_DAYS = 7

bearer_scheme = HTTPBearer(auto_error=False)
_USER_CACHE: Dict[int, tuple[float, Dict[str, Any]]] = {}


def hash_password(password: str, salt: str) -> str:
    """Compute salted PBKDF2-HMAC-SHA256 password hash (200k iterations)."""
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 200_000)
    return f"pbkdf2_sha256${dk.hex()}"


def verify_password(password: str, salt: str, stored_hash: str) -> bool:
    """Verify password against PBKDF2-HMAC-SHA256 (or legacy salted SHA-256)."""
    if stored_hash.startswith("pbkdf2_sha256$"):
        expected = hash_password(password, salt)
        return secrets.compare_digest(expected, stored_hash)
    legacy = hashlib.sha256(f"{salt}:{password}".encode("utf-8")).hexdigest()
    return secrets.compare_digest(legacy, stored_hash)


def create_access_token(user: Dict[str, Any]) -> str:
    """Create a 15-minute JWT access token."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user["id"]),
        "email": user["email"],
        "name": user.get("name", "Operator"),
        "role": user.get("role", "Admin"),
        "type": "access",
        "iat": now,
        "exp": now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def create_refresh_token(user: Dict[str, Any]) -> tuple[str, datetime]:
    """Create a 7-day JWT refresh token and return (token, expires_at)."""
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    payload = {
        "sub": str(user["id"]),
        "type": "refresh",
        "jti": secrets.token_hex(16),
        "iat": now,
        "exp": expires_at,
    }
    token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    return token, expires_at


def decode_token(token: str) -> Dict[str, Any]:
    """Decode and validate a JWT token."""
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired. Please refresh or sign in again.",
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
        )


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
) -> Dict[str, Any]:
    """FastAPI dependency that extracts and validates the Bearer JWT user."""
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Provide a Bearer token.",
        )

    payload = decode_token(credentials.credentials)
    if payload.get("type") != "access":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token type. Access token required.",
        )

    user_id = int(payload["sub"])
    now_ts = time.monotonic()
    cached = _USER_CACHE.get(user_id)
    if cached and (now_ts - cached[0]) < 300.0:
        user = cached[1]
    else:
        user = get_user_by_id(user_id)
        if user:
            _USER_CACHE[user_id] = (now_ts, user)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account no longer exists.",
        )
    return user


def require_role(*allowed_roles: str):
    """RBAC dependency factory ensuring the current user holds an allowed role."""
    normalized = {r.lower() for r in allowed_roles}

    def _role_checker(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
        role = (current_user.get("role") or "Viewer").lower()
        if role not in normalized:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions. Required role: {', '.join(allowed_roles)}.",
            )
        return current_user

    return _role_checker
