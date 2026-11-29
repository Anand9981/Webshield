"""
WebShield API — JWT Authentication, RBAC & Audit Log Routes
"""
import os
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from backend.core.database import (
    get_user_by_email,
    get_user_by_id,
    create_user,
    update_user_name,
    save_refresh_token,
    get_refresh_token,
    create_audit_log,
    list_audit_logs,
)
from backend.core.security import (
    hash_password,
    create_access_token,
    create_refresh_token,
    decode_token,
    get_current_user,
    require_role,
)

router = APIRouter(prefix="/api/auth", tags=["Auth"])


class RegisterRequest(BaseModel):
    name: str = "Operator"
    email: str
    password: str
    role: str = "Admin"


class LoginRequest(BaseModel):
    name: Optional[str] = None
    email: str
    password: str


class RefreshRequest(BaseModel):
    refresh_token: str


def _issue_tokens(user: dict) -> dict:
    access_token = create_access_token(user)
    refresh_token, expires_at = create_refresh_token(user)
    save_refresh_token(refresh_token, user["id"], expires_at)
    return {
        "id": user["id"],
        "name": user.get("name", "Operator"),
        "email": user["email"],
        "role": user.get("role", "Admin"),
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
    }


@router.post("/register")
def register_user(req: RegisterRequest, request: Request):
    """Register a new operator with role (Admin or Viewer) and return JWT tokens."""
    name = req.name.strip() or "Operator"
    email = req.email.strip().lower()
    password = req.password
    role = req.role.strip().title()
    if role not in ("Admin", "Viewer"):
        role = "Viewer"

    if not email or not password:
        raise HTTPException(status_code=400, detail="Email and password are required.")

    if get_user_by_email(email):
        raise HTTPException(status_code=409, detail="Email is already registered.")

    salt = os.urandom(16).hex()
    pw_hash = hash_password(password, salt)
    user = create_user(name=name, email=email, password_hash=pw_hash, salt=salt, role=role)
    ip = request.client.host if request.client else None
    create_audit_log(user["id"], email, "REGISTER", ip_address=ip)

    return {**_issue_tokens(user), "status": "registered"}


@router.post("/login")
def login_or_register(req: LoginRequest, request: Request):
    """Authenticate an operator (or auto-register via UI quick-login) and return Access + Refresh JWT."""
    email = req.email.strip().lower()
    password = req.password
    name = req.name.strip() if req.name else None
    ip = request.client.host if request.client else None

    if not email or not password:
        raise HTTPException(status_code=400, detail="Email and password are required.")

    existing = get_user_by_email(email)

    if existing is None:
        if not name:
            raise HTTPException(status_code=401, detail="Invalid email or password.")
        salt = os.urandom(16).hex()
        pw_hash = hash_password(password, salt)
        user = create_user(name=name, email=email, password_hash=pw_hash, salt=salt, role="Admin")
        create_audit_log(user["id"], email, "REGISTER", ip_address=ip)
        return {**_issue_tokens(user), "status": "registered"}

    if hash_password(password, existing["salt"]) != existing["password_hash"]:
        raise HTTPException(status_code=401, detail="Invalid password for this email.")

    if name and existing["name"] != name:
        update_user_name(existing["id"], name)
        existing["name"] = name

    create_audit_log(existing["id"], email, "LOGIN", ip_address=ip)
    return {**_issue_tokens(existing), "status": "authenticated"}


@router.post("/refresh")
def refresh_access_token(req: RefreshRequest):
    """Issue a new 15-minute access token from a valid 7-day refresh token."""
    payload = decode_token(req.refresh_token)
    if payload.get("type") != "refresh":
        raise HTTPException(status_code=401, detail="Invalid token type. Refresh token required.")

    stored = get_refresh_token(req.refresh_token)
    if not stored:
        raise HTTPException(status_code=401, detail="Refresh token not found or revoked.")

    expires_at = stored["expires_at"]
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at < datetime.now(timezone.utc):
        raise HTTPException(status_code=401, detail="Refresh token has expired.")

    user = get_user_by_id(int(payload["sub"]))
    if not user:
        raise HTTPException(status_code=401, detail="User not found.")

    return {
        "access_token": create_access_token(user),
        "token_type": "bearer",
    }


@router.get("/me")
def get_me(current_user: dict = Depends(get_current_user)):
    """Return currently authenticated user profile."""
    return {
        "id": current_user["id"],
        "name": current_user["name"],
        "email": current_user["email"],
        "role": current_user["role"],
    }


@router.get("/audit-logs")
def get_audit_logs(current_user: dict = Depends(require_role("Admin"))):
    """List recent security audit logs (Admin only)."""
    return list_audit_logs(limit=100)
