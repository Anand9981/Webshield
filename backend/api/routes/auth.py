"""
WebShield API — JWT Authentication, RBAC & Audit Log Routes
"""
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, Response
from pydantic import BaseModel

from backend.core.limiter import limiter

from backend.core.database import (
    count_users,
    delete_user_by_id,
    get_user_by_email,
    get_user_by_id,
    create_user,
    update_user_name,
    update_user_password,
    save_refresh_token,
    get_refresh_token,
    create_audit_log,
    list_audit_logs,
    create_password_reset_otp,
    verify_and_consume_otp,
)
from backend.core.validator import is_cloud_environment
from backend.core.security import (
    hash_password,
    verify_password,
    create_access_token,
    create_refresh_token,
    decode_token,
    get_current_user,
    require_role,
)
from backend.core.mailer import (
    send_otp_email,
    send_login_alert_email,
    send_welcome_email,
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
@limiter.limit("10/minute")
def register_user(req: RegisterRequest, request: Request, response: Response, background_tasks: BackgroundTasks):
    """Register a new operator and return JWT tokens."""
    name = req.name.strip() or "Operator"
    email = req.email.strip().lower()
    password = req.password
    role = "Operator"

    if not email or not password:
        raise HTTPException(status_code=400, detail="Email and password are required.")

    if get_user_by_email(email):
        raise HTTPException(status_code=409, detail="Email is already registered.")

    salt = os.urandom(16).hex()
    pw_hash = hash_password(password, salt)
    user = create_user(name=name, email=email, password_hash=pw_hash, salt=salt, role=role)
    ip = request.client.host if request.client else None
    create_audit_log(user["id"], email, "REGISTER", ip_address=ip)
    background_tasks.add_task(send_welcome_email, email, name)

    return {**_issue_tokens(user), "status": "registered"}


@router.post("/login")
@limiter.limit("10/minute")
def login_or_register(req: LoginRequest, request: Request, response: Response, background_tasks: BackgroundTasks):
    """Authenticate a registered operator and return Access + Refresh JWT."""
    email = req.email.strip().lower()
    password = req.password
    name = req.name.strip() if req.name else None
    ip = request.client.host if request.client else None

    if not email or not password:
        raise HTTPException(status_code=400, detail="Email and password are required.")

    existing = get_user_by_email(email)

    if existing is None:
        raise HTTPException(
            status_code=401,
            detail="Account not found. Please Sign Up first.",
        )

    if not verify_password(password, existing["salt"], existing["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid password for this email.")

    if name and existing["name"] != name:
        update_user_name(existing["id"], name)
        existing["name"] = name

    create_audit_log(existing["id"], email, "LOGIN", ip_address=ip)
    background_tasks.add_task(send_login_alert_email, email, existing["name"], ip)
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


@router.delete("/me")
def delete_my_account(request: Request, current_user: dict = Depends(get_current_user)):
    """Permanently delete the currently authenticated operator account."""
    uid = current_user["id"]
    email = current_user["email"]
    ip = request.client.host if request.client else None
    create_audit_log(uid, email, "ACCOUNT_DELETED", ip_address=ip)
    if not delete_user_by_id(uid):
        raise HTTPException(status_code=404, detail="Account not found.")
    from backend.core.security import _USER_CACHE
    _USER_CACHE.pop(uid, None)
    return {"message": "Account deleted successfully."}


@router.get("/audit-logs")
def get_audit_logs(current_user: dict = Depends(get_current_user)):
    """List recent security audit logs."""
    return list_audit_logs(limit=100)


class ForgotPasswordRequest(BaseModel):
    email: str


class ResetPasswordRequest(BaseModel):
    email: str
    otp: str
    new_password: str


@router.post("/forgot-password")
@limiter.limit("5/minute")
def forgot_password(req: ForgotPasswordRequest, request: Request, response: Response):
    """Generate a 6-digit OTP for password reset (10-minute expiry)."""
    email = req.email.strip().lower()
    user = get_user_by_email(email)
    if not user:
        raise HTTPException(status_code=404, detail="No account found with this email.")

    otp_code = f"{secrets.randbelow(1000000):06d}"
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=10)
    create_password_reset_otp(email, otp_code, expires_at)

    emailed = send_otp_email(email, otp_code)
    resp = {"message": "OTP generated for password reset.", "emailed": emailed}
    if not emailed and not is_cloud_environment():
        resp["dev_otp"] = otp_code
    return resp


@router.post("/reset-password")
@limiter.limit("5/minute")
def reset_password(req: ResetPasswordRequest, request: Request, response: Response):
    """Verify 6-digit OTP and set a new password."""
    email = req.email.strip().lower()
    otp = req.otp.strip()
    new_password = req.new_password

    if not email or not otp or not new_password:
        raise HTTPException(status_code=400, detail="Email, OTP, and new password are required.")

    if not verify_and_consume_otp(email, otp):
        raise HTTPException(status_code=400, detail="Invalid or expired OTP.")

    salt = os.urandom(16).hex()
    pw_hash = hash_password(new_password, salt)
    if not update_user_password(email, pw_hash, salt):
        raise HTTPException(status_code=404, detail="User not found.")

    user = get_user_by_email(email)
    ip = request.client.host if request.client else None
    create_audit_log(user["id"] if user else None, email, "PASSWORD_RESET", ip_address=ip)
    return {"message": "Password updated successfully. You can now sign in."}
