"""
WebShield — SQLAlchemy Persistence Layer (PostgreSQL / Supabase + SQLite fallback)
Tables: scans, findings, users, refresh_tokens, audit_logs
"""
import os
import threading
import time
from datetime import datetime, timezone
from typing import List, Optional, Dict

from sqlalchemy import (
    create_engine,
    Boolean,
    Column,
    Integer,
    Float,
    String,
    Text,
    ForeignKey,
    DateTime,
    inspect,
    text,
)
from sqlalchemy.orm import declarative_base, sessionmaker, relationship
from sqlalchemy.pool import NullPool

from backend.config.settings import DATABASE_URL, DATA_DIR
from backend.core.models import ScanResult

Base = declarative_base()


class ScanRecord(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, autoincrement=True)
    target_url = Column(Text, nullable=False)
    started_at = Column(String(64), nullable=True)
    duration_seconds = Column(Float, default=0.0)
    total_findings = Column(Integer, default=0)
    high_count = Column(Integer, default=0)
    medium_count = Column(Integer, default=0)
    low_info_count = Column(Integer, default=0)
    status = Column(String(32), default="completed")

    findings = relationship(
        "FindingRecord",
        back_populates="scan",
        cascade="all, delete-orphan",
    )

    def to_dict(self) -> Dict:
        return {
            "id": self.id,
            "target_url": self.target_url,
            "started_at": self.started_at,
            "duration_seconds": self.duration_seconds,
            "total_findings": self.total_findings,
            "high_count": self.high_count,
            "medium_count": self.medium_count,
            "low_info_count": self.low_info_count,
            "status": self.status or "completed",
        }


class FindingRecord(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(Integer, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id = Column(String(64), nullable=True)
    category = Column(String(64), nullable=True)
    title = Column(Text, nullable=True)
    severity = Column(String(32), nullable=True)
    confidence = Column(String(32), nullable=True)
    endpoint = Column(Text, nullable=True)
    parameter = Column(String(256), nullable=True)
    payload = Column(Text, nullable=True)
    evidence = Column(Text, nullable=True)
    remediation = Column(Text, nullable=True)

    scan = relationship("ScanRecord", back_populates="findings")

    def to_dict(self) -> Dict:
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "finding_id": self.finding_id,
            "category": self.category,
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
            "endpoint": self.endpoint,
            "parameter": self.parameter,
            "payload": self.payload,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


class UserRecord(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(128), nullable=False, default="Operator")
    email = Column(String(255), nullable=False, unique=True, index=True)
    password_hash = Column(String(128), nullable=False)
    salt = Column(String(64), nullable=False)
    role = Column(String(32), nullable=False, default="Admin")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> Dict:
        return {
            "id": self.id,
            "name": self.name,
            "email": self.email,
            "password_hash": self.password_hash,
            "salt": self.salt,
            "role": self.role,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class RefreshTokenRecord(Base):
    __tablename__ = "refresh_tokens"

    id = Column(Integer, primary_key=True, autoincrement=True)
    token = Column(Text, nullable=False, unique=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    expires_at = Column(DateTime, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> Dict:
        return {
            "id": self.id,
            "token": self.token,
            "user_id": self.user_id,
            "expires_at": self.expires_at,
        }


class AuditLogRecord(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    user_email = Column(String(255), nullable=True)
    action = Column(String(64), nullable=False)
    target_url = Column(Text, nullable=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    ip_address = Column(String(64), nullable=True)

    def to_dict(self) -> Dict:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "user_email": self.user_email,
            "action": self.action,
            "target_url": self.target_url,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "ip_address": self.ip_address,
        }


class PasswordResetOTPRecord(Base):
    __tablename__ = "password_reset_otps"

    id = Column(Integer, primary_key=True, autoincrement=True)
    email = Column(String(255), nullable=False, index=True)
    otp_code = Column(String(16), nullable=False)
    expires_at = Column(DateTime, nullable=False)
    used = Column(Boolean, default=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


def _create_db_engine():
    if DATABASE_URL.startswith("sqlite"):
        os.makedirs(DATA_DIR, exist_ok=True)
        return create_engine(
            DATABASE_URL,
            connect_args={"check_same_thread": False},
            future=True,
        )
    if "pooler.supabase.com" in DATABASE_URL:
        if ":6543/" in DATABASE_URL:
            return create_engine(
                DATABASE_URL,
                pool_size=2,
                max_overflow=3,
                pool_recycle=180,
                connect_args={"prepare_threshold": None},
                future=True,
            )
        return create_engine(
            DATABASE_URL,
            poolclass=NullPool,
            future=True,
        )
    return create_engine(
        DATABASE_URL,
        pool_recycle=180,
        pool_pre_ping=True,
        pool_size=3,
        max_overflow=5,
        future=True,
    )


engine = _create_db_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)

_CACHE_LOCK = threading.Lock()
_LIST_SCANS_CACHE: tuple[float, List[Dict]] | None = None
_SCAN_META_CACHE: Dict[int, tuple[float, Dict]] = {}
_FINDINGS_CACHE: Dict[int, tuple[float, List[Dict]]] = {}


def _invalidate_scan_cache(scan_id: int | None = None) -> None:
    global _LIST_SCANS_CACHE
    with _CACHE_LOCK:
        _LIST_SCANS_CACHE = None
        if scan_id is not None:
            _SCAN_META_CACHE.pop(scan_id, None)
            _FINDINGS_CACHE.pop(scan_id, None)
        else:
            _SCAN_META_CACHE.clear()
            _FINDINGS_CACHE.clear()


def init_db():
    """Create all tables (scans, findings, users, refresh_tokens, audit_logs) and migrate missing columns."""
    Base.metadata.create_all(bind=engine)
    try:
        insp = inspect(engine)
        if "scans" in insp.get_table_names():
            cols = {c["name"] for c in insp.get_columns("scans")}
            if "status" not in cols:
                with engine.begin() as conn:
                    conn.execute(text("ALTER TABLE scans ADD COLUMN status VARCHAR(32) DEFAULT 'completed'"))
    except Exception:
        pass


def save_scan(result: ScanResult) -> int:
    """Save scan + findings to DB. Returns scan_id."""
    counts = result.count_by_severity()
    high_count = counts.get("High", 0) + counts.get("Critical", 0)
    medium_count = counts.get("Medium", 0)
    low_info_count = counts.get("Low", 0) + counts.get("Info", 0)

    with SessionLocal() as session:
        scan_row = ScanRecord(
            target_url=result.config.url,
            started_at=result.started_at,
            duration_seconds=result.duration,
            total_findings=len(result.findings),
            high_count=high_count,
            medium_count=medium_count,
            low_info_count=low_info_count,
        )
        session.add(scan_row)
        session.flush()

        for f in result.findings:
            session.add(
                FindingRecord(
                    scan_id=scan_row.id,
                    finding_id=f.finding_id,
                    category=f.category,
                    title=f.title,
                    severity=f.severity,
                    confidence=f.confidence,
                    endpoint=f.endpoint,
                    parameter=f.parameter,
                    payload=f.payload,
                    evidence=f.evidence,
                    remediation=f.remediation,
                )
            )

        session.commit()
        scan_id = scan_row.id

    result.scan_id = scan_id
    return scan_id


def create_pending_scan(target_url: str, started_at: str) -> int:
    """Insert a queued scan placeholder and return scan_id immediately."""
    with SessionLocal() as session:
        scan_row = ScanRecord(
            target_url=target_url,
            started_at=started_at,
            duration_seconds=0.0,
            total_findings=0,
            high_count=0,
            medium_count=0,
            low_info_count=0,
            status="queued",
        )
        session.add(scan_row)
        session.commit()
        session.refresh(scan_row)
        sid = scan_row.id
    _invalidate_scan_cache(sid)
    return sid


def set_scan_status(scan_id: int, status: str) -> None:
    """Update status ('queued', 'running', 'completed', 'failed') for a scan."""
    with SessionLocal() as session:
        row = session.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
        if row:
            row.status = status
            session.commit()
    _invalidate_scan_cache(scan_id)


def update_scan_result(scan_id: int, result: ScanResult, status: str = "completed") -> None:
    """Persist completed scan findings & metrics onto an existing scan_id."""
    counts = result.count_by_severity()
    high_count = counts.get("High", 0) + counts.get("Critical", 0)
    medium_count = counts.get("Medium", 0)
    low_info_count = counts.get("Low", 0) + counts.get("Info", 0)

    with SessionLocal() as session:
        scan_row = session.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
        if not scan_row:
            return
        scan_row.duration_seconds = result.duration
        scan_row.total_findings = len(result.findings)
        scan_row.high_count = high_count
        scan_row.medium_count = medium_count
        scan_row.low_info_count = low_info_count
        scan_row.status = status

        for f in result.findings:
            session.add(
                FindingRecord(
                    scan_id=scan_id,
                    finding_id=f.finding_id,
                    category=f.category,
                    title=f.title,
                    severity=f.severity,
                    confidence=f.confidence,
                    endpoint=f.endpoint,
                    parameter=f.parameter,
                    payload=f.payload,
                    evidence=f.evidence,
                    remediation=f.remediation,
                )
            )
        session.commit()
    result.scan_id = scan_id
    _invalidate_scan_cache(scan_id)


def list_scans() -> List[Dict]:
    """List all scans (newest first, 15s TTL cache)."""
    global _LIST_SCANS_CACHE
    now = time.monotonic()
    with _CACHE_LOCK:
        if _LIST_SCANS_CACHE and (now - _LIST_SCANS_CACHE[0]) < 15.0:
            return _LIST_SCANS_CACHE[1]
    with SessionLocal() as session:
        rows = session.query(ScanRecord).order_by(ScanRecord.id.desc()).all()
        data = [r.to_dict() for r in rows]
    with _CACHE_LOCK:
        _LIST_SCANS_CACHE = (now, data)
    return data


def get_scan(scan_id: int) -> Optional[Dict]:
    """Get single scan metadata (cached 60s once completed)."""
    now = time.monotonic()
    with _CACHE_LOCK:
        cached = _SCAN_META_CACHE.get(scan_id)
        if cached and (now - cached[0]) < 60.0:
            return cached[1]
    with SessionLocal() as session:
        row = session.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
        data = row.to_dict() if row else None
    if data and data.get("status") == "completed":
        with _CACHE_LOCK:
            _SCAN_META_CACHE[scan_id] = (now, data)
    return data


def get_findings(scan_id: int) -> List[Dict]:
    """Get all findings for a scan (cached 60s when non-empty)."""
    now = time.monotonic()
    with _CACHE_LOCK:
        cached = _FINDINGS_CACHE.get(scan_id)
        if cached and (now - cached[0]) < 60.0:
            return cached[1]
    with SessionLocal() as session:
        rows = session.query(FindingRecord).filter(FindingRecord.scan_id == scan_id).all()
        data = [r.to_dict() for r in rows]
    if data:
        with _CACHE_LOCK:
            _FINDINGS_CACHE[scan_id] = (now, data)
    return data


def delete_scan(scan_id: int) -> bool:
    """Delete scan + its findings in bulk without loading child rows."""
    with SessionLocal() as session:
        session.query(FindingRecord).filter(FindingRecord.scan_id == scan_id).delete(synchronize_session=False)
        deleted = session.query(ScanRecord).filter(ScanRecord.id == scan_id).delete(synchronize_session=False)
        session.commit()
    if deleted:
        _invalidate_scan_cache(scan_id)
    return bool(deleted)


def get_user_by_email(email: str) -> Optional[Dict]:
    """Fetch operator account by email."""
    with SessionLocal() as session:
        row = session.query(UserRecord).filter(UserRecord.email == email).first()
        return row.to_dict() if row else None


def get_user_by_id(user_id: int) -> Optional[Dict]:
    """Fetch operator account by ID."""
    with SessionLocal() as session:
        row = session.query(UserRecord).filter(UserRecord.id == user_id).first()
        return row.to_dict() if row else None


def count_users() -> int:
    """Return total number of registered operator accounts."""
    with SessionLocal() as session:
        return session.query(UserRecord).count()


def create_user(name: str, email: str, password_hash: str, salt: str, role: str = "Admin") -> Dict:
    """Create a new operator account."""
    with SessionLocal() as session:
        user = UserRecord(
            name=name,
            email=email,
            password_hash=password_hash,
            salt=salt,
            role=role,
        )
        session.add(user)
        session.commit()
        session.refresh(user)
        return user.to_dict()


def delete_user_by_id(user_id: int) -> bool:
    """Delete an operator account by ID."""
    with SessionLocal() as session:
        row = session.query(UserRecord).filter(UserRecord.id == user_id).first()
        if not row:
            return False
        session.delete(row)
        session.commit()
    return True


def update_user_name(user_id: int, name: str) -> None:
    """Update operator display name."""
    with SessionLocal() as session:
        row = session.query(UserRecord).filter(UserRecord.id == user_id).first()
        if row:
            row.name = name
            session.commit()


def save_refresh_token(token: str, user_id: int, expires_at: datetime) -> None:
    """Persist a refresh token in DB."""
    with SessionLocal() as session:
        session.add(RefreshTokenRecord(token=token, user_id=user_id, expires_at=expires_at))
        session.commit()


def get_refresh_token(token: str) -> Optional[Dict]:
    """Look up a stored refresh token."""
    with SessionLocal() as session:
        row = session.query(RefreshTokenRecord).filter(RefreshTokenRecord.token == token).first()
        return row.to_dict() if row else None


def revoke_refresh_token(token: str) -> None:
    """Revoke/delete a refresh token."""
    with SessionLocal() as session:
        row = session.query(RefreshTokenRecord).filter(RefreshTokenRecord.token == token).first()
        if row:
            session.delete(row)
            session.commit()


def create_audit_log(
    user_id: Optional[int],
    user_email: Optional[str],
    action: str,
    target_url: Optional[str] = None,
    ip_address: Optional[str] = None,
) -> Dict:
    """Record an audit log entry."""
    with SessionLocal() as session:
        entry = AuditLogRecord(
            user_id=user_id,
            user_email=user_email,
            action=action,
            target_url=target_url,
            ip_address=ip_address,
        )
        session.add(entry)
        session.commit()
        session.refresh(entry)
        return entry.to_dict()


def list_audit_logs(limit: int = 100) -> List[Dict]:
    """Return recent audit logs (newest first)."""
    with SessionLocal() as session:
        rows = (
            session.query(AuditLogRecord)
            .order_by(AuditLogRecord.id.desc())
            .limit(limit)
            .all()
        )
        return [r.to_dict() for r in rows]


def create_password_reset_otp(email: str, otp_code: str, expires_at: datetime) -> None:
    """Store a 6-digit password reset OTP."""
    with SessionLocal() as session:
        session.add(PasswordResetOTPRecord(email=email, otp_code=otp_code, expires_at=expires_at))
        session.commit()


def verify_and_consume_otp(email: str, otp_code: str) -> bool:
    """Verify an unused, unexpired OTP for email and mark it used."""
    with SessionLocal() as session:
        row = (
            session.query(PasswordResetOTPRecord)
            .filter(
                PasswordResetOTPRecord.email == email,
                PasswordResetOTPRecord.otp_code == otp_code,
                PasswordResetOTPRecord.used == False,  # noqa: E712
            )
            .order_by(PasswordResetOTPRecord.id.desc())
            .first()
        )
        if not row:
            return False
        exp = row.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp < datetime.now(timezone.utc):
            return False
        row.used = True
        session.commit()
        return True


def update_user_password(email: str, password_hash: str, salt: str) -> bool:
    """Update user's password hash and salt."""
    with SessionLocal() as session:
        row = session.query(UserRecord).filter(UserRecord.email == email).first()
        if not row:
            return False
        row.password_hash = password_hash
        row.salt = salt
        session.commit()
        return True


# Auto-init on import
init_db()
