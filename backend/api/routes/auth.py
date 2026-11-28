"""
WebShield API — Operator Authentication Route (SQLite-backed)
"""
import hashlib
import os
import sqlite3
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from backend.config.settings import DB_PATH

router = APIRouter(prefix="/api/auth", tags=["Auth"])


class LoginRequest(BaseModel):
    name: str
    email: str
    password: str


def _ensure_users_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    conn.commit()


def _hash_password(password: str, salt: str) -> str:
    return hashlib.sha256(f"{salt}:{password}".encode("utf-8")).hexdigest()


@router.post("/login")
def login_or_register(req: LoginRequest):
    """Authenticate an existing operator or register a new one in SQLite."""
    name = req.name.strip()
    email = req.email.strip().lower()
    password = req.password

    if not name or not email or not password:
        raise HTTPException(status_code=400, detail="Name, email, and password are required.")

    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        _ensure_users_table(conn)
        row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()

        if row is None:
            salt = os.urandom(16).hex()
            pw_hash = _hash_password(password, salt)
            cur = conn.execute(
                "INSERT INTO users (name, email, password_hash, salt) VALUES (?, ?, ?, ?)",
                (name, email, pw_hash, salt),
            )
            conn.commit()
            return {"id": cur.lastrowid, "name": name, "email": email, "status": "registered"}

        expected_hash = _hash_password(password, row["salt"])
        if expected_hash != row["password_hash"]:
            raise HTTPException(status_code=401, detail="Invalid password for this email.")

        if row["name"] != name:
            conn.execute("UPDATE users SET name = ? WHERE id = ?", (name, row["id"]))
            conn.commit()

        return {"id": row["id"], "name": name, "email": email, "status": "authenticated"}
    finally:
        conn.close()
