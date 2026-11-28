"""
WebShield — SQLite Persistence Layer
Tables: scans, findings
"""
import os
import sqlite3
from typing import List, Optional, Dict
from backend.config.settings import DB_PATH, DATA_DIR
from backend.core.models import ScanResult, Finding


def _get_conn():
    """Get SQLite connection with row factory."""
    os.makedirs(DATA_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create tables if not exist."""
    conn = _get_conn()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_url TEXT NOT NULL,
            started_at TEXT,
            duration_seconds REAL,
            total_findings INTEGER,
            high_count INTEGER,
            medium_count INTEGER,
            low_info_count INTEGER
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            finding_id TEXT,
            category TEXT,
            title TEXT,
            severity TEXT,
            confidence TEXT,
            endpoint TEXT,
            parameter TEXT,
            payload TEXT,
            evidence TEXT,
            remediation TEXT,
            FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
        )
    """)

    conn.commit()
    conn.close()


def save_scan(result: ScanResult) -> int:
    """Save scan + findings to DB. Returns scan_id."""
    conn = _get_conn()
    cur = conn.cursor()

    counts = result.count_by_severity()
    high_count = counts.get("High", 0) + counts.get("Critical", 0)
    medium_count = counts.get("Medium", 0)
    low_info_count = counts.get("Low", 0) + counts.get("Info", 0)

    cur.execute("""
        INSERT INTO scans (target_url, started_at, duration_seconds,
                           total_findings, high_count, medium_count, low_info_count)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        result.config.url,
        result.started_at,
        result.duration,
        len(result.findings),
        high_count,
        medium_count,
        low_info_count,
    ))
    scan_id = cur.lastrowid

    for f in result.findings:
        cur.execute("""
            INSERT INTO findings (scan_id, finding_id, category, title,
                                  severity, confidence, endpoint, parameter,
                                  payload, evidence, remediation)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_id, f.finding_id, f.category, f.title,
            f.severity, f.confidence, f.endpoint, f.parameter,
            f.payload, f.evidence, f.remediation,
        ))

    conn.commit()
    conn.close()
    result.scan_id = scan_id
    return scan_id


def list_scans() -> List[Dict]:
    """List all scans (newest first)."""
    conn = _get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM scans ORDER BY id DESC")
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_scan(scan_id: int) -> Optional[Dict]:
    """Get single scan metadata."""
    conn = _get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
    row = cur.fetchone()
    conn.close()
    return dict(row) if row else None


def get_findings(scan_id: int) -> List[Dict]:
    """Get all findings for a scan."""
    conn = _get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM findings WHERE scan_id = ?", (scan_id,))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def delete_scan(scan_id: int) -> bool:
    """Delete scan + its findings."""
    conn = _get_conn()
    cur = conn.cursor()
    cur.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
    cur.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
    deleted = cur.rowcount > 0
    conn.commit()
    conn.close()
    return deleted


# Auto-init on import
init_db()
