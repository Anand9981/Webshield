"""
WebShield — Automated Database Backup Script (PostgreSQL / Supabase & SQLite)
Exports scans, findings, and audit_logs to a timestamped JSON archive in backups/.
Retains the latest 7 backup files.
"""
import json
import os
from datetime import datetime, timezone

from backend.config.settings import PROJECT_ROOT
from backend.core.database import list_scans, get_findings, list_audit_logs

BACKUP_DIR = os.path.join(PROJECT_ROOT, "backups")


def run_backup(keep_last: int = 7) -> str:
    os.makedirs(BACKUP_DIR, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    out_path = os.path.join(BACKUP_DIR, f"webshield_backup_{ts}.json")

    scans = list_scans()
    for s in scans:
        s["findings"] = get_findings(s["id"])

    payload = {
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "total_scans": len(scans),
        "scans": scans,
        "audit_logs": list_audit_logs(limit=500),
    }

    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, default=str)

    # Rotate old backups
    files = sorted(
        [f for f in os.listdir(BACKUP_DIR) if f.startswith("webshield_backup_") and f.endswith(".json")],
        reverse=True,
    )
    for old_file in files[keep_last:]:
        os.remove(os.path.join(BACKUP_DIR, old_file))

    return out_path


if __name__ == "__main__":
    path = run_backup()
    print(f"Backup written to {path}")
