import json
import logging
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

DB_DIR = Path(__file__).resolve().parent.parent / "data"


def _get_db_path() -> Path:
    DB_DIR.mkdir(parents=True, exist_ok=True)
    return DB_DIR / "secret_rotator.db"


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(str(_get_db_path()), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db():
    conn = get_conn()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_path TEXT NOT NULL,
            branch TEXT DEFAULT 'main',
            status TEXT DEFAULT 'completed',
            files_scanned INTEGER DEFAULT 0,
            total_findings INTEGER DEFAULT 0,
            created_at TEXT NOT NULL,
            completed_at TEXT
        );
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            pattern TEXT NOT NULL,
            severity TEXT NOT NULL,
            description TEXT,
            match_preview TEXT,
            line_text TEXT,
            line_number INTEGER,
            file_path TEXT NOT NULL,
            ai_confirmed BOOLEAN,
            risk_reason TEXT,
            rotation_hint TEXT,
            rotated BOOLEAN DEFAULT 0,
            rotated_at TEXT,
            FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS notification_channels (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            channel_type TEXT NOT NULL,
            webhook_url TEXT NOT NULL,
            enabled BOOLEAN DEFAULT 1,
            notify_on TEXT DEFAULT 'critical,high',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS webhook_registrations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            gitlab_project_path TEXT NOT NULL,
            webhook_secret TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
    """)
    conn.commit()


def get_setting(key: str, default: str | None = None) -> str | None:
    conn = get_conn()
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(key: str, value: str):
    conn = get_conn()
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )
    conn.commit()


def save_scan(project_path: str, branch: str, files_scanned: int, findings: list[dict]) -> int:
    conn = get_conn()
    now = datetime.now(timezone.utc).isoformat()
    cursor = conn.execute(
        "INSERT INTO scans (project_path, branch, status, files_scanned, total_findings, created_at, completed_at) VALUES (?, ?, 'completed', ?, ?, ?, ?)",
        (project_path, branch, files_scanned, len(findings), now, now),
    )
    scan_id = cursor.lastrowid
    for f in findings:
        conn.execute(
            """INSERT INTO findings (scan_id, pattern, severity, description, match_preview, line_text, line_number, file_path, ai_confirmed, risk_reason, rotation_hint)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (scan_id, f["pattern"], f["severity"], f.get("description"), f.get("match_preview"),
             f.get("line"), f.get("line_number"), f.get("file"), f.get("ai_confirmed"),
             f.get("risk_reason"), f.get("rotation_hint")),
        )
    conn.commit()
    return scan_id


def get_scans(limit: int = 50, offset: int = 0) -> list[dict]:
    conn = get_conn()
    rows = conn.execute(
        "SELECT * FROM scans ORDER BY created_at DESC LIMIT ? OFFSET ?", (limit, offset)
    ).fetchall()
    return [dict(r) for r in rows]


def get_scan(scan_id: int) -> dict | None:
    conn = get_conn()
    row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return dict(row) if row else None


def get_findings(scan_id: int) -> list[dict]:
    conn = get_conn()
    rows = conn.execute(
        "SELECT * FROM findings WHERE scan_id = ? ORDER BY severity DESC, file_path, line_number", (scan_id,)
    ).fetchall()
    return [dict(r) for r in rows]


def mark_rotated(finding_id: int):
    conn = get_conn()
    conn.execute(
        "UPDATE findings SET rotated = 1, rotated_at = ? WHERE id = ?",
        (datetime.now(timezone.utc).isoformat(), finding_id),
    )
    conn.commit()


def get_stats() -> dict:
    conn = get_conn()
    total_scans = conn.execute("SELECT COUNT(*) as c FROM scans").fetchone()["c"]
    total_findings = conn.execute("SELECT COUNT(*) as c FROM findings").fetchone()["c"]
    by_severity = conn.execute(
        "SELECT severity, COUNT(*) as c FROM findings GROUP BY severity"
    ).fetchall()
    severity_counts = {r["severity"]: r["c"] for r in by_severity}
    rotated_count = conn.execute("SELECT COUNT(*) as c FROM findings WHERE rotated = 1").fetchone()["c"]
    return {
        "total_scans": total_scans,
        "total_findings": total_findings,
        "by_severity": severity_counts,
        "rotated_count": rotated_count,
    }


# Notification channels
def save_notification_channel(channel_type: str, webhook_url: str, notify_on: str = "critical,high") -> int:
    conn = get_conn()
    now = datetime.now(timezone.utc).isoformat()
    cursor = conn.execute(
        "INSERT INTO notification_channels (channel_type, webhook_url, enabled, notify_on, created_at) VALUES (?, ?, 1, ?, ?)",
        (channel_type, webhook_url, notify_on, now),
    )
    conn.commit()
    return cursor.lastrowid


def get_notification_channels() -> list[dict]:
    conn = get_conn()
    rows = conn.execute("SELECT * FROM notification_channels WHERE enabled = 1").fetchall()
    return [dict(r) for r in rows]


def delete_notification_channel(channel_id: int):
    conn = get_conn()
    conn.execute("DELETE FROM notification_channels WHERE id = ?", (channel_id,))
    conn.commit()
