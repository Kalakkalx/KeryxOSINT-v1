"""Section 054 — Case Audit Trail.

Provides an append-only SQLite audit log for investigation actions,
entity pivots, evidence exports, and analyst annotations.
"""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Any

_DEFAULT_FALLBACK_DB = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "KeryxOSINT.db",
)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS audit_trail (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    action TEXT NOT NULL,
    actor TEXT DEFAULT 'local_analyst',
    target_type TEXT,
    target_value TEXT,
    details_json TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_trail_inv_created
    ON audit_trail (investigation_id, created_at);
"""


def _resolve_db_path(db_path: str | None = None) -> str:
    """Resolve explicit db_path or fall back to storage.database.DB_PATH."""
    if db_path:
        return str(db_path)
    try:
        from storage.database import DB_PATH

        if DB_PATH:
            return str(DB_PATH)
    except ImportError:
        pass
    return _DEFAULT_FALLBACK_DB


def _get_connection(db_path: str | None = None) -> sqlite3.Connection:
    """Open a SQLite connection with WAL mode, busy_timeout=5000, and schema ensured."""
    resolved = _resolve_db_path(db_path)
    if resolved != ":memory:":
        parent = os.path.dirname(os.path.abspath(resolved))
        if parent:
            os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(resolved, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.executescript(_SCHEMA_SQL)
    return conn


def _utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with microsecond precision."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def record_audit_event(
    investigation_id: str,
    action: str,
    actor: str = "local_analyst",
    target_type: str | None = None,
    target_value: str | None = None,
    details: dict | None = None,
    db_path: str | None = None,
) -> int:
    """Record an audit event for an investigation and return its row ID."""
    if not investigation_id or not str(investigation_id).strip():
        raise ValueError("investigation_id must be a non-empty string")
    if not action or not str(action).strip():
        raise ValueError("action must be a non-empty string")

    actor_val = str(actor).strip() if actor and str(actor).strip() else "local_analyst"
    details_json = json.dumps(details, default=str) if details is not None else None
    created_at = _utc_now_iso()

    conn = _get_connection(db_path)
    try:
        cursor = conn.execute(
            """
            INSERT INTO audit_trail (
                investigation_id, action, actor, target_type, target_value, details_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(investigation_id).strip(),
                str(action).strip(),
                actor_val,
                str(target_type) if target_type is not None else None,
                str(target_value) if target_value is not None else None,
                details_json,
                created_at,
            ),
        )
        conn.commit()
        return int(cursor.lastrowid)
    finally:
        conn.close()


def get_audit_trail(
    investigation_id: str,
    limit: int = 100,
    db_path: str | None = None,
) -> list[dict[str, Any]]:
    """Retrieve audit trail events for an investigation, newest first."""
    if not investigation_id or not str(investigation_id).strip():
        return []

    safe_limit = max(1, min(int(limit), 5000))
    conn = _get_connection(db_path)
    try:
        rows = conn.execute(
            """
            SELECT id, investigation_id, action, actor, target_type, target_value, details_json, created_at
            FROM audit_trail
            WHERE investigation_id = ?
            ORDER BY created_at DESC, id DESC
            LIMIT ?
            """,
            (str(investigation_id).strip(), safe_limit),
        ).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            raw_details = row["details_json"]
            parsed_details: Any = None
            if raw_details is not None:
                try:
                    parsed_details = json.loads(raw_details)
                except (json.JSONDecodeError, TypeError):
                    parsed_details = raw_details
            results.append(
                {
                    "id": row["id"],
                    "investigation_id": row["investigation_id"],
                    "action": row["action"],
                    "actor": row["actor"],
                    "target_type": row["target_type"],
                    "target_value": row["target_value"],
                    "details": parsed_details,
                    "details_json": raw_details,
                    "created_at": row["created_at"],
                }
            )
        return results
    finally:
        conn.close()
