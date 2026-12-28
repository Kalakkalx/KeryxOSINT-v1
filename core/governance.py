"""Sections 013 & 015 — Sensitive-Person Authorization Consent & Case Retention Policy.

Provides:
1. Consent gating for sensitive personal-data scan types (person, surname, phone, email).
2. SQLite-backed per-investigation retention policies with expiration discovery and purging.
"""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any

SENSITIVE_SCAN_TYPES: tuple[str, ...] = ("person", "surname", "phone", "email")

MIN_RETENTION_DAYS = 1
MAX_RETENTION_DAYS = 3650

_DEFAULT_FALLBACK_DB = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "KeryxOSINT.db",
)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS retention_policies (
    investigation_id TEXT PRIMARY KEY,
    retention_days INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_retention_policies_expires_at
    ON retention_policies (expires_at);
"""


def check_consent_requirement(
    scan_type: str,
    consent_acknowledged: bool = False,
    enforce: bool = False,
) -> dict[str, Any]:
    """Evaluate authorization consent requirements for a given scan type."""
    normalized = str(scan_type or "").strip().lower()
    requires_consent = normalized in SENSITIVE_SCAN_TYPES
    acknowledged = bool(consent_acknowledged)

    if not requires_consent:
        return {
            "requires_consent": False,
            "consent_acknowledged": acknowledged,
            "allowed": True,
            "notice": f"Scan type '{normalized or 'unknown'}' does not require sensitive-person authorization consent.",
        }

    if acknowledged:
        return {
            "requires_consent": True,
            "consent_acknowledged": True,
            "allowed": True,
            "notice": (
                f"Sensitive scan type '{normalized}' requires authorized-use consent; "
                "consent has been acknowledged."
            ),
        }

    if enforce:
        return {
            "requires_consent": True,
            "consent_acknowledged": False,
            "allowed": False,
            "notice": (
                f"Blocked: sensitive scan type '{normalized}' requires explicit "
                "authorization consent before execution."
            ),
        }

    return {
        "requires_consent": True,
        "consent_acknowledged": False,
        "allowed": True,
        "notice": (
            f"Advisory: sensitive scan type '{normalized}' targets personal identifiers; "
            "ensure lawful authorization is documented."
        ),
    }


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
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.executescript(_SCHEMA_SQL)
    return conn


def _utc_now() -> datetime:
    """Return current UTC datetime."""
    return datetime.now(timezone.utc)


def _format_utc_iso(dt: datetime) -> str:
    """Format a datetime as a UTC ISO-8601 string with microsecond precision."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _parse_iso_utc(iso_str: str) -> datetime:
    """Parse an ISO-8601 timestamp string into a timezone-aware UTC datetime."""
    raw = str(iso_str).strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    """Convert a retention_policies row into a plain dictionary."""
    return {
        "investigation_id": str(row["investigation_id"]),
        "retention_days": int(row["retention_days"]),
        "created_at": str(row["created_at"]),
        "updated_at": str(row["updated_at"]),
        "expires_at": str(row["expires_at"]),
    }


def set_case_retention(
    investigation_id: str,
    retention_days: int,
    db_path: str | None = None,
) -> dict[str, Any]:
    """Set or update the retention policy for an investigation."""
    if not investigation_id or not str(investigation_id).strip():
        raise ValueError("investigation_id must be a non-empty string")
    if isinstance(retention_days, bool) or not isinstance(retention_days, int):
        raise ValueError("retention_days must be an integer")
    if not (MIN_RETENTION_DAYS <= retention_days <= MAX_RETENTION_DAYS):
        raise ValueError(
            f"retention_days must be between {MIN_RETENTION_DAYS} and {MAX_RETENTION_DAYS}"
        )

    inv_id = str(investigation_id).strip()
    now_dt = _utc_now()
    now_iso = _format_utc_iso(now_dt)
    expires_iso = _format_utc_iso(now_dt + timedelta(days=retention_days))

    conn = _get_connection(db_path)
    try:
        existing = conn.execute(
            "SELECT created_at FROM retention_policies WHERE investigation_id = ?",
            (inv_id,),
        ).fetchone()
        created_at = str(existing["created_at"]) if existing else now_iso

        conn.execute(
            """
            INSERT INTO retention_policies (
                investigation_id, retention_days, created_at, updated_at, expires_at
            ) VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(investigation_id) DO UPDATE SET
                retention_days = excluded.retention_days,
                updated_at = excluded.updated_at,
                expires_at = excluded.expires_at
            """,
            (inv_id, retention_days, created_at, now_iso, expires_iso),
        )
        conn.commit()
        return {
            "investigation_id": inv_id,
            "retention_days": retention_days,
            "created_at": created_at,
            "updated_at": now_iso,
            "expires_at": expires_iso,
        }
    finally:
        conn.close()


def get_case_retention(
    investigation_id: str,
    db_path: str | None = None,
) -> dict[str, Any] | None:
    """Retrieve the retention policy for an investigation, or None if not set."""
    if not investigation_id or not str(investigation_id).strip():
        return None
    inv_id = str(investigation_id).strip()

    conn = _get_connection(db_path)
    try:
        row = conn.execute(
            """
            SELECT investigation_id, retention_days, created_at, updated_at, expires_at
            FROM retention_policies
            WHERE investigation_id = ?
            """,
            (inv_id,),
        ).fetchone()
        return _row_to_dict(row) if row is not None else None
    finally:
        conn.close()


def find_expired_cases(
    now_iso: str | None = None,
    db_path: str | None = None,
) -> list[str]:
    """Return a list of investigation IDs whose retention policy has expired."""
    cutoff_dt = _parse_iso_utc(now_iso) if now_iso else _utc_now()

    conn = _get_connection(db_path)
    try:
        rows = conn.execute(
            """
            SELECT investigation_id, expires_at
            FROM retention_policies
            ORDER BY expires_at ASC, investigation_id ASC
            """
        ).fetchall()
    finally:
        conn.close()

    expired: list[str] = []
    for row in rows:
        try:
            expires_dt = _parse_iso_utc(row["expires_at"])
        except ValueError:
            continue
        if expires_dt <= cutoff_dt:
            expired.append(str(row["investigation_id"]))
    return expired


def _record_purge_audit(
    investigation_id: str,
    purged_at_iso: str,
    db_path: str | None = None,
) -> None:
    """Record a purge event in core.audit if available."""
    try:
        from core.audit import record_audit_event
    except ImportError:
        return

    try:
        record_audit_event(
            investigation_id=investigation_id,
            action="case_retention_purged",
            actor="retention_policy",
            target_type="investigation",
            target_value=investigation_id,
            details={"purged_at": purged_at_iso, "reason": "retention_expired"},
            db_path=db_path,
        )
    except Exception:
        pass


def purge_expired_cases(
    now_iso: str | None = None,
    db_path: str | None = None,
) -> list[str]:
    """Delete expired retention policies and matching investigations, returning purged IDs."""
    purged_at_iso = _format_utc_iso(_parse_iso_utc(now_iso)) if now_iso else _format_utc_iso(_utc_now())
    expired_ids = find_expired_cases(now_iso=purged_at_iso, db_path=db_path)
    if not expired_ids:
        return []

    conn = _get_connection(db_path)
    try:
        has_investigations = (
            conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='investigations'"
            ).fetchone()
            is not None
        )
        for inv_id in expired_ids:
            conn.execute(
                "DELETE FROM retention_policies WHERE investigation_id = ?",
                (inv_id,),
            )
            if has_investigations:
                conn.execute(
                    "DELETE FROM investigations WHERE id = ?",
                    (inv_id,),
                )
        conn.commit()
    finally:
        conn.close()

    for inv_id in expired_ids:
        _record_purge_audit(inv_id, purged_at_iso, db_path=db_path)

    return expired_ids
