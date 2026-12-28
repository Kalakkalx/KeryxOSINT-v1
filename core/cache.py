"""Section 033 — TTL Public Response Cache.

Provides a thread-safe in-memory LRU/TTL cache with optional SQLite
persistence for public OSINT responses, automatically redacting secrets
via ``core.privacy.redact_dict`` before storage.
"""

from __future__ import annotations

import copy
import json
import os
import sqlite3
import threading
import time
from collections import OrderedDict
from typing import Any

try:
    from core.privacy import redact_dict
except ImportError:  # pragma: no cover - package-qualified fallback
    try:
        from .privacy import redact_dict
    except ImportError:
        redact_dict = None  # type: ignore[assignment]


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS public_response_cache (
    source TEXT NOT NULL,
    identifier TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    collected_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    PRIMARY KEY (source, identifier)
);
CREATE INDEX IF NOT EXISTS idx_public_response_cache_expires
    ON public_response_cache (expires_at);
"""


class PublicResponseCache:
    """Thread-safe LRU + TTL cache with optional SQLite persistence."""

    def __init__(
        self,
        max_entries: int = 2048,
        default_ttl_seconds: int = 3600,
        db_path: str | os.PathLike[str] | None = None,
    ) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        self.max_entries = int(max_entries)
        self.default_ttl_seconds = int(default_ttl_seconds)
        self.db_path = os.fspath(db_path) if db_path is not None else None

        self._lock = threading.RLock()
        self._store: OrderedDict[tuple[str, str], dict[str, Any]] = OrderedDict()
        self._hits = 0
        self._misses = 0
        self._memory_conn: sqlite3.Connection | None = None

        if self.db_path is not None:
            self._init_db()

    def _connect(self) -> tuple[sqlite3.Connection, bool]:
        """Return (connection, should_close)."""
        if self.db_path == ":memory:":
            if self._memory_conn is None:
                self._memory_conn = sqlite3.connect(":memory:", check_same_thread=False)
            return self._memory_conn, False
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        return conn, True

    def _init_db(self) -> None:
        if self.db_path and self.db_path != ":memory:":
            parent = os.path.dirname(os.path.abspath(self.db_path))
            if parent:
                os.makedirs(parent, exist_ok=True)
        with self._lock:
            conn, should_close = self._connect()
            try:
                with conn:
                    conn.executescript(_SCHEMA_SQL)
            finally:
                if should_close:
                    conn.close()

    def _put_memory(self, key: tuple[str, str], entry: dict[str, Any]) -> None:
        self._store[key] = entry
        self._store.move_to_end(key)
        while len(self._store) > self.max_entries:
            self._store.popitem(last=False)

    @staticmethod
    def _sanitize_payload(payload: dict[str, Any]) -> dict[str, Any]:
        if redact_dict is not None:
            sanitized = redact_dict(payload)
            if isinstance(sanitized, dict):
                return sanitized
        return copy.deepcopy(payload)

    def get(self, source: str, identifier: str) -> dict[str, Any] | None:
        """Return cached payload if present and not expired; update hit/miss counters."""
        key = (str(source), str(identifier))
        now = time.time()

        with self._lock:
            entry = self._store.get(key)
            if entry is not None:
                if now < entry["expires_at"]:
                    self._store.move_to_end(key)
                    self._hits += 1
                    return copy.deepcopy(entry["payload"])
                # Expired in memory
                self._store.pop(key, None)
                if self.db_path is not None:
                    self._delete_db_entry(key[0], key[1])
                self._misses += 1
                return None

            if self.db_path is not None:
                db_entry = self._load_db_entry(key[0], key[1])
                if db_entry is not None:
                    if now < db_entry["expires_at"]:
                        self._put_memory(key, db_entry)
                        self._hits += 1
                        return copy.deepcopy(db_entry["payload"])
                    self._delete_db_entry(key[0], key[1])

            self._misses += 1
            return None

    def set(
        self,
        source: str,
        identifier: str,
        payload: dict[str, Any],
        ttl_seconds: int = 3600,
    ) -> None:
        """Store a redacted copy of ``payload`` with ``collected_at`` and ``expires_at``."""
        if not isinstance(payload, dict):
            raise TypeError("payload must be a dict")

        key = (str(source), str(identifier))
        ttl = int(ttl_seconds) if ttl_seconds is not None else self.default_ttl_seconds
        collected_at = time.time()
        expires_at = collected_at + ttl
        safe_payload = self._sanitize_payload(payload)

        entry: dict[str, Any] = {
            "payload": safe_payload,
            "collected_at": collected_at,
            "expires_at": expires_at,
        }

        with self._lock:
            self._put_memory(key, entry)
            if self.db_path is not None:
                self._save_db_entry(
                    key[0],
                    key[1],
                    safe_payload,
                    collected_at,
                    expires_at,
                )

    def invalidate(self, source: str, identifier: str | None = None) -> int:
        """Remove cached entries for ``source`` (or a specific ``identifier``)."""
        src = str(source)
        ident = str(identifier) if identifier is not None else None

        with self._lock:
            mem_removed = 0
            if ident is not None:
                if (src, ident) in self._store:
                    self._store.pop((src, ident), None)
                    mem_removed = 1
            else:
                keys_to_delete = [k for k in self._store if k[0] == src]
                for k in keys_to_delete:
                    self._store.pop(k, None)
                mem_removed = len(keys_to_delete)

            if self.db_path is None:
                return mem_removed

            db_removed = self._delete_db_source(src, ident)
            return max(mem_removed, db_removed)

    def purge_expired(self) -> int:
        """Remove all expired entries from memory and SQLite, returning count purged."""
        now = time.time()
        with self._lock:
            expired_keys = [
                k for k, v in self._store.items() if now >= v["expires_at"]
            ]
            for k in expired_keys:
                self._store.pop(k, None)
            mem_purged = len(expired_keys)

            if self.db_path is None:
                return mem_purged

            db_purged = self._purge_db_expired(now)
            return max(mem_purged, db_purged)

    def stats(self) -> dict[str, int | float]:
        """Return cache statistics: entries, hits, misses, hit_rate."""
        with self._lock:
            if self.db_path is not None:
                entries = self._count_db_entries()
            else:
                entries = len(self._store)
            hits = self._hits
            misses = self._misses
            total = hits + misses
            hit_rate = round(hits / total, 4) if total > 0 else 0.0
            return {
                "entries": entries,
                "hits": hits,
                "misses": misses,
                "hit_rate": hit_rate,
            }

    def clear(self) -> None:
        """Clear all cached entries and reset hit/miss counters."""
        with self._lock:
            self._store.clear()
            self._hits = 0
            self._misses = 0
            if self.db_path is not None:
                conn, should_close = self._connect()
                try:
                    with conn:
                        conn.execute("DELETE FROM public_response_cache")
                finally:
                    if should_close:
                        conn.close()

    def _load_db_entry(self, source: str, identifier: str) -> dict[str, Any] | None:
        conn, should_close = self._connect()
        try:
            row = conn.execute(
                """
                SELECT payload_json, collected_at, expires_at
                FROM public_response_cache
                WHERE source = ? AND identifier = ?
                """,
                (source, identifier),
            ).fetchone()
            if row is None:
                return None
            payload_json, collected_at, expires_at = row
            return {
                "payload": json.loads(payload_json),
                "collected_at": float(collected_at),
                "expires_at": float(expires_at),
            }
        finally:
            if should_close:
                conn.close()

    def _save_db_entry(
        self,
        source: str,
        identifier: str,
        payload: dict[str, Any],
        collected_at: float,
        expires_at: float,
    ) -> None:
        payload_json = json.dumps(payload, default=str)
        conn, should_close = self._connect()
        try:
            with conn:
                conn.execute(
                    """
                    INSERT INTO public_response_cache (
                        source, identifier, payload_json, collected_at, expires_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(source, identifier) DO UPDATE SET
                        payload_json = excluded.payload_json,
                        collected_at = excluded.collected_at,
                        expires_at = excluded.expires_at
                    """,
                    (source, identifier, payload_json, collected_at, expires_at),
                )
        finally:
            if should_close:
                conn.close()

    def _delete_db_entry(self, source: str, identifier: str) -> int:
        conn, should_close = self._connect()
        try:
            with conn:
                cur = conn.execute(
                    "DELETE FROM public_response_cache WHERE source = ? AND identifier = ?",
                    (source, identifier),
                )
                return cur.rowcount or 0
        finally:
            if should_close:
                conn.close()

    def _delete_db_source(self, source: str, identifier: str | None) -> int:
        conn, should_close = self._connect()
        try:
            with conn:
                if identifier is not None:
                    cur = conn.execute(
                        "DELETE FROM public_response_cache WHERE source = ? AND identifier = ?",
                        (source, identifier),
                    )
                else:
                    cur = conn.execute(
                        "DELETE FROM public_response_cache WHERE source = ?",
                        (source,),
                    )
                return cur.rowcount or 0
        finally:
            if should_close:
                conn.close()

    def _purge_db_expired(self, now: float) -> int:
        conn, should_close = self._connect()
        try:
            with conn:
                cur = conn.execute(
                    "DELETE FROM public_response_cache WHERE expires_at <= ?",
                    (now,),
                )
                return cur.rowcount or 0
        finally:
            if should_close:
                conn.close()

    def _count_db_entries(self) -> int:
        conn, should_close = self._connect()
        try:
            row = conn.execute("SELECT COUNT(*) FROM public_response_cache").fetchone()
            return int(row[0]) if row else 0
        finally:
            if should_close:
                conn.close()


public_cache = PublicResponseCache()
