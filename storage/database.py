import os
import json
import re
import sqlite3
from core.evidence import observation_integrity, seal_observations
import logging
from datetime import datetime

logger = logging.getLogger("KeryxOSINT_storage_db")

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "KeryxOSINT.db")
RESET_SENTINEL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".vault_reset_v4")


def get_db_connection() -> sqlite3.Connection:
    """Creates a SQLite connection with WAL mode enabled and Row factory."""
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def _extract_fts_fields(dossier_data: dict, notes: str = "") -> tuple[str, str, str]:
    """Build compact (emails, bios, cards_text) strings for SQLite FTS5 indexing."""
    if not isinstance(dossier_data, dict):
        return ("", "", str(notes or ""))
    emails: list[str] = []
    bios: list[str] = []
    cards: list[str] = []

    for em in dossier_data.get("registered_emails") or []:
        if isinstance(em, dict) and em.get("email"):
            emails.append(str(em["email"]))
        elif em:
            emails.append(str(em))
    for em in (dossier_data.get("discovered_emails_and_links") or {}).get("emails") or []:
        if em:
            emails.append(str(em))
    for em in (dossier_data.get("identity_dossier") or {}).get("associated_emails") or []:
        if em:
            emails.append(str(em))

    ab_sum = (dossier_data.get("about_briefing") or {}).get("summary")
    if ab_sum:
        bios.append(str(ab_sum)[:1000])

    for m in dossier_data.get("matches") or []:
        if len(cards) >= 120:
            break
        if not isinstance(m, dict) or m.get("is_dismissed") or m.get("dismissed"):
            continue
        ids = m.get("ids_data") if isinstance(m.get("ids_data"), dict) else {}
        cards.append(" ".join(str(x) for x in (
            m.get("platform"), m.get("category"), m.get("title"), m.get("url"), m.get("handle")
        ) if x))
        for k in ("email", "linked_email", "recovery_email"):
            if ids.get(k):
                emails.append(str(ids[k]))
        for k in ("bio", "headline", "summary", "about", "fullname", "name", "location", "company"):
            if ids.get(k):
                bios.append(str(ids[k])[:300])

    return (
        " ".join(dict.fromkeys(emails))[:4000],
        " ".join(bios)[:12000],
        " | ".join(cards)[:12000],
    )


def _upsert_vault_fts(
    conn: sqlite3.Connection,
    investigation_id: str,
    target_query: str,
    scan_type: str,
    dossier_data: dict,
    notes: str = "",
) -> None:
    """Upsert an investigation's searchable text into the SQLite FTS5 virtual table."""
    try:
        emails_s, bios_s, cards_s = _extract_fts_fields(dossier_data, notes)
        conn.execute("DELETE FROM vault_fts WHERE investigation_id = ?", (investigation_id,))
        conn.execute(
            "INSERT INTO vault_fts (investigation_id, target_query, scan_type, emails, bios, cards_text, notes) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (investigation_id, str(target_query or ""), str(scan_type or ""), emails_s, bios_s, cards_s, str(notes or "")),
        )
    except Exception as exc:
        logger.debug(f"FTS5 upsert skipped: {exc}")


def init_db():
    """Initializes the SQLite schema with WAL mode, jobs queue, evidence log, and proper indexes."""
    conn = get_db_connection()
    with conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS investigations (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                target_query TEXT NOT NULL,
                scan_type TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                started_at TEXT,
                finished_at TEXT,
                duration_ms INTEGER DEFAULT 0,
                cpu_percent REAL DEFAULT 0.0,
                memory_mb REAL DEFAULT 0.0,
                total_found INTEGER DEFAULT 0,
                total_checked INTEGER DEFAULT 0,
                status TEXT NOT NULL,
                notes TEXT DEFAULT '',
                tags TEXT DEFAULT ''
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS dossiers (
                investigation_id TEXT PRIMARY KEY,
                dossier_json TEXT NOT NULL,
                FOREIGN KEY (investigation_id) REFERENCES investigations (id) ON DELETE CASCADE
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS evidence_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                investigation_id TEXT NOT NULL,
                source_platform TEXT NOT NULL,
                evidence_url TEXT NOT NULL,
                sha256_hash TEXT NOT NULL,
                local_path TEXT DEFAULT '',
                captured_at TEXT NOT NULL,
                archived_snapshot_url TEXT DEFAULT '',
                file_size INTEGER DEFAULT 0,
                exif_json TEXT DEFAULT '{}',
                status TEXT DEFAULT 'verified',
                FOREIGN KEY (investigation_id) REFERENCES investigations (id) ON DELETE CASCADE
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS jobs (
                task_id TEXT PRIMARY KEY,
                target_query TEXT NOT NULL,
                scan_type TEXT NOT NULL,
                current_stage TEXT NOT NULL,
                next_stage TEXT NOT NULL,
                state TEXT NOT NULL,
                status TEXT NOT NULL,
                progress REAL DEFAULT 0.0,
                cancel_requested INTEGER DEFAULT 0,
                created_at TEXT NOT NULL,
                started_at TEXT,
                finished_at TEXT,
                duration_ms INTEGER DEFAULT 0,
                error TEXT
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS visited_entities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                investigation_id TEXT NOT NULL,
                entity_type TEXT NOT NULL,
                entity_value TEXT NOT NULL,
                visited_at TEXT NOT NULL,
                UNIQUE(investigation_id, entity_type, entity_value)
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS match_overrides (
                investigation_id TEXT NOT NULL,
                url TEXT NOT NULL,
                action TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (investigation_id, url)
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS excluded_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                investigation_id TEXT NOT NULL,
                item_type TEXT NOT NULL,
                item_value TEXT NOT NULL,
                excluded_at TEXT NOT NULL,
                UNIQUE(investigation_id, item_type, item_value)
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS keyword_pivots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                investigation_id TEXT NOT NULL,
                keyword TEXT NOT NULL,
                entity_type TEXT DEFAULT 'general',
                score REAL DEFAULT 0.0,
                occurrences INTEGER DEFAULT 1,
                status TEXT DEFAULT 'active',
                created_at TEXT NOT NULL,
                UNIQUE(investigation_id, keyword)
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS pinned_cards (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                scan_id TEXT DEFAULT '',
                module TEXT NOT NULL,
                identifier TEXT NOT NULL DEFAULT '',
                url TEXT NOT NULL DEFAULT '',
                is_pinned INTEGER DEFAULT 1,
                card_json TEXT NOT NULL DEFAULT '{}',
                updated_at TEXT NOT NULL,
                UNIQUE(target, module, identifier, url)
            )
        """)

        # Dynamic column migrations for existing databases
        cursor = conn.execute("PRAGMA table_info(investigations)")
        existing_cols = {row["name"] for row in cursor.fetchall()}
        col_defs = {
            "started_at": "TEXT",
            "finished_at": "TEXT",
            "duration_ms": "INTEGER DEFAULT 0",
            "cpu_percent": "REAL DEFAULT 0.0",
            "memory_mb": "REAL DEFAULT 0.0",
            "total_found": "INTEGER DEFAULT 0",
            "total_checked": "INTEGER DEFAULT 0",
            "status": "TEXT DEFAULT 'COMPLETED'",
            "notes": "TEXT DEFAULT ''",
            "tags": "TEXT DEFAULT ''",
            "parent_id": "TEXT DEFAULT NULL",
            "discovered_via": "TEXT DEFAULT ''"
        }
        for col_name, col_type in col_defs.items():
            if col_name not in existing_cols:
                try:
                    conn.execute(f"ALTER TABLE investigations ADD COLUMN {col_name} {col_type}")
                except Exception as ex:
                    logger.warning(f"Could not add column {col_name} to investigations: {ex}")

        # Dynamic migrations for jobs table if needed
        cursor = conn.execute("PRAGMA table_info(jobs)")
        job_cols = {row["name"] for row in cursor.fetchall()}
        job_col_defs = {
            "started_at": "TEXT",
            "finished_at": "TEXT",
            "duration_ms": "INTEGER DEFAULT 0",
            "error": "TEXT",
            "cancel_requested": "INTEGER DEFAULT 0",
            "parent_task_id": "TEXT DEFAULT NULL",
            "discovered_via": "TEXT DEFAULT ''"
        }
        for col_name, col_type in job_col_defs.items():
            if col_name not in job_cols:
                try:
                    conn.execute(f"ALTER TABLE jobs ADD COLUMN {col_name} {col_type}")
                except Exception as ex:
                    logger.warning(f"Could not add column {col_name} to jobs: {ex}")

        # Indexes for fast lookup & join performance
        conn.execute("CREATE INDEX IF NOT EXISTS idx_investigations_created ON investigations (created_at DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_evidence_investigation ON evidence_log (investigation_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_evidence_hash ON evidence_log (sha256_hash)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_jobs_state ON jobs (state)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_visited_lookup ON visited_entities (investigation_id, entity_type, entity_value)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_overrides_lookup ON match_overrides (investigation_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_excluded_items ON excluded_items (investigation_id, item_value)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_keyword_pivots ON keyword_pivots (investigation_id, status)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_pinned_cards_target ON pinned_cards (target, is_pinned)")

        try:
            conn.execute("""
                CREATE VIRTUAL TABLE IF NOT EXISTS vault_fts USING fts5(
                    investigation_id UNINDEXED,
                    target_query,
                    scan_type,
                    emails,
                    bios,
                    cards_text,
                    notes,
                    tokenize='porter unicode61'
                )
            """)
            fts_cnt = conn.execute("SELECT COUNT(*) FROM vault_fts").fetchone()[0]
            if fts_cnt == 0:
                rows_to_idx = conn.execute("""
                    SELECT i.id, i.target_query, i.scan_type, i.notes, d.dossier_json
                    FROM investigations i
                    LEFT JOIN dossiers d ON i.id = d.investigation_id
                """).fetchall()
                for row in rows_to_idx:
                    try:
                        d_obj = json.loads(row["dossier_json"]) if row["dossier_json"] else {}
                    except Exception:
                        d_obj = {}
                    _upsert_vault_fts(conn, row["id"], row["target_query"], row["scan_type"], d_obj, row["notes"] or "")
        except Exception as fts_ex:
            logger.debug(f"FTS5 setup notice: {fts_ex}")

    conn.close()
    logger.info(f"KeryxOSINT storage database initialized (WAL mode) at: {DB_PATH}")


def _update_reviewed_dossier(conn: sqlite3.Connection, investigation_id: str, dossier: dict) -> None:
    """Refresh the search projection on the same connection as the review decision."""
    conn.execute(
        "UPDATE dossiers SET dossier_json = ? WHERE investigation_id = ?",
        (json.dumps(dossier), investigation_id),
    )
    row = conn.execute(
        "SELECT target_query, scan_type, notes FROM investigations WHERE id = ?",
        (investigation_id,),
    ).fetchone()
    if row:
        _upsert_vault_fts(conn, investigation_id, row["target_query"], row["scan_type"], dossier, row["notes"] or "")


def _serialize_observations(dossier: dict) -> str:
    payload = dossier.copy()
    seal_observations(payload)
    return json.dumps(payload)


def save_investigation(
    task_id: str,
    query: str,
    scan_type: str,
    dossier_data: dict,
    status: str = "COMPLETED",
    started_at: str = None,
    finished_at: str = None,
    duration_ms: int = 0,
    cpu_percent: float = 0.0,
    memory_mb: float = 0.0,
    parent_id: str = None,
    discovered_via: str = ""
):
    """Persists or updates an investigation dossier and telemetry."""
    init_db()
    conn = get_db_connection()
    now_iso = datetime.utcnow().isoformat() + "Z"

    matches = dossier_data.get("matches", [])
    total_found = len(matches)
    total_checked = dossier_data.get("total_checked", 0)
    title = f"{scan_type.upper()}: {query}"
    effective_parent = parent_id or dossier_data.get("parent_id") or dossier_data.get("parent_scan_id")
    effective_via = discovered_via or dossier_data.get("discovered_via", "")

    with conn:
        conn.execute("""
            INSERT INTO investigations (
                id, title, target_query, scan_type, created_at, updated_at,
                started_at, finished_at, duration_ms, cpu_percent, memory_mb,
                total_found, total_checked, status, parent_id, discovered_via
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                updated_at = excluded.updated_at,
                finished_at = excluded.finished_at,
                duration_ms = excluded.duration_ms,
                cpu_percent = excluded.cpu_percent,
                memory_mb = excluded.memory_mb,
                total_found = excluded.total_found,
                total_checked = excluded.total_checked,
                status = excluded.status,
                parent_id = COALESCE(excluded.parent_id, investigations.parent_id),
                discovered_via = CASE WHEN excluded.discovered_via != '' THEN excluded.discovered_via ELSE investigations.discovered_via END
        """, (
            task_id, title, query, scan_type, now_iso, now_iso,
            started_at or now_iso, finished_at or now_iso, duration_ms,
            cpu_percent, memory_mb, total_found, total_checked, status,
            effective_parent, effective_via
        ))

        conn.execute("""
            INSERT INTO dossiers (investigation_id, dossier_json)
            VALUES (?, ?)
            ON CONFLICT(investigation_id) DO UPDATE SET
                dossier_json = excluded.dossier_json
        """, (task_id, _serialize_observations(dossier_data)))

        note_row = conn.execute("SELECT notes FROM investigations WHERE id = ?", (task_id,)).fetchone()
        _upsert_vault_fts(conn, task_id, query, scan_type, dossier_data, note_row["notes"] if note_row else "")

    conn.close()


def list_investigations(limit: int = 50) -> list[dict]:
    """Retrieves saved investigations ordered by most recent."""
    init_db()
    conn = get_db_connection()
    try:
        cursor = conn.execute("""
            SELECT id, title, target_query, scan_type, created_at, updated_at,
                   duration_ms, cpu_percent, memory_mb, total_found, total_checked,
                   status, notes, tags
            FROM investigations
            ORDER BY created_at DESC
            LIMIT ?
        """, (limit,))
        rows = [dict(row) for row in cursor.fetchall()]
    except Exception as ex:
        logger.warning(f"Fallback query in list_investigations due to schema variance: {ex}")
        try:
            cursor = conn.execute("SELECT * FROM investigations ORDER BY created_at DESC LIMIT ?", (limit,))
            rows = [dict(row) for row in cursor.fetchall()]
        except Exception as inner_ex:
            logger.error(f"Failed to query investigations: {inner_ex}")
            rows = []
    finally:
        conn.close()
    return rows


def get_investigation_dossier(investigation_id: str) -> dict | None:
    """Retrieves specific investigation metadata and its full dossier JSON."""
    init_db()
    conn = get_db_connection()
    cursor = conn.execute("""
        SELECT i.*, d.dossier_json
        FROM investigations i
        LEFT JOIN dossiers d ON i.id = d.investigation_id
        WHERE i.id = ?
    """, (investigation_id,))
    row = cursor.fetchone()
    conn.close()
    if not row:
        return None

    res = dict(row)
    if res.get("dossier_json"):
        try:
            res["dossier"] = json.loads(res["dossier_json"])
            res["observation_integrity"] = observation_integrity(res["dossier"])
        except Exception:
            res["dossier"] = {}
        del res["dossier_json"]
    return res


def update_investigation_notes(investigation_id: str, notes: str, tags: str = None) -> bool:
    """Updates investigator notes and tags for a case."""
    init_db()
    conn = get_db_connection()
    with conn:
        if tags is not None:
            conn.execute("""
                UPDATE investigations SET notes = ?, tags = ?, updated_at = ?
                WHERE id = ?
            """, (notes, tags, datetime.utcnow().isoformat() + "Z", investigation_id))
        else:
            conn.execute("""
                UPDATE investigations SET notes = ?, updated_at = ?
                WHERE id = ?
            """, (notes, datetime.utcnow().isoformat() + "Z", investigation_id))
        try:
            conn.execute("UPDATE vault_fts SET notes = ? WHERE investigation_id = ?", (notes, investigation_id))
        except Exception:
            pass
    conn.close()
    return True


def delete_investigation(investigation_id: str) -> bool:
    """Permanently deletes an investigation from the local vault."""
    init_db()
    conn = get_db_connection()
    with conn:
        conn.execute("DELETE FROM evidence_log WHERE investigation_id = ?", (investigation_id,))
        conn.execute("DELETE FROM dossiers WHERE investigation_id = ?", (investigation_id,))
        conn.execute("DELETE FROM visited_entities WHERE investigation_id = ?", (investigation_id,))
        conn.execute("DELETE FROM match_overrides WHERE investigation_id = ?", (investigation_id,))
        conn.execute("DELETE FROM excluded_items WHERE investigation_id = ?", (investigation_id,))
        conn.execute("DELETE FROM keyword_pivots WHERE investigation_id = ?", (investigation_id,))
        conn.execute("DELETE FROM investigations WHERE id = ?", (investigation_id,))
        conn.execute("DELETE FROM jobs WHERE task_id = ?", (investigation_id,))
        try:
            conn.execute("DELETE FROM vault_fts WHERE investigation_id = ?", (investigation_id,))
        except Exception:
            pass
    conn.close()
    return True


def clear_all_investigations() -> bool:
    """Permanently deletes ALL investigations, dossiers, evidence logs, and jobs from the local vault."""
    init_db()
    conn = get_db_connection()
    with conn:
        conn.execute("DELETE FROM evidence_log")
        conn.execute("DELETE FROM dossiers")
        conn.execute("DELETE FROM visited_entities")
        conn.execute("DELETE FROM match_overrides")
        conn.execute("DELETE FROM excluded_items")
        conn.execute("DELETE FROM keyword_pivots")
        conn.execute("DELETE FROM pinned_cards")
        try:
            conn.execute("DELETE FROM vault_fts")
        except Exception:
            pass
        conn.execute("DELETE FROM investigations")
        conn.execute("DELETE FROM jobs")
    try:
        conn.isolation_level = None
        conn.execute("VACUUM")
    except Exception as e:
        logger.debug(f"VACUUM notice: {e}")
    finally:
        conn.close()
    return True


def set_match_action(investigation_id: str, url: str, action: str) -> bool:
    """Pins or dismisses a profile match in SQLite and updates the dossier JSON."""
    init_db()
    conn = get_db_connection()
    now_iso = datetime.utcnow().isoformat() + "Z"
    action_clean = action.lower().strip()

    with conn:
        if action_clean in ("pin", "dismiss"):
            conn.execute("""
                INSERT INTO match_overrides (investigation_id, url, action, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(investigation_id, url) DO UPDATE SET
                    action = excluded.action,
                    created_at = excluded.created_at
            """, (investigation_id, url, action_clean, now_iso))
        elif action_clean in ("unpin", "undismiss", "reset"):
            conn.execute("""
                DELETE FROM match_overrides WHERE investigation_id = ? AND url = ?
            """, (investigation_id, url))

        # Also reflect in dossiers table
        cursor = conn.execute("SELECT dossier_json FROM dossiers WHERE investigation_id = ?", (investigation_id,))
        row = cursor.fetchone()
        matched_card_for_pin = None
        if row and row["dossier_json"]:
            try:
                dossier = json.loads(row["dossier_json"])
                matches = dossier.get("matches", [])
                for m in matches:
                    m_url = m.get("url", "")
                    m_norm = m.get("normalized_url", "")
                    if m_url == url or m_norm == url or url in (m_url, m_norm):
                        if action_clean == "pin":
                            m["is_pinned"] = True
                            m["pinned"] = True
                            m["is_dismissed"] = False
                            matched_card_for_pin = dict(m)
                        elif action_clean == "dismiss":
                            m["is_dismissed"] = True
                            m["is_pinned"] = False
                            m["pinned"] = False
                        elif action_clean == "unpin":
                            m["is_pinned"] = False
                            m["pinned"] = False
                            matched_card_for_pin = dict(m)
                        elif action_clean == "undismiss":
                            m["is_dismissed"] = False
                _update_reviewed_dossier(conn, investigation_id, dossier)
            except Exception as e:
                logger.debug(f"Could not update match state in dossier JSON: {e}")

        # Sync pin state into target-scoped pinned_cards table
        if action_clean in ("pin", "unpin"):
            inv_row = conn.execute("SELECT target_query FROM investigations WHERE id = ?", (investigation_id,)).fetchone()
            target_q = inv_row["target_query"] if inv_row else ""
            if target_q:
                norm_t = _normalize_pin_target(target_q)
                card_payload = matched_card_for_pin or {"url": url, "platform": "OSINT", "identifier": norm_t}
                c_mod, c_ident, c_url = _canonical_pin_key(card_payload, norm_t)
                card_payload["is_pinned"] = (action_clean == "pin")
                card_payload["pinned"] = (action_clean == "pin")
                conn.execute("""
                    INSERT INTO pinned_cards (target, scan_id, module, identifier, url, is_pinned, card_json, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(target, module, identifier, url) DO UPDATE SET
                        scan_id = excluded.scan_id,
                        is_pinned = excluded.is_pinned,
                        card_json = excluded.card_json,
                        updated_at = excluded.updated_at
                """, (norm_t, investigation_id, c_mod, c_ident, c_url, 1 if action_clean == "pin" else 0, json.dumps(card_payload), now_iso))

    conn.close()
    return True


def _normalize_pin_target(target: str) -> str:
    return str(target or "").strip().lower().lstrip("@")


def _canonical_pin_key(card: dict, fallback_target: str = "") -> tuple[str, str, str]:
    if not isinstance(card, dict):
        return ("osint", _normalize_pin_target(fallback_target), "")
    ids = card.get("ids_data") if isinstance(card.get("ids_data"), dict) else (
        card.get("data") if isinstance(card.get("data"), dict) else {}
    )
    mod = str(card.get("module") or card.get("platform") or "osint").strip().lower()
    ident = str(
        card.get("identifier")
        or card.get("handle")
        or ids.get("username")
        or ids.get("email")
        or fallback_target
        or ""
    ).strip().lower()
    url = str(card.get("url") or card.get("normalized_url") or "").strip()
    return (mod, ident, url)


def pin_or_unpin_card(target: str, card: dict, pinned: bool = True, scan_id: str = "") -> dict:
    """Persistently pin or unpin a result card keyed by normalized target and canonical (module, identifier, url)."""
    init_db()
    norm_t = _normalize_pin_target(target)
    card_obj = dict(card) if isinstance(card, dict) else {}
    c_mod, c_ident, c_url = _canonical_pin_key(card_obj, norm_t)
    if not norm_t and c_ident:
        norm_t = _normalize_pin_target(c_ident)

    is_pin_flag = bool(pinned)
    card_obj["is_pinned"] = is_pin_flag
    card_obj["pinned"] = is_pin_flag
    if is_pin_flag:
        card_obj["is_dismissed"] = False
    now_iso = datetime.utcnow().isoformat() + "Z"

    conn = get_db_connection()
    with conn:
        conn.execute("""
            INSERT INTO pinned_cards (target, scan_id, module, identifier, url, is_pinned, card_json, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(target, module, identifier, url) DO UPDATE SET
                scan_id = CASE WHEN excluded.scan_id != '' THEN excluded.scan_id ELSE pinned_cards.scan_id END,
                is_pinned = excluded.is_pinned,
                card_json = excluded.card_json,
                updated_at = excluded.updated_at
        """, (norm_t, str(scan_id or ""), c_mod, c_ident, c_url, 1 if is_pin_flag else 0, json.dumps(card_obj), now_iso))

        # Keep match_overrides + dossiers in sync when scan_id is present
        if scan_id and c_url:
            if is_pin_flag:
                conn.execute("""
                    INSERT INTO match_overrides (investigation_id, url, action, created_at)
                    VALUES (?, ?, 'pin', ?)
                    ON CONFLICT(investigation_id, url) DO UPDATE SET action = 'pin', created_at = excluded.created_at
                """, (scan_id, c_url, now_iso))
            else:
                conn.execute("DELETE FROM match_overrides WHERE investigation_id = ? AND url = ? AND action = 'pin'", (scan_id, c_url))

            row = conn.execute("SELECT dossier_json FROM dossiers WHERE investigation_id = ?", (scan_id,)).fetchone()
            if row and row["dossier_json"]:
                try:
                    dossier = json.loads(row["dossier_json"])
                    for m in dossier.get("matches", []):
                        m_key = _canonical_pin_key(m, norm_t)
                        if m_key == (c_mod, c_ident, c_url) or (c_url and c_url in (m.get("url"), m.get("normalized_url"))):
                            m["is_pinned"] = is_pin_flag
                            m["pinned"] = is_pin_flag
                            if is_pin_flag:
                                m["is_dismissed"] = False
                    _update_reviewed_dossier(conn, scan_id, dossier)
                except Exception as exc:
                    logger.debug(f"Could not sync pinned card into dossier: {exc}")
    conn.close()

    # Sync live in-memory task_store if active
    try:
        import sys
        scanner_mod = sys.modules.get("scanner")
        if scan_id and scanner_mod and hasattr(scanner_mod, "task_store") and hasattr(scanner_mod, "task_store_lock"):
            with scanner_mod.task_store_lock:
                task = scanner_mod.task_store.get(scan_id)
                if task and isinstance(task.get("result"), dict):
                    res = task["result"]
                    found_in_matches = False
                    for m in res.get("matches", []):
                        m_key = _canonical_pin_key(m, norm_t)
                        if m_key == (c_mod, c_ident, c_url) or (c_url and c_url in (m.get("url"), m.get("normalized_url"))):
                            m["is_pinned"] = is_pin_flag
                            m["pinned"] = is_pin_flag
                            if is_pin_flag:
                                m["is_dismissed"] = False
                            found_in_matches = True
                    if is_pin_flag and not found_in_matches and card_obj:
                        res.setdefault("matches", []).insert(0, card_obj)
                    res["pinned_cards"] = get_pinned_cards(norm_t, scan_id)
    except Exception as exc:
        logger.debug(f"Could not sync pin state in task_store: {exc}")

    return {
        "success": True,
        "target": norm_t,
        "pinned": is_pin_flag,
        "canonical_key": {"module": c_mod, "identifier": c_ident, "url": c_url},
        "pinned_cards": get_pinned_cards(norm_t, scan_id),
    }


def get_pinned_cards(target: str = "", scan_id: str = "") -> list[dict]:
    """Retrieve all actively pinned cards for a normalized target (and/or scan_id)."""
    norm_t = _normalize_pin_target(target)
    s_id = str(scan_id or "").strip()
    if not norm_t and not s_id:
        return []
    init_db()
    conn = get_db_connection()
    if norm_t and s_id:
        rows = conn.execute("""
            SELECT module, identifier, url, card_json, updated_at
            FROM pinned_cards
            WHERE is_pinned = 1 AND (target = ? OR scan_id = ?)
            ORDER BY updated_at DESC
        """, (norm_t, s_id)).fetchall()
    elif norm_t:
        rows = conn.execute("""
            SELECT module, identifier, url, card_json, updated_at
            FROM pinned_cards
            WHERE is_pinned = 1 AND target = ?
            ORDER BY updated_at DESC
        """, (norm_t,)).fetchall()
    else:
        rows = conn.execute("""
            SELECT module, identifier, url, card_json, updated_at
            FROM pinned_cards
            WHERE is_pinned = 1 AND scan_id = ?
            ORDER BY updated_at DESC
        """, (s_id,)).fetchall()
    conn.close()

    cards: list[dict] = []
    seen_keys: set[tuple[str, str, str]] = set()
    for row in rows:
        key = (str(row["module"]), str(row["identifier"]), str(row["url"]))
        if key in seen_keys:
            continue
        seen_keys.add(key)
        try:
            card_obj = json.loads(row["card_json"] or "{}")
            if not isinstance(card_obj, dict):
                card_obj = {}
        except Exception:
            card_obj = {}
        card_obj.setdefault("module", row["module"])
        card_obj.setdefault("platform", card_obj.get("platform") or row["module"].replace("_", " ").title())
        card_obj.setdefault("identifier", row["identifier"])
        if row["url"] and not card_obj.get("url"):
            card_obj["url"] = row["url"]
        card_obj["is_pinned"] = True
        card_obj["pinned"] = True
        card_obj["is_dismissed"] = False
        cards.append(card_obj)
    return cards


def get_match_actions(investigation_id: str) -> dict:
    """Returns all pinned and dismissed URLs for an investigation."""
    init_db()
    conn = get_db_connection()
    cursor = conn.execute("""
        SELECT url, action FROM match_overrides WHERE investigation_id = ?
    """, (investigation_id,))
    rows = cursor.fetchall()
    conn.close()
    pinned = []
    dismissed = []
    for r in rows:
        if r["action"] == "pin":
            pinned.append(r["url"])
        elif r["action"] == "dismiss":
            dismissed.append(r["url"])
    return {"pinned": pinned, "dismissed": dismissed}


def insert_evidence_log(
    investigation_id: str,
    source_platform: str,
    evidence_url: str,
    sha256_hash: str,
    local_path: str = "",
    archived_snapshot_url: str = "",
    file_size: int = 0,
    exif_json: str = "{}",
    status: str = "verified"
) -> int:
    """Inserts a record into the evidence_log audit trail."""
    init_db()
    conn = get_db_connection()
    now_iso = datetime.utcnow().isoformat() + "Z"
    with conn:
        cursor = conn.execute("""
            INSERT INTO evidence_log (
                investigation_id, source_platform, evidence_url, sha256_hash,
                local_path, captured_at, archived_snapshot_url, file_size, exif_json, status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            investigation_id, source_platform, evidence_url, sha256_hash,
            local_path, now_iso, archived_snapshot_url, file_size, exif_json, status
        ))
        log_id = cursor.lastrowid
    conn.close()
    return log_id


def get_evidence_logs(investigation_id: str) -> list[dict]:
    """Retrieves all evidence records captured for an investigation."""
    init_db()
    conn = get_db_connection()
    cursor = conn.execute("""
        SELECT * FROM evidence_log WHERE investigation_id = ? ORDER BY captured_at ASC
    """, (investigation_id,))
    rows = [dict(r) for r in cursor.fetchall()]
    conn.close()
    return rows


# ==============================================================================
# LOCAL JOB QUEUE PERSISTENCE (ERR-01)
# ==============================================================================
def create_job(task_id: str, query: str, scan_type: str, current_stage: str = "scan", next_stage: str = "deep"):
    init_db()
    conn = get_db_connection()
    now_iso = datetime.utcnow().isoformat() + "Z"
    with conn:
        conn.execute("""
            INSERT INTO jobs (
                task_id, target_query, scan_type, current_stage, next_stage,
                state, status, progress, cancel_requested, created_at, started_at
            )
            VALUES (?, ?, ?, ?, ?, 'PENDING', 'Job queued', 0.0, 0, ?, ?)
            ON CONFLICT(task_id) DO UPDATE SET
                current_stage = excluded.current_stage,
                next_stage = excluded.next_stage,
                state = 'PENDING',
                status = excluded.status
        """, (task_id, query, scan_type, current_stage, next_stage, now_iso, now_iso))
    conn.close()


def update_job(task_id: str, **kwargs):
    init_db()
    conn = get_db_connection()
    allowed_keys = {
        "current_stage", "next_stage", "state", "status", "progress",
        "cancel_requested", "started_at", "finished_at", "duration_ms", "error"
    }
    updates = []
    values = []
    for k, v in kwargs.items():
        if k in allowed_keys:
            updates.append(f"{k} = ?")
            values.append(v)
    if updates:
        values.append(task_id)
        with conn:
            conn.execute(f"UPDATE jobs SET {', '.join(updates)} WHERE task_id = ?", values)
    conn.close()


def get_job(task_id: str) -> dict | None:
    init_db()
    conn = get_db_connection()
    cursor = conn.execute("SELECT * FROM jobs WHERE task_id = ?", (task_id,))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None


# ==============================================================================
# VISITED ENTITIES TRACKING (RECURSIVE DEDUPLICATION)
# ==============================================================================
def add_visited_entity(investigation_id: str, entity_type: str, entity_value: str) -> bool:
    """Records an entity as visited for this investigation. Returns True if newly added, False if already visited."""
    init_db()
    conn = get_db_connection()
    now_iso = datetime.utcnow().isoformat() + "Z"
    try:
        with conn:
            conn.execute("""
                INSERT INTO visited_entities (investigation_id, entity_type, entity_value, visited_at)
                VALUES (?, ?, ?, ?)
            """, (investigation_id, entity_type.lower(), entity_value.strip().lower(), now_iso))
        conn.close()
        return True
    except sqlite3.IntegrityError:
        conn.close()
        return False


def is_entity_visited(investigation_id: str, entity_type: str, entity_value: str) -> bool:
    init_db()
    conn = get_db_connection()
    cursor = conn.execute("""
        SELECT 1 FROM visited_entities
        WHERE investigation_id = ? AND entity_type = ? AND entity_value = ?
    """, (investigation_id, entity_type.lower(), entity_value.strip().lower()))
    row = cursor.fetchone()
    conn.close()
    return bool(row)


# ==============================================================================
# RESULT EXCLUSION / PRUNING BLACKLIST (PART 1 FEATURE 1)
# ==============================================================================
def exclude_item(investigation_id: str, item_type: str, item_value: str) -> dict:
    """Soft/hard deletes an item from an active scan and records it in excluded_items blacklist."""
    init_db()
    conn = get_db_connection()
    now_iso = datetime.utcnow().isoformat() + "Z"
    clean_val = str(item_value).strip()
    clean_type = str(item_type).strip().lower()

    with conn:
        conn.execute("""
            INSERT INTO excluded_items (investigation_id, item_type, item_value, excluded_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(investigation_id, item_type, item_value) DO NOTHING
        """, (investigation_id, clean_type, clean_val, now_iso))

        # Update the persisted dossier JSON
        cursor = conn.execute("SELECT dossier_json FROM dossiers WHERE investigation_id = ?", (investigation_id,))
        row = cursor.fetchone()
        dossier = None
        remaining_matches = 0
        if row and row["dossier_json"]:
            try:
                dossier = json.loads(row["dossier_json"])
                prior_integrity = observation_integrity(dossier)
                ex_list = dossier.setdefault("excluded_items", [])
                if not any(ex.get("value") == clean_val for ex in ex_list if isinstance(ex, dict)):
                    ex_list.append({"type": clean_type, "value": clean_val, "excluded_at": now_iso})

                # 1. Prune matches / profile cards
                if clean_type in ("match", "profile", "url") or clean_val.startswith("http"):
                    dossier["matches"] = [
                        m for m in dossier.get("matches", [])
                        if m.get("url") != clean_val and m.get("normalized_url") != clean_val and str(m.get("id", "")) != clean_val
                    ]

                # 2. Prune emails
                if clean_type in ("email", "emails"):
                    p = dossier.setdefault("discovered_emails_and_links", {})
                    p["emails"] = [e for e in p.get("emails", []) if e.lower() != clean_val.lower()]
                    dossier["registered_emails"] = [
                        e for e in dossier.get("registered_emails", [])
                        if (e.get("email") if isinstance(e, dict) else str(e)).lower() != clean_val.lower()
                    ]

                # 3. Prune links
                if clean_type in ("link", "links"):
                    p = dossier.setdefault("discovered_emails_and_links", {})
                    p["links"] = [l for l in p.get("links", []) if l != clean_val]

                # 4. Prune handles
                if clean_type in ("handle", "handles"):
                    p = dossier.setdefault("discovered_emails_and_links", {})
                    h_clean = clean_val.lower().lstrip("@")
                    p["handles"] = [h for h in p.get("handles", []) if h.lower().lstrip("@") != h_clean]

                # 5. Prune keywords
                if clean_type in ("keyword", "keywords"):
                    kw_clean = clean_val.lower()
                    dossier["top_keywords"] = [
                        k for k in dossier.get("top_keywords", [])
                        if (k.get("keyword") if isinstance(k, dict) else str(k)).lower() != kw_clean
                    ]

                # 6. Prune extracted_pivots
                dossier["extracted_pivots"] = [
                    p for p in dossier.get("extracted_pivots", [])
                    if str(p.get("value", "")).lower() != clean_val.lower()
                ]

                remaining_matches = len(dossier.get("matches", []))
                dossier["total_found"] = remaining_matches

                if prior_integrity == "consistent":
                    seal_observations(dossier)
                _update_reviewed_dossier(conn, investigation_id, dossier)
                conn.execute(
                    "UPDATE investigations SET total_found = ?, updated_at = ? WHERE id = ?",
                    (remaining_matches, now_iso, investigation_id)
                )
            except Exception as e:
                logger.warning(f"Error updating dossier on exclude_item: {e}")

    conn.close()

    # Also update in-memory task_store if active
    try:
        import sys
        scanner_mod = sys.modules.get("scanner")
        if scanner_mod and hasattr(scanner_mod, "task_store") and hasattr(scanner_mod, "task_store_lock"):
            with scanner_mod.task_store_lock:
                task = scanner_mod.task_store.get(investigation_id)
                if task and "result" in task:
                    r = task["result"]
                    r_ex = r.setdefault("excluded_items", [])
                    if not any(ex.get("value") == clean_val for ex in r_ex if isinstance(ex, dict)):
                        r_ex.append({"type": clean_type, "value": clean_val, "excluded_at": now_iso})
                    if clean_type in ("match", "profile", "url") or clean_val.startswith("http"):
                        r["matches"] = [m for m in r.get("matches", []) if m.get("url") != clean_val and m.get("normalized_url") != clean_val]
                    if clean_type in ("email", "emails"):
                        p = r.setdefault("discovered_emails_and_links", {})
                        p["emails"] = [e for e in p.get("emails", []) if e.lower() != clean_val.lower()]
                    if clean_type in ("link", "links"):
                        p = r.setdefault("discovered_emails_and_links", {})
                        p["links"] = [l for l in p.get("links", []) if l != clean_val]
                    if clean_type in ("handle", "handles"):
                        p = r.setdefault("discovered_emails_and_links", {})
                        h_clean = clean_val.lower().lstrip("@")
                        p["handles"] = [h for h in p.get("handles", []) if h.lower().lstrip("@") != h_clean]
                    if clean_type in ("keyword", "keywords"):
                        kw_clean = clean_val.lower()
                        r["top_keywords"] = [k for k in r.get("top_keywords", []) if (k.get("keyword") if isinstance(k, dict) else str(k)).lower() != kw_clean]
                    r["extracted_pivots"] = [p for p in r.get("extracted_pivots", []) if str(p.get("value", "")).lower() != clean_val.lower()]
                    r["total_found"] = len(r.get("matches", []))
    except Exception as ex:
        logger.debug(f"Could not sync task_store memory on exclusion: {ex}")

    return {
        "success": True,
        "investigation_id": investigation_id,
        "item_type": clean_type,
        "item_value": clean_val,
        "remaining_matches": remaining_matches
    }


def get_excluded_items(investigation_id: str) -> set[str]:
    """Returns all excluded values for an investigation as a lowercase/normalized set."""
    if not investigation_id:
        return set()
    init_db()
    conn = get_db_connection()
    cursor = conn.execute("SELECT item_value FROM excluded_items WHERE investigation_id = ?", (investigation_id,))
    rows = cursor.fetchall()
    conn.close()
    excluded = set()
    for r in rows:
        v = str(r["item_value"]).strip()
        excluded.add(v)
        excluded.add(v.lower())
        excluded.add(v.lower().lstrip("@"))
    return excluded


def is_item_excluded(investigation_id: str, item_value: str) -> bool:
    """Checks whether an item is blacklisted/excluded from an investigation."""
    if not item_value or not investigation_id:
        return False
    excluded = get_excluded_items(investigation_id)
    v = str(item_value).strip()
    return v in excluded or v.lower() in excluded or v.lower().lstrip("@") in excluded


# ==============================================================================
# KEYWORD PIVOT TRACKING (PART 1 FEATURE 2)
# ==============================================================================
def save_keyword_pivots(investigation_id: str, keywords: list[dict]):
    """Persists extracted keywords for an investigation."""
    if not keywords or not investigation_id:
        return
    init_db()
    conn = get_db_connection()
    now_iso = datetime.utcnow().isoformat() + "Z"
    with conn:
        for kw_item in keywords:
            kw = kw_item.get("keyword") or kw_item.get("value") or ""
            if not kw:
                continue
            entity_type = kw_item.get("type", "general")
            score = float(kw_item.get("score", 0.0))
            occurrences = int(kw_item.get("occurrences", 1))
            status = kw_item.get("status", "active")
            conn.execute("""
                INSERT INTO keyword_pivots (investigation_id, keyword, entity_type, score, occurrences, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(investigation_id, keyword) DO UPDATE SET
                    score = excluded.score,
                    occurrences = excluded.occurrences,
                    entity_type = excluded.entity_type
            """, (investigation_id, kw, entity_type, score, occurrences, status, now_iso))
    conn.close()


def get_keyword_pivots(investigation_id: str) -> list[dict]:
    """Retrieves stored keyword pivots for an investigation."""
    init_db()
    conn = get_db_connection()
    cursor = conn.execute("""
        SELECT keyword, entity_type, score, occurrences, status, created_at
        FROM keyword_pivots
        WHERE investigation_id = ?
        ORDER BY score DESC, occurrences DESC
        LIMIT 20
    """, (investigation_id,))
    rows = [dict(r) for r in cursor.fetchall()]
    conn.close()
    return rows


def update_keyword_pivot_status(investigation_id: str, keyword: str, status: str) -> bool:
    """Updates status of a keyword pivot (e.g. 'scanned', 'dismissed')."""
    init_db()
    conn = get_db_connection()
    with conn:
        conn.execute("""
            UPDATE keyword_pivots SET status = ? WHERE investigation_id = ? AND keyword = ?
        """, (status.lower(), investigation_id, keyword.strip()))
    conn.close()
    return True


# ==============================================================================
# PARENT-CHILD UNIFIED SCAN MERGER (PART 1 FEATURE 2)
# ==============================================================================
def merge_child_into_parent(parent_id: str, child_dossier: dict, discovered_via: str = "") -> dict | None:
    """Appends and deduplicates child scan findings directly into parent scan's persistent record and live memory."""
    if not parent_id or not child_dossier:
        return None

    parent_inv = get_investigation_dossier(parent_id)
    if not parent_inv or not parent_inv.get("dossier"):
        logger.warning(f"Parent scan {parent_id} not found for merging child results.")
        return None

    parent_dossier = parent_inv["dossier"]
    excluded = get_excluded_items(parent_id)
    via_tag = discovered_via or child_dossier.get("discovered_via") or "Pivoted Lead"

    # 1. Merge and Deduplicate Matches
    existing_urls = {
        m.get("url"): i for i, m in enumerate(parent_dossier.get("matches", [])) if m.get("url")
    }
    existing_norm_urls = {
        m.get("normalized_url"): i for i, m in enumerate(parent_dossier.get("matches", [])) if m.get("normalized_url")
    }

    added_matches_count = 0
    for child_m in child_dossier.get("matches", []):
        url = child_m.get("url", "")
        norm_url = child_m.get("normalized_url", "")
        if not url:
            continue
        # Skip if blacklisted
        if url in excluded or norm_url in excluded:
            continue

        # Tag with discovered_via badge
        if "discovered_via" not in child_m or not child_m.get("discovered_via"):
            child_m["discovered_via"] = via_tag

        if url in existing_urls:
            idx = existing_urls[url]
            # Merge rich_profile if child has it and parent does not
            if "rich_profile" in child_m and "rich_profile" not in parent_dossier["matches"][idx]:
                parent_dossier["matches"][idx]["rich_profile"] = child_m["rich_profile"]
            if not parent_dossier["matches"][idx].get("discovered_via"):
                parent_dossier["matches"][idx]["discovered_via"] = via_tag
        elif norm_url and norm_url in existing_norm_urls:
            idx = existing_norm_urls[norm_url]
            if "rich_profile" in child_m and "rich_profile" not in parent_dossier["matches"][idx]:
                parent_dossier["matches"][idx]["rich_profile"] = child_m["rich_profile"]
        else:
            parent_dossier.setdefault("matches", []).append(child_m)
            existing_urls[url] = len(parent_dossier["matches"]) - 1
            if norm_url:
                existing_norm_urls[norm_url] = len(parent_dossier["matches"]) - 1
            added_matches_count += 1

    # 2. Merge Discovered Emails & Links
    p_disc = parent_dossier.setdefault("discovered_emails_and_links", {"emails": [], "links": [], "handles": []})
    c_disc = child_dossier.get("discovered_emails_and_links", {})

    for em in c_disc.get("emails", []):
        em_clean = em.lower().strip()
        if em_clean not in excluded and em_clean not in [x.lower() for x in p_disc.get("emails", [])]:
            p_disc.setdefault("emails", []).append(em_clean)

    for lk in c_disc.get("links", []):
        if lk not in excluded and lk not in p_disc.get("links", []):
            p_disc.setdefault("links", []).append(lk)

    for h in c_disc.get("handles", []):
        h_clean = h.lower().lstrip("@")
        if h_clean not in excluded and h_clean not in [x.lower().lstrip("@") for x in p_disc.get("handles", [])]:
            p_disc.setdefault("handles", []).append(h)

    # 3. Merge Avatars (dedup by dHash)
    existing_dhashes = {a.get("dhash") for a in parent_dossier.get("avatars", []) if isinstance(a, dict) and a.get("dhash")}
    for av in child_dossier.get("avatars", []):
        if isinstance(av, dict):
            dh = av.get("dhash")
            if dh and dh not in existing_dhashes:
                existing_dhashes.add(dh)
                parent_dossier.setdefault("avatars", []).append(av)

    # 4. Merge Web Images
    existing_img_urls = {img.get("url") for img in parent_dossier.get("web_images", []) if isinstance(img, dict) and img.get("url")}
    for img in child_dossier.get("web_images", []):
        if isinstance(img, dict) and img.get("url") and img.get("url") not in existing_img_urls:
            existing_img_urls.add(img["url"])
            parent_dossier.setdefault("web_images", []).append(img)

    # 5. Merge Extracted Pivots
    existing_pivot_vals = {str(p.get("value", "")).lower() for p in parent_dossier.get("extracted_pivots", [])}
    for piv in child_dossier.get("extracted_pivots", []):
        val = str(piv.get("value", "")).lower()
        if val and val not in excluded and val not in existing_pivot_vals:
            existing_pivot_vals.add(val)
            parent_dossier.setdefault("extracted_pivots", []).append(piv)

    # 6. Recalculate totals
    parent_dossier["total_found"] = len(parent_dossier.get("matches", []))
    parent_dossier["total_checked"] = parent_dossier.get("total_checked", 0) + child_dossier.get("total_checked", 0)

    # Record child pivot history in parent dossier
    pivot_log = parent_dossier.setdefault("child_pivots", [])
    pivot_log.append({
        "child_query": child_dossier.get("query"),
        "scan_type": child_dossier.get("scan_type"),
        "discovered_via": via_tag,
        "added_matches": added_matches_count,
        "timestamp": datetime.utcnow().isoformat() + "Z"
    })

    # Persist updated parent dossier
    save_investigation(
        task_id=parent_id,
        query=parent_inv.get("target_query", parent_dossier.get("query", "Target")),
        scan_type=parent_inv.get("scan_type", parent_dossier.get("scan_type", "auto")),
        dossier_data=parent_dossier,
        status="COMPLETED"
    )

    # Sync into in-memory task_store if active
    try:
        import sys
        scanner_mod = sys.modules.get("scanner")
        if scanner_mod and hasattr(scanner_mod, "task_store") and hasattr(scanner_mod, "task_store_lock"):
            with scanner_mod.task_store_lock:
                if parent_id in scanner_mod.task_store:
                    scanner_mod.task_store[parent_id]["result"] = parent_dossier
    except Exception as ex:
        logger.debug(f"Could not sync task_store memory for parent {parent_id}: {ex}")

    logger.info(f"Successfully merged child scan into parent {parent_id} (+{added_matches_count} matches via '{via_tag}')")
    return parent_dossier


def search_vault_fts(query: str, limit: int = 30) -> list[dict]:
    """Full-text search across all historical investigations, cards, bios, emails, and notes via SQLite FTS5."""
    q = str(query or "").strip()
    if not q:
        return list_investigations(limit=limit)
    init_db()
    conn = get_db_connection()
    tokens = re.findall(r"[A-Za-z0-9@._+-]{2,}", q)
    rows: list[dict] = []
    try:
        if tokens:
            match_expr = " AND ".join(f'"{t.replace(chr(34), "")}"*' for t in tokens[:6])
            cursor = conn.execute("""
                SELECT i.id, i.title, i.target_query, i.scan_type, i.total_found, i.total_checked,
                       i.status, i.updated_at, i.created_at,
                       snippet(vault_fts, -1, '[', ']', '...', 18) AS match_snippet
                FROM vault_fts
                JOIN investigations i ON i.id = vault_fts.investigation_id
                WHERE vault_fts MATCH ?
                ORDER BY bm25(vault_fts), i.updated_at DESC
                LIMIT ?
            """, (match_expr, limit))
            rows = [dict(r) for r in cursor.fetchall()]
    except Exception as exc:
        logger.debug(f"FTS5 query fallback due to {exc}")
        rows = []

    if not rows:
        # Substring fallback must apply the same dismissal rules as the FTS index.
        def visible_text(raw):
            try:
                return " ".join(_extract_fts_fields(json.loads(raw or "{}")))
            except (ValueError, TypeError, AttributeError):
                return ""

        conn.create_function("visible_text", 1, visible_text)
        # Treat percent and underscore as literal characters in user-entered searches.
        escaped = q.replace("!", "!!").replace("%", "!%").replace("_", "!_")
        like_pat = f"%{escaped}%"
        raw_pattern = "%" if not q.isascii() else like_pat
        try:
            cursor = conn.execute("""
                SELECT i.id, i.title, i.target_query, i.scan_type, i.total_found, i.total_checked,
                       i.status, i.updated_at, i.created_at, i.notes AS match_snippet
                FROM investigations i
                LEFT JOIN dossiers d ON i.id = d.investigation_id
                WHERE i.target_query LIKE ? ESCAPE '!'
                   OR i.title LIKE ? ESCAPE '!'
                   OR i.notes LIKE ? ESCAPE '!'
                   OR CASE WHEN d.dossier_json LIKE ? ESCAPE '!'
                           THEN visible_text(d.dossier_json) LIKE ? ESCAPE '!'
                           ELSE 0 END
                ORDER BY i.updated_at DESC
                LIMIT ?
            """, (like_pat, like_pat, like_pat, raw_pattern, like_pat, limit))
            rows = [dict(r) for r in cursor.fetchall()]
        except Exception:
            rows = []
    conn.close()
    return rows


# Auto-initialize database on load
init_db()
