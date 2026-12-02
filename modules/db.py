"""SQLite persistence layer for CipherVault keys, files, activity logs, and users."""

from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
from typing import Any, Iterator, Optional


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@contextmanager
def get_connection(db_path: Path) -> Iterator[sqlite3.Connection]:
    """Open a configured SQLite connection with automatic commit/rollback."""
    conn = sqlite3.connect(str(db_path), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path) -> None:
    """Initialize SQLite schema for CipherVault."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            PRAGMA journal_mode = WAL;

            CREATE TABLE IF NOT EXISTS keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                key_id TEXT UNIQUE NOT NULL,
                key_type TEXT NOT NULL,
                label TEXT DEFAULT '',
                encrypted_key_material TEXT NOT NULL,
                key_nonce TEXT NOT NULL,
                key_tag TEXT NOT NULL,
                public_key_pem TEXT,
                fingerprint TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Active',
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_keys_type ON keys(key_type);
            CREATE INDEX IF NOT EXISTS idx_keys_created ON keys(created_at);

            CREATE TABLE IF NOT EXISTS files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_id TEXT UNIQUE NOT NULL,
                original_name TEXT NOT NULL,
                stored_name TEXT NOT NULL,
                file_type TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                operation TEXT NOT NULL,
                related_key_id TEXT,
                download_available INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_files_created ON files(created_at);
            CREATE INDEX IF NOT EXISTS idx_files_op ON files(operation);

            CREATE TABLE IF NOT EXISTS activity_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                operation TEXT NOT NULL,
                target_name TEXT DEFAULT '',
                key_id TEXT DEFAULT '',
                status TEXT NOT NULL,
                details TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_activity_created ON activity_logs(created_at);
            CREATE INDEX IF NOT EXISTS idx_activity_event ON activity_logs(event_type);

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'Operator',
                created_at TEXT NOT NULL,
                last_login TEXT
            );
            """
        )


def log_activity(
    db_path: Path,
    event_type: str,
    operation: str,
    target_name: str = "",
    key_id: str = "",
    status: str = "Success",
    details: str = "",
) -> int:
    """Persist a non-sensitive security audit entry in SQLite."""
    with get_connection(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO activity_logs
                (event_type, operation, target_name, key_id, status, details, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_type,
                operation,
                target_name or "",
                key_id or "",
                status,
                details or "",
                utc_now_iso(),
            ),
        )
        return int(cur.lastrowid)


def list_activity_logs(
    db_path: Path,
    event_type: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    """Fetch recent activity log entries with optional filtering."""
    query = "SELECT id, event_type, operation, target_name, key_id, status, details, created_at FROM activity_logs WHERE 1=1"
    params: list[Any] = []

    if event_type and event_type.upper() != "ALL":
        query += " AND event_type = ?"
        params.append(event_type)

    if search:
        like = f"%{search.strip()}%"
        query += " AND (operation LIKE ? OR target_name LIKE ? OR key_id LIKE ? OR details LIKE ?)"
        params.extend([like, like, like, like])

    query += " ORDER BY id DESC LIMIT ?"
    params.append(max(1, min(int(limit), 500)))

    with get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]


def record_file(
    db_path: Path,
    file_id: str,
    original_name: str,
    stored_name: str,
    file_type: str,
    file_size: int,
    operation: str,
    related_key_id: Optional[str] = None,
    download_available: bool = True,
) -> None:
    """Record metadata for a processed file without exposing server paths."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO files
                (file_id, original_name, stored_name, file_type, file_size, operation, related_key_id, download_available, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                file_id,
                original_name,
                stored_name,
                file_type,
                int(file_size),
                operation,
                related_key_id or "",
                1 if download_available else 0,
                utc_now_iso(),
            ),
        )


def list_files(
    db_path: Path,
    operation: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    """Return safe file metadata (omitting internal stored_name/paths)."""
    query = (
        "SELECT file_id, original_name, file_type, file_size, operation, "
        "related_key_id, download_available, created_at FROM files WHERE 1=1"
    )
    params: list[Any] = []

    if operation and operation.upper() != "ALL":
        query += " AND UPPER(operation) = UPPER(?)"
        params.append(operation)

    if search:
        like = f"%{search.strip()}%"
        query += " AND (original_name LIKE ? OR related_key_id LIKE ? OR operation LIKE ?)"
        params.extend([like, like, like])

    query += " ORDER BY id DESC LIMIT ?"
    params.append(max(1, min(int(limit), 500)))

    with get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]


def get_file_record(db_path: Path, file_id: str) -> Optional[dict[str, Any]]:
    """Fetch a single file record including internal stored_name for backend serving."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM files WHERE file_id = ?",
            (file_id,),
        ).fetchone()
        return dict(row) if row else None


def delete_file_record(db_path: Path, file_id: str) -> Optional[dict[str, Any]]:
    """Delete a file record and return its previous metadata."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM files WHERE file_id = ?",
            (file_id,),
        ).fetchone()
        if not row:
            return None
        conn.execute("DELETE FROM files WHERE file_id = ?", (file_id,))
        return dict(row)


def get_dashboard_stats(db_path: Path) -> dict[str, Any]:
    """Compute real-time platform statistics from SQLite."""
    with get_connection(db_path) as conn:
        total_encrypted_files = conn.execute(
            "SELECT COUNT(*) FROM activity_logs WHERE event_type = 'FILE_ENCRYPTED' AND status = 'Success'"
        ).fetchone()[0]
        total_decrypted_files = conn.execute(
            "SELECT COUNT(*) FROM activity_logs WHERE event_type = 'FILE_DECRYPTED' AND status = 'Success'"
        ).fetchone()[0]
        total_stored_keys = conn.execute("SELECT COUNT(*) FROM keys").fetchone()[0]
        total_aes_keys = conn.execute(
            "SELECT COUNT(*) FROM keys WHERE key_type LIKE 'AES%'"
        ).fetchone()[0]
        total_rsa_keys = conn.execute(
            "SELECT COUNT(*) FROM keys WHERE key_type LIKE 'RSA%'"
        ).fetchone()[0]
        total_signatures = conn.execute(
            "SELECT COUNT(*) FROM activity_logs WHERE event_type = 'SIGNATURE_CREATED' AND status = 'Success'"
        ).fetchone()[0]
        total_integrity_checks = conn.execute(
            "SELECT COUNT(*) FROM activity_logs WHERE event_type IN ('HASH_GENERATED', 'INTEGRITY_CHECKED')"
        ).fetchone()[0]
        total_files_available = conn.execute(
            "SELECT COUNT(*) FROM files WHERE download_available = 1"
        ).fetchone()[0]
        recent_rows = conn.execute(
            "SELECT id, event_type, operation, target_name, key_id, status, details, created_at "
            "FROM activity_logs ORDER BY id DESC LIMIT 8"
        ).fetchall()

        return {
            "total_encrypted_files": int(total_encrypted_files),
            "total_decrypted_files": int(total_decrypted_files),
            "total_stored_keys": int(total_stored_keys),
            "total_aes_keys": int(total_aes_keys),
            "total_rsa_keys": int(total_rsa_keys),
            "total_signatures": int(total_signatures),
            "total_integrity_checks": int(total_integrity_checks),
            "total_files_available": int(total_files_available),
            "recent_activity": [dict(r) for r in recent_rows],
        }
