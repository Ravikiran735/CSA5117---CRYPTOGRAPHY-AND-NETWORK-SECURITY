"""Operator authentication module using bcrypt password hashing."""

from pathlib import Path
import re
from typing import Any, Optional

import bcrypt

from .db import get_connection, utc_now_iso

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class AuthError(ValueError):
    """Raised when registration or login validation fails."""


def hash_password(password: str) -> str:
    """Hash a plaintext password using bcrypt with per-user salt."""
    pw_bytes = password.encode("utf-8")
    if len(pw_bytes) > 72:
        raise AuthError("Password cannot exceed 72 UTF-8 bytes.")
    return bcrypt.hashpw(pw_bytes, bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash."""
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def register_user(db_path: Path, username: str, email: str, password: str) -> dict[str, Any]:
    """Create a new operator account with bcrypt-hashed credentials."""
    clean_user = (username or "").strip()
    clean_email = (email or "").strip().lower()

    if not USERNAME_RE.match(clean_user):
        raise AuthError("Username must be 3-32 characters (letters, digits, _, ., -).")
    if not EMAIL_RE.match(clean_email):
        raise AuthError("Please enter a valid email address.")
    if not password or len(password) < 8:
        raise AuthError("Password must be at least 8 characters long.")

    pw_hash = hash_password(password)
    created_at = utc_now_iso()

    with get_connection(db_path) as conn:
        existing = conn.execute(
            "SELECT id FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?)",
            (clean_user, clean_email),
        ).fetchone()
        if existing:
            raise AuthError("Username or email is already registered.")

        cur = conn.execute(
            """
            INSERT INTO users (username, email, password_hash, role, created_at, last_login)
            VALUES (?, ?, ?, 'Operator', ?, ?)
            """,
            (clean_user, clean_email, pw_hash, created_at, created_at),
        )
        user_id = int(cur.lastrowid)
        row = conn.execute(
            "SELECT id, username, email, role, created_at, last_login FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    return dict(row)


def authenticate_user(db_path: Path, identifier: str, password: str) -> dict[str, Any]:
    """Authenticate an operator by username or email using bcrypt."""
    clean_id = (identifier or "").strip()
    if not clean_id or not password:
        raise AuthError("Username/email and password are required.")

    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?)",
            (clean_id, clean_id),
        ).fetchone()
        if not row or not verify_password(password, row["password_hash"]):
            raise AuthError("Invalid credentials.")

        now = utc_now_iso()
        conn.execute("UPDATE users SET last_login = ? WHERE id = ?", (now, row["id"]))
        return {
            "id": row["id"],
            "username": row["username"],
            "email": row["email"],
            "role": row["role"],
            "created_at": row["created_at"],
            "last_login": now,
        }


def get_user_by_id(db_path: Path, user_id: int) -> Optional[dict[str, Any]]:
    """Return safe public operator profile without password_hash."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT id, username, email, role, created_at, last_login FROM users WHERE id = ?",
            (int(user_id),),
        ).fetchone()
    return dict(row) if row else None
