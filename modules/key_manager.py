"""Secure Key Vault manager with AES-256-GCM master-key wrapping in SQLite."""

import base64
from pathlib import Path
import secrets
from typing import Any, Optional

from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes

from .aes_module import generate_aes_key
from .db import get_connection, utc_now_iso
from .rsa_module import generate_rsa_keypair


class KeyNotFoundError(LookupError):
    """Raised when a requested Key ID does not exist."""


class KeyTypeMismatchError(ValueError):
    """Raised when an operation is invoked with the wrong key algorithm."""


class KeyStatusError(ValueError):
    """Raised when a revoked or inactive key cannot be used for creation operations."""


class KeyManager:
    """Manages AES and RSA keys encrypted at rest with the vault master key."""

    def __init__(self, db_path: Path, master_key: bytes) -> None:
        if len(master_key) != 32:
            raise ValueError("Vault master key must be exactly 32 bytes (256 bits).")
        self.db_path = db_path
        self._master_key = master_key

    def _wrap_secret(self, plaintext: bytes, key_id: str) -> tuple[str, str, str]:
        """Encrypt raw key material with VAULT_MASTER_KEY using AES-256-GCM."""
        nonce = get_random_bytes(12)
        cipher = AES.new(self._master_key, AES.MODE_GCM, nonce=nonce)
        cipher.update(key_id.encode("utf-8"))
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)
        return (
            base64.b64encode(ciphertext).decode("ascii"),
            base64.b64encode(nonce).decode("ascii"),
            base64.b64encode(tag).decode("ascii"),
        )

    def _unwrap_secret(
        self,
        encrypted_b64: str,
        nonce_b64: str,
        tag_b64: str,
        key_id: str,
    ) -> bytes:
        """Decrypt and authenticate stored key material using VAULT_MASTER_KEY."""
        ciphertext = base64.b64decode(encrypted_b64)
        nonce = base64.b64decode(nonce_b64)
        tag = base64.b64decode(tag_b64)
        cipher = AES.new(self._master_key, AES.MODE_GCM, nonce=nonce)
        cipher.update(key_id.encode("utf-8"))
        return cipher.decrypt_and_verify(ciphertext, tag)

    @staticmethod
    def _generate_key_id(prefix: str) -> str:
        stamp = utc_now_iso()[:10].replace("-", "")
        token = secrets.token_hex(4).upper()
        return f"{prefix}-{stamp}-{token}"

    @staticmethod
    def _row_to_safe_metadata(row: Any) -> dict[str, Any]:
        """Convert DB row to public metadata dictionary, never exposing secrets."""
        return {
            "key_id": row["key_id"],
            "key_type": row["key_type"],
            "label": row["label"] or "",
            "public_key_pem": row["public_key_pem"],
            "fingerprint": row["fingerprint"],
            "status": row["status"],
            "created_at": row["created_at"],
        }

    def create_aes_key(self, label: str = "") -> dict[str, Any]:
        """Generate a 256-bit AES key, wrap it with the master key, and store it."""
        key_id = self._generate_key_id("AES")
        raw_key = generate_aes_key()
        fingerprint = SHA256.new(raw_key).hexdigest()
        enc_b64, nonce_b64, tag_b64 = self._wrap_secret(raw_key, key_id)
        created_at = utc_now_iso()

        with get_connection(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO keys
                    (key_id, key_type, label, encrypted_key_material, key_nonce, key_tag, public_key_pem, fingerprint, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, NULL, ?, 'Active', ?)
                """,
                (
                    key_id,
                    "AES-256-GCM",
                    (label or "")[:120],
                    enc_b64,
                    nonce_b64,
                    tag_b64,
                    fingerprint,
                    created_at,
                ),
            )
            row = conn.execute("SELECT * FROM keys WHERE key_id = ?", (key_id,)).fetchone()
        return self._row_to_safe_metadata(row)

    def create_rsa_keypair(self, key_size: int = 2048, label: str = "") -> dict[str, Any]:
        """Generate an RSA key pair, wrap the private key at rest, and store metadata."""
        key_id = self._generate_key_id("RSA")
        private_pem, public_pem, fingerprint = generate_rsa_keypair(key_size)
        enc_b64, nonce_b64, tag_b64 = self._wrap_secret(private_pem.encode("utf-8"), key_id)
        created_at = utc_now_iso()

        with get_connection(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO keys
                    (key_id, key_type, label, encrypted_key_material, key_nonce, key_tag, public_key_pem, fingerprint, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Active', ?)
                """,
                (
                    key_id,
                    f"RSA-{key_size}",
                    (label or "")[:120],
                    enc_b64,
                    nonce_b64,
                    tag_b64,
                    public_pem,
                    fingerprint,
                    created_at,
                ),
            )
            row = conn.execute("SELECT * FROM keys WHERE key_id = ?", (key_id,)).fetchone()
        return self._row_to_safe_metadata(row)

    def get_aes_key_bytes(self, key_id: str) -> bytes:
        """Internal-only method to unwrap an AES-256 key for encryption/decryption."""
        with get_connection(self.db_path) as conn:
            row = conn.execute("SELECT * FROM keys WHERE key_id = ?", (key_id,)).fetchone()
        if not row:
            raise KeyNotFoundError(f"Key ID '{key_id}' was not found in the Key Vault.")
        if not str(row["key_type"]).startswith("AES"):
            raise KeyTypeMismatchError(f"Key '{key_id}' is {row['key_type']}, not an AES key.")
        return self._unwrap_secret(
            row["encrypted_key_material"],
            row["key_nonce"],
            row["key_tag"],
            row["key_id"],
        )

    def get_rsa_private_pem(self, key_id: str) -> str:
        """Internal-only method to unwrap an RSA private PEM for signing."""
        with get_connection(self.db_path) as conn:
            row = conn.execute("SELECT * FROM keys WHERE key_id = ?", (key_id,)).fetchone()
        if not row:
            raise KeyNotFoundError(f"RSA Key ID '{key_id}' was not found in the Key Vault.")
        if not str(row["key_type"]).startswith("RSA"):
            raise KeyTypeMismatchError(f"Key '{key_id}' is {row['key_type']}, not an RSA key.")
        if row["status"] != "Active":
            raise KeyStatusError(f"RSA Key '{key_id}' is {row['status']} and cannot sign new files.")
        raw = self._unwrap_secret(
            row["encrypted_key_material"],
            row["key_nonce"],
            row["key_tag"],
            row["key_id"],
        )
        return raw.decode("utf-8")

    def get_rsa_public_pem(self, key_id: str) -> str:
        """Return stored RSA public key PEM for signature verification."""
        with get_connection(self.db_path) as conn:
            row = conn.execute("SELECT * FROM keys WHERE key_id = ?", (key_id,)).fetchone()
        if not row:
            raise KeyNotFoundError(f"RSA Key ID '{key_id}' was not found in the Key Vault.")
        if not str(row["key_type"]).startswith("RSA") or not row["public_key_pem"]:
            raise KeyTypeMismatchError(f"Key '{key_id}' does not contain an RSA public key.")
        return str(row["public_key_pem"])

    def get_key_metadata(self, key_id: str) -> Optional[dict[str, Any]]:
        """Return safe public metadata for a single key."""
        with get_connection(self.db_path) as conn:
            row = conn.execute("SELECT * FROM keys WHERE key_id = ?", (key_id,)).fetchone()
        return self._row_to_safe_metadata(row) if row else None

    def list_keys(
        self,
        key_type_filter: Optional[str] = None,
        search: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        """List stored key metadata with optional AES/RSA filter and search."""
        query = "SELECT * FROM keys WHERE 1=1"
        params: list[Any] = []

        if key_type_filter:
            tf = key_type_filter.strip().upper()
            if tf == "AES":
                query += " AND key_type LIKE 'AES%'"
            elif tf == "RSA":
                query += " AND key_type LIKE 'RSA%'"

        if search:
            like = f"%{search.strip()}%"
            query += " AND (key_id LIKE ? OR key_type LIKE ? OR label LIKE ? OR fingerprint LIKE ?)"
            params.extend([like, like, like, like])

        query += " ORDER BY id DESC"

        with get_connection(self.db_path) as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._row_to_safe_metadata(r) for r in rows]

    def delete_key(self, key_id: str) -> Optional[dict[str, Any]]:
        """Delete a key from the vault and return its former metadata."""
        with get_connection(self.db_path) as conn:
            row = conn.execute("SELECT * FROM keys WHERE key_id = ?", (key_id,)).fetchone()
            if not row:
                return None
            meta = self._row_to_safe_metadata(row)
            conn.execute("DELETE FROM keys WHERE key_id = ?", (key_id,))
            return meta
