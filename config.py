"""Application configuration for CipherVault."""

import os
import secrets
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def _load_or_create_secret(env_name: str, file_path: Path, num_bytes: int = 32) -> bytes:
    """Load a cryptographic secret from environment or persist a generated one locally."""
    env_val = os.environ.get(env_name, "").strip()
    if env_val:
        try:
            raw = bytes.fromhex(env_val)
            if len(raw) >= num_bytes:
                return raw[:num_bytes]
        except ValueError:
            pass
        # Derive exact length deterministically if passphrase/string supplied via env
        from Crypto.Hash import SHA256
        return SHA256.new(env_val.encode("utf-8")).digest()[:num_bytes]

    file_path.parent.mkdir(parents=True, exist_ok=True)
    if file_path.exists():
        stored = file_path.read_text(encoding="utf-8").strip()
        try:
            raw = bytes.fromhex(stored)
            if len(raw) == num_bytes:
                return raw
        except ValueError:
            pass

    generated = secrets.token_bytes(num_bytes)
    file_path.write_text(generated.hex(), encoding="utf-8")
    return generated


class Config:
    """Base configuration loaded from environment variables."""

    APP_NAME = "CipherVault"
    DATABASE_DIR = BASE_DIR / "database"
    DATABASE_PATH = Path(
        os.environ.get("CIPHERVAULT_DB_PATH", str(DATABASE_DIR / "ciphervault.db"))
    )
    UPLOAD_FOLDER = Path(
        os.environ.get("CIPHERVAULT_UPLOAD_DIR", str(BASE_DIR / "uploads"))
    )
    TEMP_FOLDER = UPLOAD_FOLDER / "temp"
    PROCESSED_FOLDER = UPLOAD_FOLDER / "processed"

    MAX_UPLOAD_MB = int(os.environ.get("CIPHERVAULT_MAX_UPLOAD_MB", "50"))
    MAX_CONTENT_LENGTH = MAX_UPLOAD_MB * 1024 * 1024

    DEBUG = os.environ.get("CIPHERVAULT_DEBUG", "false").lower() == "true"
    HOST = os.environ.get("CIPHERVAULT_HOST", "127.0.0.1")
    PORT = int(os.environ.get("CIPHERVAULT_PORT", "5000"))

    REQUIRE_AUTH = os.environ.get("CIPHERVAULT_REQUIRE_AUTH", "false").lower() == "true"

    SECRET_KEY = _load_or_create_secret(
        "CIPHERVAULT_SECRET_KEY", DATABASE_DIR / ".flask_secret", 32
    ).hex()
    VAULT_MASTER_KEY = _load_or_create_secret(
        "CIPHERVAULT_MASTER_KEY", DATABASE_DIR / ".vault_master.key", 32
    )

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("CIPHERVAULT_SECURE_COOKIES", "false").lower() == "true"
    PERMANENT_SESSION_LIFETIME = 3600 * 8

    @classmethod
    def ensure_directories(cls) -> None:
        """Create required runtime directories if they do not exist."""
        cls.DATABASE_DIR.mkdir(parents=True, exist_ok=True)
        cls.UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)
        cls.TEMP_FOLDER.mkdir(parents=True, exist_ok=True)
        cls.PROCESSED_FOLDER.mkdir(parents=True, exist_ok=True)
