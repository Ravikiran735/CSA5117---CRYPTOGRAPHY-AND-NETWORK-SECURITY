"""SHA-256 cryptographic hashing and file integrity verification module."""

import hmac
from pathlib import Path
import re

from Crypto.Hash import SHA256

CHUNK_SIZE = 64 * 1024
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def compute_sha256_bytes(data: bytes) -> str:
    """Return lowercase hex SHA-256 digest of bytes."""
    return SHA256.new(data).hexdigest()


def compute_sha256_file(file_path: Path) -> str:
    """Stream-compute lowercase hex SHA-256 digest for a file."""
    h = SHA256.new()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def normalize_sha256_input(raw_hash: str) -> str:
    """Normalize a SHA-256 input string (supports `<hash>  filename` format too)."""
    cleaned = (raw_hash or "").strip().lower()
    if " " in cleaned or "\t" in cleaned:
        cleaned = cleaned.split()[0]
    return cleaned


def is_valid_sha256_hex(hash_str: str) -> bool:
    """Check whether a string is a valid 64-character hex SHA-256 digest."""
    return bool(SHA256_HEX_RE.match(hash_str))


def verify_sha256_file(file_path: Path, expected_hash: str) -> dict:
    """
    Verify file integrity against an expected SHA-256 hex digest.

    Uses constant-time comparison via hmac.compare_digest.
    """
    normalized_expected = normalize_sha256_input(expected_hash)
    if not is_valid_sha256_hex(normalized_expected):
        raise ValueError("Expected SHA-256 hash must be a valid 64-character hexadecimal string.")

    actual_hash = compute_sha256_file(file_path)
    verified = hmac.compare_digest(actual_hash, normalized_expected)
    return {
        "verified": verified,
        "actual_hash": actual_hash,
        "expected_hash": normalized_expected,
    }
