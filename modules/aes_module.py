"""AES-256-GCM authenticated file encryption and decryption module."""

import json
from pathlib import Path
import struct
from typing import Tuple

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

MAGIC_HEADER = b"CVLT1"
NONCE_SIZE = 12
TAG_SIZE = 16
CHUNK_SIZE = 64 * 1024
AES_KEY_SIZE = 32  # 256-bit


class AESFormatError(ValueError):
    """Raised when an encrypted file does not match CipherVault format."""


class AESAuthenticationError(ValueError):
    """Raised when AES-GCM tag verification fails due to wrong key or tampering."""


def generate_aes_key() -> bytes:
    """Generate a cryptographically random 256-bit AES key."""
    return get_random_bytes(AES_KEY_SIZE)


def encrypt_file(
    input_path: Path,
    output_path: Path,
    key: bytes,
    original_filename: str = "",
) -> Tuple[int, int]:
    """
    Encrypt a file using AES-256-GCM with authenticated header metadata.

    Container layout:
      [5B MAGIC "CVLT1"][12B nonce][16B GCM tag][2B meta_len][meta_json][ciphertext...]
    Header + metadata are bound as Associated Authenticated Data (AAD).
    Returns (plaintext_size, encrypted_size).
    """
    if len(key) != AES_KEY_SIZE:
        raise ValueError("AES-256-GCM requires a 32-byte key.")

    nonce = get_random_bytes(NONCE_SIZE)
    meta_dict = {"filename": Path(original_filename or input_path.name).name}
    meta_bytes = json.dumps(meta_dict, separators=(",", ":")).encode("utf-8")
    if len(meta_bytes) > 4096:
        meta_dict["filename"] = meta_dict["filename"][:255]
        meta_bytes = json.dumps(meta_dict, separators=(",", ":")).encode("utf-8")

    meta_len_packed = struct.pack(">H", len(meta_bytes))
    aad = MAGIC_HEADER + nonce + meta_len_packed + meta_bytes

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)

    plaintext_size = 0
    tag_offset = len(MAGIC_HEADER) + NONCE_SIZE

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(input_path, "rb") as f_in, open(output_path, "wb") as f_out:
        f_out.write(MAGIC_HEADER)
        f_out.write(nonce)
        f_out.write(b"\x00" * TAG_SIZE)
        f_out.write(meta_len_packed)
        f_out.write(meta_bytes)

        while True:
            chunk = f_in.read(CHUNK_SIZE)
            if not chunk:
                break
            plaintext_size += len(chunk)
            f_out.write(cipher.encrypt(chunk))

        tag = cipher.digest()
        f_out.seek(tag_offset)
        f_out.write(tag)

    return plaintext_size, output_path.stat().st_size


def decrypt_file(
    input_path: Path,
    output_path: Path,
    key: bytes,
) -> Tuple[str, int]:
    """
    Decrypt and authenticate a CipherVault AES-256-GCM .enc file.

    Unauthenticated plaintext is discarded immediately if verification fails.
    Returns (authenticated_original_filename, decrypted_size).
    """
    if len(key) != AES_KEY_SIZE:
        raise ValueError("AES-256-GCM requires a 32-byte key.")

    min_size = len(MAGIC_HEADER) + NONCE_SIZE + TAG_SIZE + 2
    file_size = input_path.stat().st_size
    if file_size < min_size:
        raise AESFormatError("File is too small to be a valid CipherVault encrypted file.")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    decrypted_size = 0

    try:
        with open(input_path, "rb") as f_in:
            magic = f_in.read(len(MAGIC_HEADER))
            if magic != MAGIC_HEADER:
                raise AESFormatError("Invalid file header: not a CipherVault AES-256-GCM archive.")

            nonce = f_in.read(NONCE_SIZE)
            tag = f_in.read(TAG_SIZE)
            meta_len_raw = f_in.read(2)
            if len(nonce) != NONCE_SIZE or len(tag) != TAG_SIZE or len(meta_len_raw) != 2:
                raise AESFormatError("Corrupted encrypted file header.")

            (meta_len,) = struct.unpack(">H", meta_len_raw)
            if meta_len > 8192:
                raise AESFormatError("Invalid metadata length in encrypted file header.")

            meta_bytes = f_in.read(meta_len)
            if len(meta_bytes) != meta_len:
                raise AESFormatError("Truncated metadata in encrypted file.")

            aad = magic + nonce + meta_len_raw + meta_bytes
            cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
            cipher.update(aad)

            with open(output_path, "wb") as f_out:
                while True:
                    chunk = f_in.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    pt_chunk = cipher.decrypt(chunk)
                    decrypted_size += len(pt_chunk)
                    f_out.write(pt_chunk)

            # Authenticate ciphertext, header, and metadata
            try:
                cipher.verify(tag)
            except ValueError as exc:
                raise AESAuthenticationError(
                    "Authentication failed: incorrect Key ID or encrypted file was modified."
                ) from exc

        try:
            meta = json.loads(meta_bytes.decode("utf-8"))
            original_name = Path(str(meta.get("filename", "decrypted_file"))).name or "decrypted_file"
        except Exception:
            original_name = "decrypted_file"

        return original_name, decrypted_size

    except Exception:
        if output_path.exists():
            try:
                output_path.unlink()
            except OSError:
                pass
        raise
