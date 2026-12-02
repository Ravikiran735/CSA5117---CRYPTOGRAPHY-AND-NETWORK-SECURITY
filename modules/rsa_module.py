"""RSA-2048+ key generation and RSA-PSS digital signature module."""

import base64
import binascii
import json
from pathlib import Path
from typing import Tuple

from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss

CHUNK_SIZE = 64 * 1024
ALLOWED_KEY_SIZES = (2048, 3072, 4096)


class RSASignatureError(ValueError):
    """Raised when RSA key generation, signing, or signature parsing fails."""


def generate_rsa_keypair(key_size: int = 2048) -> Tuple[str, str, str]:
    """
    Generate an RSA key pair (>= 2048 bits).

    Returns (private_pem, public_pem, sha256_fingerprint_hex).
    """
    if key_size not in ALLOWED_KEY_SIZES:
        raise RSASignatureError(f"RSA key size must be one of {ALLOWED_KEY_SIZES}.")

    key = RSA.generate(key_size)
    private_pem = key.export_key(format="PEM").decode("utf-8")
    public_key = key.publickey()
    public_pem = public_key.export_key(format="PEM").decode("utf-8")
    fingerprint = SHA256.new(public_key.export_key(format="DER")).hexdigest()
    return private_pem, public_pem, fingerprint


def _hash_file_sha256(file_path: Path) -> SHA256.SHA256Hash:
    """Stream-compute SHA-256 digest object for RSA-PSS operations."""
    h = SHA256.new()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
    return h


def sign_file(file_path: Path, private_pem: str) -> bytes:
    """Sign a file using RSA-PSS with SHA-256."""
    try:
        rsa_key = RSA.import_key(private_pem)
    except (ValueError, IndexError, TypeError) as exc:
        raise RSASignatureError("Invalid RSA private key.") from exc

    digest = _hash_file_sha256(file_path)
    return pss.new(rsa_key).sign(digest)


def parse_signature_payload(raw_payload: bytes | str) -> Tuple[bytes, str | None]:
    """
    Parse a signature provided as CipherVault .sig JSON, base64 text, hex text, or raw bytes.

    Returns (signature_bytes, embedded_key_id_or_None).
    """
    if isinstance(raw_payload, bytes):
        text_candidate = None
        try:
            text_candidate = raw_payload.decode("utf-8").strip()
        except UnicodeDecodeError:
            return raw_payload, None
        payload_str = text_candidate
    else:
        payload_str = raw_payload.strip()

    if not payload_str:
        raise RSASignatureError("Signature input is empty.")

    # Check if CipherVault JSON .sig container
    if payload_str.startswith("{"):
        try:
            data = json.loads(payload_str)
            sig_b64 = data.get("signature", "")
            key_id = data.get("key_id") or None
            if not sig_b64:
                raise RSASignatureError("Signature JSON file does not contain a 'signature' field.")
            return base64.b64decode(sig_b64, validate=True), key_id
        except (json.JSONDecodeError, binascii.Error) as exc:
            raise RSASignatureError("Malformed CipherVault .sig file.") from exc

    # Try strict base64
    compact = "".join(payload_str.split())
    try:
        decoded = base64.b64decode(compact, validate=True)
        if len(decoded) >= 128:
            return decoded, None
    except binascii.Error:
        pass

    # Try hex
    try:
        decoded_hex = bytes.fromhex(compact)
        if len(decoded_hex) >= 128:
            return decoded_hex, None
    except ValueError:
        pass

    if isinstance(raw_payload, bytes) and len(raw_payload) >= 128:
        return raw_payload, None

    raise RSASignatureError("Unable to decode signature. Provide a valid .sig file or Base64 signature.")


def verify_file_signature(file_path: Path, signature_bytes: bytes, public_pem: str) -> bool:
    """Verify an RSA-PSS SHA-256 signature against a file and PEM public key."""
    try:
        pub_key = RSA.import_key(public_pem)
    except (ValueError, IndexError, TypeError) as exc:
        raise RSASignatureError("Invalid RSA public key.") from exc

    digest = _hash_file_sha256(file_path)
    verifier = pss.new(pub_key)
    try:
        verifier.verify(digest, signature_bytes)
        return True
    except (ValueError, TypeError):
        return False
