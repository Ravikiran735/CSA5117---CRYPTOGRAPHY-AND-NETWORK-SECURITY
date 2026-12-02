"""CipherVault cryptographic and persistence modules."""

from .aes_module import (
    AESAuthenticationError,
    AESFormatError,
    decrypt_file,
    encrypt_file,
    generate_aes_key,
)
from .auth_module import authenticate_user, get_user_by_id, register_user
from .db import (
    delete_file_record,
    get_dashboard_stats,
    get_file_record,
    init_db,
    list_activity_logs,
    list_files,
    log_activity,
    record_file,
)
from .hash_module import (
    compute_sha256_bytes,
    compute_sha256_file,
    is_valid_sha256_hex,
    verify_sha256_file,
)
from .key_manager import KeyManager
from .rsa_module import (
    RSASignatureError,
    generate_rsa_keypair,
    parse_signature_payload,
    sign_file,
    verify_file_signature,
)

__all__ = [
    "AESAuthenticationError",
    "AESFormatError",
    "KeyManager",
    "RSASignatureError",
    "authenticate_user",
    "compute_sha256_bytes",
    "compute_sha256_file",
    "decrypt_file",
    "delete_file_record",
    "encrypt_file",
    "generate_aes_key",
    "generate_rsa_keypair",
    "get_dashboard_stats",
    "get_file_record",
    "get_user_by_id",
    "init_db",
    "is_valid_sha256_hex",
    "list_activity_logs",
    "list_files",
    "log_activity",
    "parse_signature_payload",
    "record_file",
    "register_user",
    "sign_file",
    "verify_file_signature",
    "verify_sha256_file",
]
