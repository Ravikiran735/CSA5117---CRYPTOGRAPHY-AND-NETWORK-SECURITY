"""End-to-end automated tests for CipherVault cryptographic workflows and security."""

import io
import json
from pathlib import Path
import secrets
import sys

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app import create_app
from modules.db import get_connection


@pytest.fixture()
def client(tmp_path: Path):
    db_path = tmp_path / "test_vault.db"
    upload_dir = tmp_path / "uploads"
    app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": db_path,
            "UPLOAD_FOLDER": upload_dir,
            "TEMP_FOLDER": upload_dir / "temp",
            "PROCESSED_FOLDER": upload_dir / "processed",
            "VAULT_MASTER_KEY": secrets.token_bytes(32),
            "SECRET_KEY": secrets.token_hex(32),
            "REQUIRE_AUTH": False,
        }
    )
    with app.test_client() as test_client:
        yield test_client, db_path


def get_csrf(client) -> str:
    res = client.get("/api/csrf-token")
    assert res.status_code == 200
    return res.get_json()["csrf_token"]


def test_pages_render_successfully(client):
    test_client, _ = client
    routes = [
        "/",
        "/dashboard",
        "/encryption",
        "/rsa",
        "/integrity",
        "/vault",
        "/files",
        "/activity",
        "/login",
        "/register",
    ]
    for route in routes:
        resp = test_client.get(route)
        assert resp.status_code == 200, f"Route {route} returned {resp.status_code}"


def test_csrf_protection_enforced(client):
    test_client, _ = client
    resp = test_client.post(
        "/generate-rsa-keys",
        json={"key_size": 2048},
    )
    assert resp.status_code == 403
    assert resp.get_json()["success"] is False


def test_aes_encrypt_decrypt_roundtrip_and_tamper_rejection(client):
    test_client, db_path = client
    token = get_csrf(test_client)
    original_bytes = b"Top secret CipherVault payload: \x00\x01\x02\xff AES-256-GCM test!"

    # 1. Encrypt file
    enc_resp = test_client.post(
        "/encrypt",
        data={"file": (io.BytesIO(original_bytes), "classified_notes.txt")},
        headers={"X-CSRFToken": token},
        content_type="multipart/form-data",
    )
    assert enc_resp.status_code == 200
    enc_data = enc_resp.get_json()
    assert enc_data["success"] is True
    key_id = enc_data["key_id"]
    assert key_id.startswith("AES-")

    # Ensure raw AES secret is never returned in API response or /keys
    key_meta_resp = test_client.get(f"/keys/{key_id}")
    assert key_meta_resp.status_code == 200
    key_meta_json = key_meta_resp.get_json()["key"]
    assert "encrypted_key_material" not in key_meta_json
    assert "private_key" not in key_meta_json

    # Download encrypted bytes
    dl_enc = test_client.get(enc_data["download_url"])
    assert dl_enc.status_code == 200
    encrypted_bytes = dl_enc.data
    assert encrypted_bytes.startswith(b"CVLT1")
    assert original_bytes not in encrypted_bytes

    # 2. Decrypt with correct Key ID
    dec_resp = test_client.post(
        "/decrypt",
        data={
            "file": (io.BytesIO(encrypted_bytes), enc_data["encrypted_name"]),
            "key_id": key_id,
        },
        headers={"X-CSRFToken": token},
        content_type="multipart/form-data",
    )
    assert dec_resp.status_code == 200
    dec_data = dec_resp.get_json()
    assert dec_data["success"] is True
    assert dec_data["original_name"] == "classified_notes.txt"

    dl_dec = test_client.get(dec_data["download_url"])
    assert dl_dec.status_code == 200
    assert dl_dec.data == original_bytes

    # 3. Reject tampered ciphertext (flip last byte)
    tampered = bytearray(encrypted_bytes)
    tampered[-1] ^= 0xFF
    tamper_resp = test_client.post(
        "/decrypt",
        data={
            "file": (io.BytesIO(bytes(tampered)), "tampered.enc"),
            "key_id": key_id,
        },
        headers={"X-CSRFToken": token},
        content_type="multipart/form-data",
    )
    assert tamper_resp.status_code == 400
    assert tamper_resp.get_json()["success"] is False

    # 4. Reject wrong Key ID
    wrong_key_resp = test_client.post(
        "/decrypt",
        data={
            "file": (io.BytesIO(encrypted_bytes), "wrong.enc"),
            "key_id": "AES-00000000-FFFFFFFF",
        },
        headers={"X-CSRFToken": token},
        content_type="multipart/form-data",
    )
    assert wrong_key_resp.status_code == 400
    assert wrong_key_resp.get_json()["success"] is False


def test_rsa_keygen_sign_and_verify(client):
    test_client, _ = client
    token = get_csrf(test_client)

    # 1. Generate RSA-2048 key pair
    kg_resp = test_client.post(
        "/generate-rsa-keys",
        json={"key_size": 2048, "label": "Test Signing Key"},
        headers={"X-CSRFToken": token},
    )
    assert kg_resp.status_code == 200
    kg_data = kg_resp.get_json()
    assert kg_data["success"] is True
    key_id = kg_data["key_id"]
    assert key_id.startswith("RSA-")
    assert "BEGIN PUBLIC KEY" in kg_data["public_key_pem"]
    assert "PRIVATE KEY" not in json.dumps(kg_data)

    # 2. Sign a document
    doc_bytes = b"Contract Agreement v1.0 - Authorized by CipherVault"
    sign_resp = test_client.post(
        "/sign",
        data={
            "file": (io.BytesIO(doc_bytes), "contract.txt"),
            "key_id": key_id,
        },
        headers={"X-CSRFToken": token},
        content_type="multipart/form-data",
    )
    assert sign_resp.status_code == 200
    sign_data = sign_resp.get_json()
    assert sign_data["success"] is True
    sig_b64 = sign_data["signature"]

    # Download .sig file
    sig_file_resp = test_client.get(sign_data["download_url"])
    assert sig_file_resp.status_code == 200
    sig_file_bytes = sig_file_resp.data

    # 3. Verify valid signature via Base64
    ver_b64_resp = test_client.post(
        "/verify-signature",
        data={
            "file": (io.BytesIO(doc_bytes), "contract.txt"),
            "key_id": key_id,
            "signature": sig_b64,
        },
        headers={"X-CSRFToken": token},
        content_type="multipart/form-data",
    )
    assert ver_b64_resp.status_code == 200
    assert ver_b64_resp.get_json()["valid"] is True

    # 4. Verify valid signature via uploaded .sig file (auto-detecting key_id)
    ver_file_resp = test_client.post(
        "/verify-signature",
        data={
            "file": (io.BytesIO(doc_bytes), "contract.txt"),
            "signature_file": (io.BytesIO(sig_file_bytes), "contract.txt.sig"),
        },
        headers={"X-CSRFToken": token},
        content_type="multipart/form-data",
    )
    assert ver_file_resp.status_code == 200
    assert ver_file_resp.get_json()["valid"] is True

    # 5. Reject modified file
    tampered_doc = doc_bytes + b"!"
    ver_bad_resp = test_client.post(
        "/verify-signature",
        data={
            "file": (io.BytesIO(tampered_doc), "contract.txt"),
            "key_id": key_id,
            "signature": sig_b64,
        },
        headers={"X-CSRFToken": token},
        content_type="multipart/form-data",
    )
    assert ver_bad_resp.status_code == 200
    assert ver_bad_resp.get_json()["valid"] is False


def test_sha256_hash_and_integrity_verification(client):
    test_client, _ = client
    token = get_csrf(test_client)
    payload = b"Firmware image binary v4.2.1"

    hash_resp = test_client.post(
        "/hash",
        data={"file": (io.BytesIO(payload), "firmware.bin")},
        headers={"X-CSRFToken": token},
        content_type="multipart/form-data",
    )
    assert hash_resp.status_code == 200
    hash_data = hash_resp.get_json()
    digest = hash_data["sha256"]
    assert len(digest) == 64

    # Verify matching file
    ver_ok = test_client.post(
        "/verify-hash",
        data={
            "file": (io.BytesIO(payload), "firmware.bin"),
            "expected_hash": digest,
        },
        headers={"X-CSRFToken": token},
        content_type="multipart/form-data",
    )
    assert ver_ok.status_code == 200
    assert ver_ok.get_json()["verified"] is True

    # Verify compromised file
    ver_bad = test_client.post(
        "/verify-hash",
        data={
            "file": (io.BytesIO(payload + b"\x00"), "firmware.bin"),
            "expected_hash": digest,
        },
        headers={"X-CSRFToken": token},
        content_type="multipart/form-data",
    )
    assert ver_bad.status_code == 200
    assert ver_bad.get_json()["verified"] is False


def test_vault_listing_filtering_deletion_files_and_activity(client):
    test_client, _ = client
    token = get_csrf(test_client)

    # Create 1 AES key via encrypt + 1 RSA key
    enc_res = test_client.post(
        "/encrypt",
        data={"file": (io.BytesIO(b"vault-test"), "sample.txt")},
        headers={"X-CSRFToken": token},
        content_type="multipart/form-data",
    ).get_json()
    rsa_res = test_client.post(
        "/generate-rsa-keys",
        json={"key_size": 2048, "label": "VaultRSA"},
        headers={"X-CSRFToken": token},
    ).get_json()

    all_keys = test_client.get("/keys").get_json()
    assert all_keys["count"] == 2

    aes_only = test_client.get("/keys?type=AES").get_json()
    assert aes_only["count"] == 1
    assert aes_only["keys"][0]["key_id"] == enc_res["key_id"]

    rsa_only = test_client.get("/keys?type=RSA").get_json()
    assert rsa_only["count"] == 1
    assert rsa_only["keys"][0]["key_id"] == rsa_res["key_id"]

    # Delete AES key
    del_resp = test_client.delete(
        f"/keys/{enc_res['key_id']}",
        headers={"X-CSRFToken": token},
    )
    assert del_resp.status_code == 200
    assert test_client.get(f"/keys/{enc_res['key_id']}").status_code == 404

    # Files & Stats & Activity endpoints
    files_resp = test_client.get("/api/files").get_json()
    assert files_resp["count"] >= 1
    assert "stored_name" not in json.dumps(files_resp)

    stats_resp = test_client.get("/api/stats").get_json()["stats"]
    assert stats_resp["total_encrypted_files"] == 1
    assert stats_resp["total_stored_keys"] == 1

    activity_resp = test_client.get("/api/activity").get_json()
    assert activity_resp["count"] >= 3


def test_bcrypt_operator_auth(client):
    test_client, db_path = client
    token = get_csrf(test_client)

    reg_resp = test_client.post(
        "/api/auth/register",
        json={
            "username": "alice_sec",
            "email": "alice@ciphervault.local",
            "password": "StrongPassword!2026",
        },
        headers={"X-CSRFToken": token},
    )
    assert reg_resp.status_code == 201

    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT password_hash FROM users WHERE username = ?", ("alice_sec",)
        ).fetchone()
        assert row is not None
        assert row["password_hash"].startswith("$2")
        assert "StrongPassword!2026" not in row["password_hash"]

    bad_login = test_client.post(
        "/api/auth/login",
        json={"identifier": "alice_sec", "password": "WrongPassword123"},
        headers={"X-CSRFToken": token},
    )
    assert bad_login.status_code == 401

    good_login = test_client.post(
        "/api/auth/login",
        json={"identifier": "alice@ciphervault.local", "password": "StrongPassword!2026"},
        headers={"X-CSRFToken": token},
    )
    assert good_login.status_code == 200
    assert good_login.get_json()["user"]["username"] == "alice_sec"
