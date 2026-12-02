"""CipherVault - Advanced Secure File Protection Platform (Flask Application)."""

import base64
from functools import wraps
import hmac
import json
import os
from pathlib import Path
import secrets
from typing import Any, Callable
import uuid

from flask import (
    Flask,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename

from config import Config
from modules.aes_module import AESAuthenticationError, AESFormatError, decrypt_file, encrypt_file
from modules.auth_module import AuthError, authenticate_user, get_user_by_id, register_user
from modules.db import (
    delete_file_record,
    get_dashboard_stats,
    get_file_record,
    init_db,
    list_activity_logs,
    list_files,
    log_activity,
    record_file,
    utc_now_iso,
)
from modules.hash_module import compute_sha256_file, verify_sha256_file
from modules.key_manager import (
    KeyManager,
    KeyNotFoundError,
    KeyStatusError,
    KeyTypeMismatchError,
)
from modules.rsa_module import (
    RSASignatureError,
    parse_signature_payload,
    sign_file,
    verify_file_signature,
)


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Create and configure the CipherVault Flask application."""
    app = Flask(__name__)
    app.config.from_object(Config)
    app.config["CSRF_ENABLED"] = True

    if test_config:
        app.config.update(test_config)

    # Ensure directory paths are Path objects even if overridden in tests
    db_path = Path(app.config["DATABASE_PATH"])
    upload_dir = Path(app.config["UPLOAD_FOLDER"])
    temp_dir = Path(app.config.get("TEMP_FOLDER", upload_dir / "temp"))
    processed_dir = Path(app.config.get("PROCESSED_FOLDER", upload_dir / "processed"))

    db_path.parent.mkdir(parents=True, exist_ok=True)
    upload_dir.mkdir(parents=True, exist_ok=True)
    temp_dir.mkdir(parents=True, exist_ok=True)
    processed_dir.mkdir(parents=True, exist_ok=True)

    init_db(db_path)
    key_manager = KeyManager(db_path, app.config["VAULT_MASTER_KEY"])

    # ------------------------------------------------------------------
    # Security Helpers: CSRF, Safe Filenames, Path Containment, Auth
    # ------------------------------------------------------------------

    def get_csrf_token() -> str:
        token = session.get("csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["csrf_token"] = token
        return token

    @app.context_processor
    def inject_globals() -> dict[str, Any]:
        user = None
        if session.get("user_id"):
            user = get_user_by_id(db_path, session["user_id"])
        return {
            "csrf_token": get_csrf_token(),
            "current_user": user,
            "require_auth": bool(app.config.get("REQUIRE_AUTH", False)),
            "max_upload_mb": int(app.config.get("MAX_UPLOAD_MB", 50)),
        }

    @app.before_request
    def enforce_security_checks() -> Any:
        # Enforce CSRF on state-changing HTTP methods
        if app.config.get("CSRF_ENABLED", True) and request.method in {
            "POST",
            "PUT",
            "PATCH",
            "DELETE",
        }:
            expected = session.get("csrf_token", "")
            provided = (
                request.headers.get("X-CSRFToken")
                or request.headers.get("X-CSRF-Token")
                or request.form.get("csrf_token")
                or ""
            )
            if not expected or not provided or not hmac.compare_digest(expected, provided):
                return (
                    jsonify(
                        {
                            "success": False,
                            "error": "CSRF validation failed. Please refresh the page and try again.",
                        }
                    ),
                    403,
                )

        # Optional strict authentication gate if CIPHERVAULT_REQUIRE_AUTH=true
        if app.config.get("REQUIRE_AUTH", False):
            open_endpoints = {
                "landing",
                "auth_page",
                "register_page",
                "api_login",
                "api_register",
                "api_csrf_token",
                "static",
            }
            if request.endpoint and request.endpoint not in open_endpoints:
                if not session.get("user_id"):
                    if request.path.startswith("/api/") or request.is_json:
                        return (
                            jsonify({"success": False, "error": "Authentication required."}),
                            401,
                        )
                    return redirect(url_for("auth_page"))
        return None

    @app.after_request
    def apply_security_headers(response: Any) -> Any:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com data:; "
            "img-src 'self' data: blob:; "
            "connect-src 'self'; "
            "frame-ancestors 'self';",
        )
        return response

    def sanitize_upload_name(raw_name: str, fallback_prefix: str = "upload") -> str:
        if not raw_name or "\x00" in raw_name:
            raise ValueError("Invalid filename.")
        base = Path(raw_name).name
        cleaned = secure_filename(base)
        if not cleaned:
            suffix = Path(base).suffix
            safe_suffix = "".join(c for c in suffix if c.isalnum() or c == ".")[:12]
            cleaned = f"{fallback_prefix}_{uuid.uuid4().hex[:8]}{safe_suffix}"
        return cleaned[:180]

    def resolve_safe_child(parent_dir: Path, filename: str) -> Path:
        base_resolved = parent_dir.resolve()
        candidate = (base_resolved / Path(filename).name).resolve()
        if not candidate.is_relative_to(base_resolved):
            raise ValueError("Unsafe file path detected.")
        return candidate

    def save_temp_upload(file_storage: Any) -> tuple[Path, str, int]:
        if file_storage is None or not file_storage.filename:
            raise ValueError("No file was uploaded.")
        original_name = sanitize_upload_name(file_storage.filename)
        temp_name = f"{uuid.uuid4().hex}_{original_name}"
        temp_path = resolve_safe_child(temp_dir, temp_name)
        file_storage.save(str(temp_path))
        size = temp_path.stat().st_size
        if size == 0:
            temp_path.unlink(missing_ok=True)
            raise ValueError("Uploaded file is empty (0 bytes).")
        return temp_path, original_name, size

    def cleanup_file(path: Path | None) -> None:
        if path and path.exists():
            try:
                path.unlink()
            except OSError:
                pass

    def file_extension_label(filename: str) -> str:
        ext = Path(filename).suffix.lstrip(".").upper()
        return ext if ext else "FILE"

    def auth_required_if_configured(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            return fn(*args, **kwargs)
        return wrapper

    # ------------------------------------------------------------------
    # Error Handlers
    # ------------------------------------------------------------------

    @app.errorhandler(RequestEntityTooLarge)
    def handle_file_too_large(_err: RequestEntityTooLarge) -> Any:
        limit = int(app.config.get("MAX_UPLOAD_MB", 50))
        return (
            jsonify(
                {
                    "success": False,
                    "error": f"File exceeds the maximum allowed upload size of {limit} MB.",
                }
            ),
            413,
        )

    @app.errorhandler(404)
    def handle_not_found(_err: Any) -> Any:
        if request.path.startswith("/api/") or request.is_json:
            return jsonify({"success": False, "error": "Resource not found."}), 404
        return render_template("dashboard.html", active_page="dashboard"), 404

    # ------------------------------------------------------------------
    # HTML Page Routes
    # ------------------------------------------------------------------

    @app.route("/")
    def landing() -> str:
        return render_template("index.html", active_page="landing")

    @app.route("/dashboard")
    def dashboard_page() -> str:
        stats = get_dashboard_stats(db_path)
        return render_template("dashboard.html", active_page="dashboard", initial_stats=stats)

    @app.route("/encryption")
    def encryption_page() -> str:
        return render_template("encryption.html", active_page="encryption")

    @app.route("/rsa")
    def rsa_page() -> str:
        return render_template("rsa.html", active_page="rsa")

    @app.route("/integrity")
    def integrity_page() -> str:
        return render_template("integrity.html", active_page="integrity")

    @app.route("/vault")
    @app.route("/key-vault")
    def key_vault_page() -> str:
        return render_template("key_vault.html", active_page="vault")

    @app.route("/files")
    def files_page() -> str:
        return render_template("files.html", active_page="files")

    @app.route("/activity")
    def activity_page() -> str:
        return render_template("activity.html", active_page="activity")

    @app.route("/login")
    def auth_page() -> str:
        return render_template("auth.html", active_page="auth", mode="login")

    @app.route("/register")
    def register_page() -> str:
        return render_template("auth.html", active_page="auth", mode="register")

    # ------------------------------------------------------------------
    # CSRF & Authentication API (bcrypt)
    # ------------------------------------------------------------------

    @app.route("/api/csrf-token", methods=["GET"])
    def api_csrf_token() -> Any:
        return jsonify({"success": True, "csrf_token": get_csrf_token()})

    @app.route("/api/auth/register", methods=["POST"])
    def api_register() -> Any:
        payload = request.get_json(silent=True) or request.form
        try:
            user = register_user(
                db_path,
                username=str(payload.get("username", "")),
                email=str(payload.get("email", "")),
                password=str(payload.get("password", "")),
            )
            session["user_id"] = user["id"]
            session.permanent = True
            log_activity(
                db_path,
                event_type="AUTH_REGISTER",
                operation="Operator Registered",
                target_name=user["username"],
                status="Success",
                details="bcrypt password hash verified",
            )
            return jsonify({"success": True, "user": user, "message": "Account created successfully."}), 201
        except AuthError as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/auth/login", methods=["POST"])
    def api_login() -> Any:
        payload = request.get_json(silent=True) or request.form
        identifier = str(payload.get("identifier") or payload.get("username") or "")
        password = str(payload.get("password", ""))
        try:
            user = authenticate_user(db_path, identifier=identifier, password=password)
            session["user_id"] = user["id"]
            session.permanent = True
            log_activity(
                db_path,
                event_type="AUTH_LOGIN",
                operation="Operator Signed In",
                target_name=user["username"],
                status="Success",
                details="Authenticated via bcrypt",
            )
            return jsonify({"success": True, "user": user, "message": "Signed in successfully."})
        except AuthError as exc:
            log_activity(
                db_path,
                event_type="AUTH_LOGIN",
                operation="Sign In Attempt",
                target_name=identifier[:40],
                status="Failed",
                details="Invalid operator credentials",
            )
            return jsonify({"success": False, "error": str(exc)}), 401

    @app.route("/api/auth/logout", methods=["POST"])
    def api_logout() -> Any:
        session.pop("user_id", None)
        return jsonify({"success": True, "message": "Signed out."})

    @app.route("/api/auth/me", methods=["GET"])
    def api_me() -> Any:
        user_id = session.get("user_id")
        user = get_user_by_id(db_path, user_id) if user_id else None
        return jsonify({"success": True, "authenticated": bool(user), "user": user})

    # ------------------------------------------------------------------
    # AES-256-GCM Encryption & Decryption Routes
    # ------------------------------------------------------------------

    @app.route("/encrypt", methods=["POST"])
    @auth_required_if_configured
    def encrypt_route() -> Any:
        temp_path: Path | None = None
        output_path: Path | None = None
        try:
            uploaded = request.files.get("file")
            temp_path, original_name, orig_size = save_temp_upload(uploaded)

            requested_key_id = (request.form.get("key_id") or "").strip()
            if requested_key_id:
                aes_key = key_manager.get_aes_key_bytes(requested_key_id)
                key_id = requested_key_id
            else:
                key_meta = key_manager.create_aes_key(label=f"AES for {original_name}")
                key_id = key_meta["key_id"]
                aes_key = key_manager.get_aes_key_bytes(key_id)

            file_id = uuid.uuid4().hex
            encrypted_display_name = f"{original_name}.enc"
            stored_name = f"{file_id}_{encrypted_display_name}"
            output_path = resolve_safe_child(processed_dir, stored_name)

            pt_size, enc_size = encrypt_file(
                temp_path, output_path, aes_key, original_filename=original_name
            )

            record_file(
                db_path,
                file_id=file_id,
                original_name=encrypted_display_name,
                stored_name=stored_name,
                file_type="ENC",
                file_size=enc_size,
                operation="Encrypted",
                related_key_id=key_id,
            )
            log_activity(
                db_path,
                event_type="FILE_ENCRYPTED",
                operation="File Encrypted",
                target_name=original_name,
                key_id=key_id,
                status="Success",
                details=f"AES-256-GCM • {pt_size} bytes -> {enc_size} bytes",
            )

            return jsonify(
                {
                    "success": True,
                    "key_id": key_id,
                    "file_id": file_id,
                    "original_name": original_name,
                    "encrypted_name": encrypted_display_name,
                    "original_size": pt_size,
                    "encrypted_size": enc_size,
                    "download_url": url_for("api_download_file", file_id=file_id),
                    "message": "File encrypted successfully with AES-256-GCM.",
                }
            )
        except (ValueError, KeyNotFoundError, KeyTypeMismatchError) as exc:
            cleanup_file(output_path)
            return jsonify({"success": False, "error": str(exc)}), 400
        except Exception:
            cleanup_file(output_path)
            return jsonify({"success": False, "error": "Encryption failed due to an internal error."}), 500
        finally:
            cleanup_file(temp_path)

    @app.route("/decrypt", methods=["POST"])
    @auth_required_if_configured
    def decrypt_route() -> Any:
        temp_path: Path | None = None
        output_path: Path | None = None
        key_id = (request.form.get("key_id") or "").strip()
        uploaded = request.files.get("file")
        uploaded_name = uploaded.filename if uploaded and uploaded.filename else "unknown.enc"

        try:
            if not key_id:
                raise ValueError("Please enter the Key ID associated with this encrypted file.")

            temp_path, safe_enc_name, _ = save_temp_upload(uploaded)
            aes_key = key_manager.get_aes_key_bytes(key_id)

            file_id = uuid.uuid4().hex
            temp_out_name = f"{file_id}_decrypted.bin"
            output_path = resolve_safe_child(processed_dir, temp_out_name)

            recovered_name, dec_size = decrypt_file(temp_path, output_path, aes_key)
            clean_recovered = sanitize_upload_name(recovered_name, fallback_prefix="decrypted")
            final_stored_name = f"{file_id}_{clean_recovered}"
            final_output_path = resolve_safe_child(processed_dir, final_stored_name)
            output_path.rename(final_output_path)
            output_path = final_output_path

            record_file(
                db_path,
                file_id=file_id,
                original_name=clean_recovered,
                stored_name=final_stored_name,
                file_type=file_extension_label(clean_recovered),
                file_size=dec_size,
                operation="Decrypted",
                related_key_id=key_id,
            )
            log_activity(
                db_path,
                event_type="FILE_DECRYPTED",
                operation="File Decrypted",
                target_name=clean_recovered,
                key_id=key_id,
                status="Success",
                details=f"AES-256-GCM tag verified • {dec_size} bytes",
            )

            return jsonify(
                {
                    "success": True,
                    "key_id": key_id,
                    "file_id": file_id,
                    "original_name": clean_recovered,
                    "decrypted_size": dec_size,
                    "download_url": url_for("api_download_file", file_id=file_id),
                    "message": "File decrypted and authenticated successfully.",
                }
            )
        except (
            ValueError,
            KeyNotFoundError,
            KeyTypeMismatchError,
            AESFormatError,
            AESAuthenticationError,
        ) as exc:
            cleanup_file(output_path)
            log_activity(
                db_path,
                event_type="FILE_DECRYPTED",
                operation="File Decryption Failed",
                target_name=Path(uploaded_name).name[:120],
                key_id=key_id,
                status="Failed",
                details=str(exc)[:180],
            )
            return jsonify({"success": False, "error": str(exc)}), 400
        except Exception:
            cleanup_file(output_path)
            return jsonify({"success": False, "error": "Decryption failed unexpectedly."}), 500
        finally:
            cleanup_file(temp_path)

    # ------------------------------------------------------------------
    # RSA Key Generation, Digital Signing & Verification Routes
    # ------------------------------------------------------------------

    @app.route("/generate-rsa-keys", methods=["POST"])
    @auth_required_if_configured
    def generate_rsa_keys_route() -> Any:
        payload = request.get_json(silent=True) or request.form
        try:
            key_size = int(payload.get("key_size", 2048))
        except (ValueError, TypeError):
            return jsonify({"success": False, "error": "Invalid RSA key size."}), 400

        label = str(payload.get("label", "")).strip()
        try:
            meta = key_manager.create_rsa_keypair(key_size=key_size, label=label)
            log_activity(
                db_path,
                event_type="RSA_KEYGEN",
                operation="RSA Key Pair Generated",
                target_name=meta["key_type"],
                key_id=meta["key_id"],
                status="Success",
                details=f"SHA-256 fingerprint: {meta['fingerprint'][:16]}...",
            )
            return jsonify(
                {
                    "success": True,
                    "key": meta,
                    "key_id": meta["key_id"],
                    "key_type": meta["key_type"],
                    "public_key_pem": meta["public_key_pem"],
                    "fingerprint": meta["fingerprint"],
                    "created_at": meta["created_at"],
                    "message": f"{meta['key_type']} key pair generated. Private key sealed in vault.",
                }
            )
        except RSASignatureError as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/sign", methods=["POST"])
    @auth_required_if_configured
    def sign_route() -> Any:
        temp_path: Path | None = None
        output_path: Path | None = None
        key_id = (request.form.get("key_id") or "").strip()

        try:
            if not key_id:
                raise ValueError("Please select or enter an RSA Key ID to sign the file.")

            temp_path, original_name, orig_size = save_temp_upload(request.files.get("file"))
            private_pem = key_manager.get_rsa_private_pem(key_id)
            sig_bytes = sign_file(temp_path, private_pem)
            sig_b64 = base64.b64encode(sig_bytes).decode("ascii")

            sig_payload = {
                "platform": "CipherVault",
                "algorithm": "RSA-PSS-SHA256",
                "key_id": key_id,
                "filename": original_name,
                "signature": sig_b64,
                "created_at": utc_now_iso(),
            }
            sig_json_bytes = json.dumps(sig_payload, indent=2).encode("utf-8")

            file_id = uuid.uuid4().hex
            sig_display_name = f"{original_name}.sig"
            stored_name = f"{file_id}_{sig_display_name}"
            output_path = resolve_safe_child(processed_dir, stored_name)
            output_path.write_bytes(sig_json_bytes)

            record_file(
                db_path,
                file_id=file_id,
                original_name=sig_display_name,
                stored_name=stored_name,
                file_type="SIG",
                file_size=len(sig_json_bytes),
                operation="Signature",
                related_key_id=key_id,
            )
            log_activity(
                db_path,
                event_type="SIGNATURE_CREATED",
                operation="Digital Signature Created",
                target_name=original_name,
                key_id=key_id,
                status="Success",
                details=f"RSA-PSS SHA-256 • {orig_size} bytes signed",
            )

            return jsonify(
                {
                    "success": True,
                    "key_id": key_id,
                    "file_id": file_id,
                    "filename": original_name,
                    "signature_filename": sig_display_name,
                    "signature": sig_b64,
                    "download_url": url_for("api_download_file", file_id=file_id),
                    "message": "Digital signature generated successfully.",
                }
            )
        except (
            ValueError,
            KeyNotFoundError,
            KeyTypeMismatchError,
            KeyStatusError,
            RSASignatureError,
        ) as exc:
            cleanup_file(output_path)
            return jsonify({"success": False, "error": str(exc)}), 400
        except Exception:
            cleanup_file(output_path)
            return jsonify({"success": False, "error": "Signing failed unexpectedly."}), 500
        finally:
            cleanup_file(temp_path)

    @app.route("/verify-signature", methods=["POST"])
    @auth_required_if_configured
    def verify_signature_route() -> Any:
        temp_file_path: Path | None = None
        temp_sig_path: Path | None = None
        key_id = (request.form.get("key_id") or "").strip()
        public_key_input = (request.form.get("public_key_pem") or "").strip()

        try:
            temp_file_path, original_name, _ = save_temp_upload(request.files.get("file"))

            sig_file = request.files.get("signature_file")
            sig_text = (request.form.get("signature") or "").strip()

            if sig_file and sig_file.filename:
                temp_sig_path, _, _ = save_temp_upload(sig_file)
                raw_sig_payload: bytes | str = temp_sig_path.read_bytes()
            elif sig_text:
                raw_sig_payload = sig_text
            else:
                raise ValueError("Please upload a .sig signature file or paste a Base64 signature.")

            sig_bytes, embedded_key_id = parse_signature_payload(raw_sig_payload)
            effective_key_id = key_id or (embedded_key_id or "")

            if public_key_input:
                public_pem = public_key_input
            elif effective_key_id:
                public_pem = key_manager.get_rsa_public_pem(effective_key_id)
            else:
                raise ValueError("Please select an RSA Key ID or paste a PEM public key.")

            is_valid = verify_file_signature(temp_file_path, sig_bytes, public_pem)

            log_activity(
                db_path,
                event_type="SIGNATURE_VERIFIED",
                operation="Signature Verified",
                target_name=original_name,
                key_id=effective_key_id,
                status="Verified" if is_valid else "Failed",
                details="Valid RSA-PSS signature" if is_valid else "Signature mismatch or file modified",
            )

            return jsonify(
                {
                    "success": True,
                    "valid": is_valid,
                    "key_id": effective_key_id,
                    "filename": original_name,
                    "message": (
                        "Signature is VALID. File authenticity and integrity confirmed."
                        if is_valid
                        else "Signature is INVALID. File may be tampered or signed with a different key."
                    ),
                }
            )
        except (
            ValueError,
            KeyNotFoundError,
            KeyTypeMismatchError,
            RSASignatureError,
        ) as exc:
            return jsonify({"success": False, "error": str(exc)}), 400
        except Exception:
            return jsonify({"success": False, "error": "Signature verification failed unexpectedly."}), 500
        finally:
            cleanup_file(temp_file_path)
            cleanup_file(temp_sig_path)

    # ------------------------------------------------------------------
    # SHA-256 Integrity Routes
    # ------------------------------------------------------------------

    @app.route("/hash", methods=["POST"])
    @auth_required_if_configured
    def hash_route() -> Any:
        temp_path: Path | None = None
        output_path: Path | None = None
        try:
            temp_path, original_name, file_size = save_temp_upload(request.files.get("file"))
            digest = compute_sha256_file(temp_path)

            report_text = (
                f"CipherVault SHA-256 Integrity Digest\n"
                f"=====================================\n"
                f"Filename   : {original_name}\n"
                f"File Size  : {file_size} bytes\n"
                f"Algorithm  : SHA-256\n"
                f"Timestamp  : {utc_now_iso()}\n"
                f"SHA-256    : {digest}\n\n"
                f"{digest}  {original_name}\n"
            )
            report_bytes = report_text.encode("utf-8")

            file_id = uuid.uuid4().hex
            report_display_name = f"{original_name}.sha256.txt"
            stored_name = f"{file_id}_{report_display_name}"
            output_path = resolve_safe_child(processed_dir, stored_name)
            output_path.write_bytes(report_bytes)

            record_file(
                db_path,
                file_id=file_id,
                original_name=report_display_name,
                stored_name=stored_name,
                file_type="TXT",
                file_size=len(report_bytes),
                operation="Hash Report",
            )
            log_activity(
                db_path,
                event_type="HASH_GENERATED",
                operation="SHA-256 Hash Generated",
                target_name=original_name,
                status="Success",
                details=f"Digest: {digest[:16]}...",
            )

            return jsonify(
                {
                    "success": True,
                    "filename": original_name,
                    "file_size": file_size,
                    "sha256": digest,
                    "file_id": file_id,
                    "download_url": url_for("api_download_file", file_id=file_id),
                }
            )
        except ValueError as exc:
            cleanup_file(output_path)
            return jsonify({"success": False, "error": str(exc)}), 400
        except Exception:
            cleanup_file(output_path)
            return jsonify({"success": False, "error": "Hash generation failed."}), 500
        finally:
            cleanup_file(temp_path)

    @app.route("/verify-hash", methods=["POST"])
    @auth_required_if_configured
    def verify_hash_route() -> Any:
        temp_path: Path | None = None
        try:
            temp_path, original_name, file_size = save_temp_upload(request.files.get("file"))
            expected_hash = request.form.get("expected_hash") or ""
            result = verify_sha256_file(temp_path, expected_hash)

            log_activity(
                db_path,
                event_type="INTEGRITY_CHECKED",
                operation="File Integrity Checked",
                target_name=original_name,
                status="Verified" if result["verified"] else "Compromised",
                details=(
                    f"Matched {result['actual_hash'][:16]}..."
                    if result["verified"]
                    else f"Mismatch (got {result['actual_hash'][:12]}...)"
                ),
            )

            return jsonify(
                {
                    "success": True,
                    "verified": result["verified"],
                    "actual_hash": result["actual_hash"],
                    "expected_hash": result["expected_hash"],
                    "filename": original_name,
                    "file_size": file_size,
                    "message": (
                        "File integrity verified. SHA-256 hashes match exactly."
                        if result["verified"]
                        else "File integrity compromised. SHA-256 hashes do not match."
                    ),
                }
            )
        except ValueError as exc:
            return jsonify({"success": False, "error": str(exc)}), 400
        except Exception:
            return jsonify({"success": False, "error": "Integrity verification failed."}), 500
        finally:
            cleanup_file(temp_path)

    # ------------------------------------------------------------------
    # Key Vault Routes (/keys and /keys/<key_id>)
    # ------------------------------------------------------------------

    @app.route("/keys", methods=["GET"])
    @auth_required_if_configured
    def keys_list_route() -> Any:
        key_type = request.args.get("type", "ALL")
        search = request.args.get("q", "")
        keys = key_manager.list_keys(key_type_filter=key_type, search=search)
        return jsonify({"success": True, "keys": keys, "count": len(keys)})

    @app.route("/keys/<key_id>", methods=["GET"])
    @auth_required_if_configured
    def key_detail_route(key_id: str) -> Any:
        meta = key_manager.get_key_metadata(key_id)
        if not meta:
            return jsonify({"success": False, "error": "Key not found."}), 404
        return jsonify({"success": True, "key": meta})

    @app.route("/keys/<key_id>", methods=["DELETE"])
    @auth_required_if_configured
    def key_delete_route(key_id: str) -> Any:
        deleted = key_manager.delete_key(key_id)
        if not deleted:
            return jsonify({"success": False, "error": "Key not found."}), 404
        log_activity(
            db_path,
            event_type="KEY_DELETED",
            operation="Key Deleted",
            target_name=deleted["key_type"],
            key_id=key_id,
            status="Success",
            details="Removed from encrypted Key Vault",
        )
        return jsonify({"success": True, "deleted_key_id": key_id, "message": "Key deleted from vault."})

    # ------------------------------------------------------------------
    # Dashboard Stats, File Management & Activity History APIs
    # ------------------------------------------------------------------

    @app.route("/api/stats", methods=["GET"])
    @auth_required_if_configured
    def api_stats() -> Any:
        stats = get_dashboard_stats(db_path)
        return jsonify({"success": True, "stats": stats})

    @app.route("/api/files", methods=["GET"])
    @auth_required_if_configured
    def api_list_files() -> Any:
        operation = request.args.get("operation", "ALL")
        search = request.args.get("q", "")
        files = list_files(db_path, operation=operation, search=search)
        for item in files:
            item["download_url"] = url_for("api_download_file", file_id=item["file_id"])
        return jsonify({"success": True, "files": files, "count": len(files)})

    @app.route("/api/files/<file_id>/download", methods=["GET"])
    @auth_required_if_configured
    def api_download_file(file_id: str) -> Any:
        record = get_file_record(db_path, file_id)
        if not record or not record.get("download_available"):
            abort(404)
        try:
            target_path = resolve_safe_child(processed_dir, record["stored_name"])
        except ValueError:
            abort(404)

        if not target_path.exists():
            abort(404)

        return send_file(
            str(target_path),
            as_attachment=True,
            download_name=record["original_name"],
        )

    @app.route("/api/files/<file_id>", methods=["DELETE"])
    @auth_required_if_configured
    def api_delete_file(file_id: str) -> Any:
        record = delete_file_record(db_path, file_id)
        if not record:
            return jsonify({"success": False, "error": "File record not found."}), 404
        try:
            target_path = resolve_safe_child(processed_dir, record["stored_name"])
            cleanup_file(target_path)
        except ValueError:
            pass

        log_activity(
            db_path,
            event_type="FILE_DELETED",
            operation="Temporary File Deleted",
            target_name=record["original_name"],
            key_id=record.get("related_key_id", ""),
            status="Success",
            details=f"Purged {record['operation']} artifact",
        )
        return jsonify({"success": True, "message": "File deleted securely."})

    @app.route("/api/files/cleanup", methods=["POST"])
    @auth_required_if_configured
    def api_cleanup_files() -> Any:
        files = list_files(db_path, limit=500)
        removed_count = 0
        for item in files:
            record = delete_file_record(db_path, item["file_id"])
            if record:
                try:
                    cleanup_file(resolve_safe_child(processed_dir, record["stored_name"]))
                except ValueError:
                    pass
                removed_count += 1

        # Clean any stray files inside temp_dir
        for stray in temp_dir.glob("*"):
            if stray.is_file():
                cleanup_file(stray)

        log_activity(
            db_path,
            event_type="FILE_DELETED",
            operation="Workspace Storage Purged",
            target_name=f"{removed_count} files",
            status="Success",
            details="Cleared temporary and processed files",
        )
        return jsonify({"success": True, "removed": removed_count, "message": f"Cleared {removed_count} files."})

    @app.route("/api/activity", methods=["GET"])
    @auth_required_if_configured
    def api_activity() -> Any:
        event_type = request.args.get("event_type", "ALL")
        search = request.args.get("q", "")
        logs = list_activity_logs(db_path, event_type=event_type, search=search, limit=200)
        return jsonify({"success": True, "logs": logs, "count": len(logs)})

    return app


if __name__ == "__main__":
    Config.ensure_directories()
    application = create_app()
    application.run(
        host=Config.HOST,
        port=Config.PORT,
        debug=Config.DEBUG,
    )
