# CipherVault — Advanced Secure File Protection Platform

CipherVault is a full-stack cybersecurity web application built with **Python Flask**, **PyCryptodome**, **SQLite**, **bcrypt**, and modern **HTML5 / CSS3 / JavaScript**.

## Cryptographic & Security Features

- **AES-256-GCM File Encryption & Decryption**: Encrypts files with unique 256-bit keys and 96-bit nonces, binding container headers and original filename metadata as Associated Authenticated Data (AAD). Any wrong key or single-byte modification fails GCM tag verification before plaintext is released.
- **RSA-2048+ Digital Signatures (RSA-PSS + SHA-256)**: Generates RSA-2048 / 3072 / 4096 key pairs, signs files using RSA-PSS, exports portable `.sig` verification bundles, and validates file authenticity using public keys only.
- **SHA-256 Integrity Verification**: Streams files in chunks to compute SHA-256 digests, exports `.sha256.txt` verification reports, and compares expected vs. actual hashes in constant time (`hmac.compare_digest`).
- **Master-Key Sealed Key Vault**: Wraps every AES secret key and RSA private key with AES-256-GCM under `VAULT_MASTER_KEY` before persisting to SQLite. Raw secret/private keys are never returned to the frontend or API callers.
- **File Management & Persistent Audit Log**: Tracks encrypted archives, decrypted outputs, `.sig` files, and hash reports without exposing internal server paths, alongside a full SQLite security activity history.
- **Security Controls**: CSRF protection on state-changing requests, `werkzeug.utils.secure_filename` + strict path containment checks, configurable upload limits, automatic temporary file cleanup, `bcrypt` operator authentication, and Content Security Policy / security headers.

> **Security Note**: This platform is engineered for educational and local/capstone security workflows. Before internet-facing production deployment, enable `CIPHERVAULT_REQUIRE_AUTH=true`, supply strong `CIPHERVAULT_SECRET_KEY` and `CIPHERVAULT_MASTER_KEY` environment secrets, serve behind HTTPS with `CIPHERVAULT_SECURE_COOKIES=true` and a WSGI server (e.g., Gunicorn/Waitress), and conduct dedicated penetration testing.

## Project Structure

```text
cryptography capstone/
├── app.py
├── config.py
├── requirements.txt
├── .env.example
├── .gitignore
├── README.md
├── modules/
│   ├── __init__.py
│   ├── aes_module.py
│   ├── auth_module.py
│   ├── db.py
│   ├── hash_module.py
│   ├── key_manager.py
│   └── rsa_module.py
├── database/
├── uploads/
│   ├── temp/
│   └── processed/
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── dashboard.html
│   ├── encryption.html
│   ├── rsa.html
│   ├── integrity.html
│   ├── key_vault.html
│   ├── files.html
│   ├── activity.html
│   └── auth.html
├── static/
│   ├── css/
│   │   └── style.css
│   ├── js/
│   │   ├── app.js
│   │   ├── landing.js
│   │   ├── encryption.js
│   │   ├── rsa.js
│   │   ├── integrity.js
│   │   ├── vault.js
│   │   ├── files.js
│   │   ├── activity.js
│   │   └── auth.js
│   └── images/
│       └── logo.svg
└── tests/
    └── test_ciphervault.py
```

## Installation & Running

1. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```
2. **(Optional) Configure environment variables** by copying `.env.example` to `.env`:
   ```bash
   cp .env.example .env
   ```
3. **Start the application**:
   ```bash
   python app.py
   ```
   Open `http://127.0.0.1:5000` in your browser.

## Testing

Run the automated end-to-end test suite:
```bash
pytest -v
```
