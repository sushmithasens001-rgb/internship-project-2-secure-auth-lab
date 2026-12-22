"""Cryptographic helpers for password hashing, session tokens, CSRF, and redaction."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from functools import lru_cache

import bcrypt

# bcrypt processes at most 72 UTF-8 bytes; we explicitly enforce this upper bound
# in validation rather than silently truncating passwords.
BCRYPT_MAX_BYTES = 72


def hash_password(password: str, rounds: int = 12) -> str:
    """Hash a plaintext password using bcrypt with a fresh random per-user salt."""
    password_bytes = password.encode("utf-8")
    if len(password_bytes) > BCRYPT_MAX_BYTES:
        raise ValueError(f"Password exceeds bcrypt limit of {BCRYPT_MAX_BYTES} bytes.")
    salt = bcrypt.gensalt(rounds=rounds)
    return bcrypt.hashpw(password_bytes, salt).decode("utf-8")


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored bcrypt hash in constant-time style."""
    try:
        password_bytes = password.encode("utf-8")
        if len(password_bytes) > BCRYPT_MAX_BYTES:
            return False
        return bcrypt.checkpw(password_bytes, stored_hash.encode("utf-8"))
    except (ValueError, TypeError):
        return False


@lru_cache(maxsize=4)
def get_dummy_hash(rounds: int = 12) -> str:
    """Return a cached dummy bcrypt hash to equalize timing when email is unknown."""
    dummy_secret = secrets.token_urlsafe(24)
    return hash_password(dummy_secret, rounds=rounds)


def generate_session_token() -> str:
    """Generate a 256-bit CSPRNG opaque session identifier."""
    return secrets.token_urlsafe(32)


def hash_session_token(raw_token: str) -> str:
    """Hash an opaque session token with SHA-256 before database storage.

    Even if the SQLite database is leaked, raw bearer cookies cannot be recovered.
    """
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_csrf_token() -> str:
    """Generate a 256-bit CSPRNG synchronizer CSRF token bound to the session."""
    return secrets.token_urlsafe(32)


def constant_time_equals(a: str, b: str) -> bool:
    """Compare two strings using constant-time comparison to avoid timing leaks."""
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def mask_email(email: str) -> str:
    """Mask an email address for redacted logs (e.g., 'alice@portal.example' -> 'a***@portal.example')."""
    if not email or "@" not in email:
        return "redacted"
    local, domain = email.rsplit("@", 1)
    if len(local) <= 1:
        masked_local = "*"
    else:
        masked_local = f"{local[0]}***"
    return f"{masked_local}@{domain}"


def sanitize_user_agent(user_agent: str | None) -> str:
    """Strip control characters and bound user agent length for safe storage."""
    if not user_agent:
        return ""
    cleaned = "".join(ch for ch in user_agent if 32 <= ord(ch) <= 126)
    return cleaned[:200]
