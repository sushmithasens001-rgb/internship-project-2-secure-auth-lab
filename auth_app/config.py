"""Configuration management for the Student Portal Authentication Service."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(value: str | None, default: int, minimum: int = 1) -> int:
    if value is None:
        return default
    try:
        parsed = int(value.strip())
    except ValueError:
        return default
    return max(parsed, minimum)


class Config:
    """Default defensive configuration loaded from environment variables."""

    APP_NAME = "CampusGate Student Portal"
    APP_ENV = os.getenv("APP_ENV", "development").strip().lower()
    DEBUG = False
    TESTING = False

    # Generate an ephemeral CSPRNG secret if none is provided.
    # Never hardcode production secrets in source control.
    SECRET_KEY = os.getenv("SECRET_KEY") or secrets.token_hex(32)

    DATABASE_PATH = os.getenv(
        "DATABASE_PATH", str(BASE_DIR / "instance" / "auth_lab.db")
    )
    AUDIT_LOG_PATH = os.getenv(
        "AUDIT_LOG_PATH", str(BASE_DIR / "instance" / "auth_audit.jsonl")
    )

    # Strong slow hashing (bcrypt cost 12 is recommended for interactive logins)
    BCRYPT_ROUNDS = _parse_int(os.getenv("BCRYPT_ROUNDS"), default=12, minimum=4)

    # Cookie settings: default Secure=True in production, conditional for localhost HTTP
    COOKIE_SECURE = _parse_bool(
        os.getenv("COOKIE_SECURE"),
        default=(APP_ENV == "production"),
    )
    COOKIE_HTTPONLY = True
    COOKIE_SAMESITE = os.getenv("COOKIE_SAMESITE", "Strict").strip().capitalize()
    if COOKIE_SAMESITE not in {"Strict", "Lax"}:
        COOKIE_SAMESITE = "Strict"
    SESSION_COOKIE_NAME = os.getenv("SESSION_COOKIE_NAME", "portal_session").strip()

    # Session lifetimes
    SESSION_MAX_AGE_SECONDS = _parse_int(
        os.getenv("SESSION_MAX_AGE_SECONDS"), default=1800, minimum=1
    )
    SESSION_IDLE_MINUTES = _parse_int(
        os.getenv("SESSION_IDLE_MINUTES"), default=30, minimum=1
    )

    # Rate limits (Flask-Limiter expressions)
    LOGIN_RATE_LIMIT = os.getenv("LOGIN_RATE_LIMIT", "5 per 15 minutes")
    REGISTER_RATE_LIMIT = os.getenv("REGISTER_RATE_LIMIT", "10 per hour")
    LOGOUT_RATE_LIMIT = os.getenv("LOGOUT_RATE_LIMIT", "30 per minute")
    DEFAULT_RATE_LIMIT = os.getenv("DEFAULT_RATE_LIMIT", "120 per minute")
    RATELIMIT_STORAGE_URI = os.getenv("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_HEADERS_ENABLED = True

    # Payload limit (16 KB) to mitigate oversized JSON body DoS
    MAX_CONTENT_LENGTH = 16 * 1024

    # Generic message returned for all login failures to stop user enumeration
    GENERIC_AUTH_ERROR = "Invalid email or password."
