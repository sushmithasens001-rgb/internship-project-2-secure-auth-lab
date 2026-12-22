"""Server-side opaque session management with expiry, rotation, and revocation."""

from __future__ import annotations

import time
from typing import Any

from flask import Response, current_app

from auth_app.db import get_db
from auth_app.security import (
    generate_csrf_token,
    generate_session_token,
    hash_session_token,
    sanitize_user_agent,
)


def create_session(
    user_id: int,
    *,
    client_ip: str = "",
    user_agent: str = "",
) -> dict[str, Any]:
    """Create a fresh server-side session and return the raw cookie token once."""
    now = int(time.time())
    max_age = int(current_app.config["SESSION_MAX_AGE_SECONDS"])
    expires_at = now + max_age

    raw_token = generate_session_token()
    token_hash = hash_session_token(raw_token)
    csrf_token = generate_csrf_token()

    db = get_db()
    db.execute(
        """
        INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, last_seen_at, expires_at, user_agent, client_ip)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            token_hash,
            user_id,
            csrf_token,
            now,
            now,
            expires_at,
            sanitize_user_agent(user_agent),
            (client_ip or "")[:64],
        ),
    )
    db.commit()

    return {
        "raw_token": raw_token,
        "csrf_token": csrf_token,
        "created_at": now,
        "expires_at": expires_at,
        "max_age": max_age,
    }


def get_active_session(raw_token: str | None) -> dict[str, Any] | None:
    """Resolve and validate an opaque session token against DB expiry and idle limits."""
    if not raw_token or not isinstance(raw_token, str):
        return None

    now = int(time.time())
    idle_seconds = int(current_app.config["SESSION_IDLE_MINUTES"]) * 60
    token_hash = hash_session_token(raw_token)

    db = get_db()
    row = db.execute(
        """
        SELECT
            s.id AS session_id,
            s.user_id,
            s.csrf_token,
            s.created_at,
            s.last_seen_at,
            s.expires_at,
            s.revoked_at,
            u.email,
            u.full_name,
            u.role,
            u.is_active
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ?
        """,
        (token_hash,),
    ).fetchone()

    if row is None:
        return None
    if row["revoked_at"] is not None or not row["is_active"]:
        return None
    if now >= row["expires_at"] or (now - row["last_seen_at"]) >= idle_seconds:
        # Cleanly mark expired session as revoked so it cannot be reused.
        db.execute(
            "UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
            (now, row["session_id"]),
        )
        db.commit()
        return None

    # Update sliding idle timestamp
    db.execute(
        "UPDATE sessions SET last_seen_at = ? WHERE id = ?",
        (now, row["session_id"]),
    )
    db.commit()

    result = dict(row)
    result["remaining_seconds"] = max(0, row["expires_at"] - now)
    return result


def revoke_session(raw_token: str | None) -> bool:
    """Revoke and delete a server-side session row immediately."""
    if not raw_token or not isinstance(raw_token, str):
        return False

    token_hash = hash_session_token(raw_token)
    db = get_db()
    cursor = db.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
    db.commit()
    return cursor.rowcount > 0


def attach_session_cookie(response: Response, raw_token: str, max_age: int) -> None:
    """Set the hardened authentication session cookie on the HTTP response."""
    response.set_cookie(
        key=current_app.config["SESSION_COOKIE_NAME"],
        value=raw_token,
        max_age=max_age,
        httponly=bool(current_app.config["COOKIE_HTTPONLY"]),
        secure=bool(current_app.config["COOKIE_SECURE"]),
        samesite=current_app.config["COOKIE_SAMESITE"],
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    """Expire and clear the authentication cookie with matching protective flags."""
    response.set_cookie(
        key=current_app.config["SESSION_COOKIE_NAME"],
        value="",
        max_age=0,
        expires=0,
        httponly=bool(current_app.config["COOKIE_HTTPONLY"]),
        secure=bool(current_app.config["COOKIE_SECURE"]),
        samesite=current_app.config["COOKIE_SAMESITE"],
        path="/",
    )
