"""Redacted security audit event logging (never logs passwords or raw tokens)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import current_app

from auth_app.db import get_db
from auth_app.security import mask_email


def record_audit_event(
    event_type: str,
    outcome: str,
    *,
    user_id: int | None = None,
    email: str | None = None,
    client_ip: str = "",
    detail: str = "",
) -> dict[str, Any]:
    """Persist a redacted security event to SQLite and optional JSONL log."""
    event_time = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    email_masked = mask_email(email) if email else ""
    safe_detail = detail[:200]
    safe_ip = (client_ip or "")[:64]

    db = get_db()
    db.execute(
        """
        INSERT INTO audit_events (event_time, event_type, outcome, user_id, email_masked, client_ip, detail)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (event_time, event_type, outcome, user_id, email_masked, safe_ip, safe_detail),
    )
    db.commit()

    record: dict[str, Any] = {
        "event_time": event_time,
        "event_type": event_type,
        "outcome": outcome,
        "user_id": user_id,
        "email_masked": email_masked,
        "client_ip": safe_ip,
        "detail": safe_detail,
    }

    log_path_str = current_app.config.get("AUDIT_LOG_PATH")
    if log_path_str:
        log_path = Path(log_path_str)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, separators=(",", ":")) + "\n")

    return record


def get_user_audit_events(user_id: int, limit: int = 12) -> list[dict[str, Any]]:
    """Return the most recent redacted security events for a specific user."""
    bounded_limit = max(1, min(int(limit), 50))
    db = get_db()
    rows = db.execute(
        """
        SELECT event_time, event_type, outcome, client_ip, detail
        FROM audit_events
        WHERE user_id = ?
        ORDER BY id DESC
        LIMIT ?
        """,
        (user_id, bounded_limit),
    ).fetchall()
    return [dict(row) for row in rows]
