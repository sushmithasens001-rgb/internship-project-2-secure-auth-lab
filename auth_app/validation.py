"""Strict server-side input validation and JSON parsing."""

from __future__ import annotations

import re
from typing import Any

from flask import Request

from auth_app.security import BCRYPT_MAX_BYTES

# Practical RFC-inspired email pattern (no spaces, single @, valid domain TLD >= 2 chars)
EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
NAME_ALLOWED_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .'\-]{1,79}$")


class ValidationError(ValueError):
    """Raised when client input fails server-side validation."""

    def __init__(self, message: str, field_errors: dict[str, str] | None = None):
        super().__init__(message)
        self.message = message
        self.field_errors = field_errors or {}


def parse_json_object(req: Request, allowed_fields: set[str]) -> dict[str, Any]:
    """Ensure the request body is a JSON object with no unexpected fields."""
    if not req.is_json:
        raise ValidationError("Request Content-Type must be application/json.")

    payload = req.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ValidationError("Request body must be a valid JSON object.")

    unexpected = sorted(set(payload.keys()) - allowed_fields)
    if unexpected:
        raise ValidationError(
            "Unexpected field(s) provided.",
            {field: "Field is not allowed." for field in unexpected},
        )
    return payload


def _validate_email(raw_email: Any) -> tuple[str | None, str | None]:
    if not isinstance(raw_email, str):
        return None, "Email must be a string."
    email = raw_email.strip().lower()
    if not email:
        return None, "Email is required."
    if len(email) > 254:
        return None, "Email must be 254 characters or fewer."
    if not EMAIL_RE.match(email):
        return None, "Please enter a valid email address."
    return email, None


def _validate_full_name(raw_name: Any) -> tuple[str | None, str | None]:
    if not isinstance(raw_name, str):
        return None, "Full name must be a string."
    name = " ".join(raw_name.strip().split())
    if len(name) < 2 or len(name) > 80:
        return None, "Full name must be between 2 and 80 characters."
    if not NAME_ALLOWED_RE.match(name):
        return None, "Full name contains unsupported characters."
    return name, None


def _validate_registration_password(raw_password: Any) -> tuple[str | None, str | None]:
    if not isinstance(raw_password, str):
        return None, "Password must be a string."
    if len(raw_password) < 8:
        return None, "Password must be at least 8 characters long."
    if len(raw_password.encode("utf-8")) > BCRYPT_MAX_BYTES:
        return None, f"Password must not exceed {BCRYPT_MAX_BYTES} UTF-8 bytes."
    if not any(ch.islower() for ch in raw_password):
        return None, "Password must include at least one lowercase letter."
    if not any(ch.isupper() for ch in raw_password):
        return None, "Password must include at least one uppercase letter."
    if not any(ch.isdigit() for ch in raw_password):
        return None, "Password must include at least one number."
    if not any(not ch.isalnum() for ch in raw_password):
        return None, "Password must include at least one special character."
    return raw_password, None


def validate_registration_payload(req: Request) -> dict[str, str]:
    """Validate and normalize registration input strictly on the server."""
    payload = parse_json_object(req, allowed_fields={"email", "password", "full_name"})
    errors: dict[str, str] = {}

    email, err = _validate_email(payload.get("email"))
    if err:
        errors["email"] = err

    full_name, err = _validate_full_name(payload.get("full_name"))
    if err:
        errors["full_name"] = err

    password, err = _validate_registration_password(payload.get("password"))
    if err:
        errors["password"] = err

    if errors:
        raise ValidationError("Invalid registration input.", errors)

    return {
        "email": email or "",
        "full_name": full_name or "",
        "password": password or "",
    }


def validate_login_payload(req: Request) -> dict[str, str]:
    """Validate login input types and bounds without leaking password policy rules."""
    payload = parse_json_object(req, allowed_fields={"email", "password"})
    errors: dict[str, str] = {}

    email, err = _validate_email(payload.get("email"))
    if err:
        errors["email"] = err

    raw_password = payload.get("password")
    if not isinstance(raw_password, str):
        errors["password"] = "Password must be a string."
    elif not raw_password:
        errors["password"] = "Password is required."
    elif len(raw_password.encode("utf-8")) > BCRYPT_MAX_BYTES:
        errors["password"] = f"Password must not exceed {BCRYPT_MAX_BYTES} UTF-8 bytes."

    if errors:
        raise ValidationError("Invalid login input.", errors)

    return {
        "email": email or "",
        "password": raw_password,
    }
