"""HTTP routes for the Student Portal Authentication API and HTML views."""

from __future__ import annotations

import sqlite3
import time
from functools import wraps
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from flask import (
    Blueprint,
    Response,
    current_app,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)

from auth_app.audit import get_user_audit_events, record_audit_event
from auth_app.db import get_db
from auth_app.limiter import limiter
from auth_app.security import (
    constant_time_equals,
    get_dummy_hash,
    hash_password,
    verify_password,
)
from auth_app.sessions import (
    attach_session_cookie,
    clear_session_cookie,
    create_session,
    get_active_session,
    revoke_session,
)
from auth_app.validation import (
    ValidationError,
    validate_login_payload,
    validate_registration_payload,
)

auth_bp = Blueprint("auth_api", __name__, url_prefix="/api")
pages_bp = Blueprint("pages", __name__)


def _client_ip() -> str:
    return request.remote_addr or "127.0.0.1"


def _get_session_cookie() -> str | None:
    return request.cookies.get(current_app.config["SESSION_COOKIE_NAME"])


def _origin_is_allowed() -> bool:
    """Reject cross-site browser Origin headers when present on state-changing requests."""
    origin = request.headers.get("Origin")
    if not origin:
        return True
    parsed_origin = urlparse(origin)
    if parsed_origin.scheme not in {"http", "https"}:
        return False
    return parsed_origin.netloc == request.host


def require_session(view_func: Callable[..., Any]) -> Callable[..., Any]:
    """Protect API endpoints with strict server-side session verification."""

    @wraps(view_func)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        active = get_active_session(_get_session_cookie())
        if active is None:
            response = jsonify({"error": "Authentication required."})
            clear_session_cookie(response)
            return response, 401
        g.current_session = active
        return view_func(*args, **kwargs)

    return wrapped


@auth_bp.get("/health")
@limiter.exempt
def health_check() -> tuple[Response, int]:
    """Minimal liveness probe without leaking secrets or configuration internals."""
    return jsonify({"status": "ok", "service": "campusgate-auth"}), 200


@auth_bp.post("/auth/register")
@limiter.limit(lambda: current_app.config["REGISTER_RATE_LIMIT"])
def register() -> tuple[Response, int]:
    """Register a new student account with strict validation and bcrypt hashing."""
    try:
        cleaned = validate_registration_payload(request)
    except ValidationError as exc:
        record_audit_event(
            "register",
            "validation_failed",
            client_ip=_client_ip(),
            detail=exc.message,
        )
        return jsonify({"error": exc.message, "fields": exc.field_errors}), 400

    now = int(time.time())
    rounds = int(current_app.config["BCRYPT_ROUNDS"])
    password_hash = hash_password(cleaned["password"], rounds=rounds)

    db = get_db()
    try:
        cursor = db.execute(
            """
            INSERT INTO users (email, full_name, password_hash, role, is_active, created_at, updated_at)
            VALUES (?, ?, ?, 'student', 1, ?, ?)
            """,
            (cleaned["email"], cleaned["full_name"], password_hash, now, now),
        )
        db.commit()
        user_id = int(cursor.lastrowid)
    except sqlite3.IntegrityError:
        record_audit_event(
            "register",
            "duplicate_email",
            email=cleaned["email"],
            client_ip=_client_ip(),
            detail="Attempted registration for existing email.",
        )
        return (
            jsonify(
                {
                    "error": "Unable to complete registration with the provided details."
                }
            ),
            409,
        )

    record_audit_event(
        "register",
        "success",
        user_id=user_id,
        email=cleaned["email"],
        client_ip=_client_ip(),
        detail="Account created with bcrypt hash.",
    )
    return (
        jsonify(
            {
                "message": "Account registered successfully.",
                "user": {
                    "id": user_id,
                    "email": cleaned["email"],
                    "full_name": cleaned["full_name"],
                    "role": "student",
                },
            }
        ),
        201,
    )


@auth_bp.post("/auth/login")
@limiter.limit(lambda: current_app.config["LOGIN_RATE_LIMIT"])
def login() -> tuple[Response, int]:
    """Authenticate a user, rotate session token, and emit generic errors on failure."""
    generic_error = current_app.config["GENERIC_AUTH_ERROR"]

    try:
        cleaned = validate_login_payload(request)
    except ValidationError as exc:
        record_audit_event(
            "login",
            "validation_failed",
            client_ip=_client_ip(),
            detail=exc.message,
        )
        return jsonify({"error": exc.message, "fields": exc.field_errors}), 400

    db = get_db()
    user = db.execute(
        """
        SELECT id, email, full_name, password_hash, role, is_active
        FROM users
        WHERE email = ?
        """,
        (cleaned["email"],),
    ).fetchone()

    rounds = int(current_app.config["BCRYPT_ROUNDS"])
    if user is None:
        # Run dummy bcrypt verification to keep response timing comparable.
        verify_password(cleaned["password"], get_dummy_hash(rounds=rounds))
        record_audit_event(
            "login",
            "failure",
            email=cleaned["email"],
            client_ip=_client_ip(),
            detail="Authentication failed.",
        )
        return jsonify({"error": generic_error}), 401

    password_ok = verify_password(cleaned["password"], user["password_hash"])
    if not password_ok or not user["is_active"]:
        record_audit_event(
            "login",
            "failure",
            user_id=user["id"],
            email=user["email"],
            client_ip=_client_ip(),
            detail="Authentication failed.",
        )
        return jsonify({"error": generic_error}), 401

    # Rotate session on login: revoke any prior cookie token first (fixation defense)
    prior_token = _get_session_cookie()
    if prior_token:
        revoke_session(prior_token)

    session_info = create_session(
        user_id=user["id"],
        client_ip=_client_ip(),
        user_agent=request.headers.get("User-Agent", ""),
    )

    record_audit_event(
        "login",
        "success",
        user_id=user["id"],
        email=user["email"],
        client_ip=_client_ip(),
        detail="Session established with rotated token.",
    )

    response = jsonify(
        {
            "message": "Signed in successfully.",
            "user": {
                "id": user["id"],
                "email": user["email"],
                "full_name": user["full_name"],
                "role": user["role"],
            },
            "session": {
                "expires_at": session_info["expires_at"],
                "max_age_seconds": session_info["max_age"],
                "csrf_token": session_info["csrf_token"],
            },
        }
    )
    attach_session_cookie(response, session_info["raw_token"], session_info["max_age"])
    return response, 200


@auth_bp.post("/auth/logout")
@limiter.limit(lambda: current_app.config["LOGOUT_RATE_LIMIT"])
def logout() -> tuple[Response, int]:
    """Destroy server-side session and clear client cookie with matching attributes."""
    if not _origin_is_allowed():
        return jsonify({"error": "Cross-origin request rejected."}), 403

    raw_token = _get_session_cookie()
    active = get_active_session(raw_token) if raw_token else None

    if active is not None:
        # Enforce CSRF token header if the client sends it, or when Origin header is present.
        csrf_header = request.headers.get("X-CSRF-Token", "")
        if request.headers.get("Origin") and not constant_time_equals(
            csrf_header, active["csrf_token"]
        ):
            record_audit_event(
                "logout",
                "csrf_rejected",
                user_id=active["user_id"],
                email=active["email"],
                client_ip=_client_ip(),
                detail="Missing or invalid CSRF token on logout.",
            )
            return jsonify({"error": "Invalid CSRF token."}), 403

    revoked = revoke_session(raw_token) if raw_token else False
    if active is not None:
        record_audit_event(
            "logout",
            "success",
            user_id=active["user_id"],
            email=active["email"],
            client_ip=_client_ip(),
            detail="Session revoked and cookie cleared.",
        )

    response = jsonify({"message": "Signed out.", "session_revoked": revoked})
    clear_session_cookie(response)
    return response, 200


@auth_bp.get("/auth/me")
@require_session
def me() -> tuple[Response, int]:
    """Return authenticated user profile and active session metadata."""
    active = g.current_session
    return (
        jsonify(
            {
                "user": {
                    "id": active["user_id"],
                    "email": active["email"],
                    "full_name": active["full_name"],
                    "role": active["role"],
                },
                "session": {
                    "created_at": active["created_at"],
                    "expires_at": active["expires_at"],
                    "remaining_seconds": active["remaining_seconds"],
                    "csrf_token": active["csrf_token"],
                },
            }
        ),
        200,
    )


@auth_bp.get("/auth/events")
@require_session
def my_events() -> tuple[Response, int]:
    """Return recent redacted authentication events belonging to the signed-in user."""
    active = g.current_session
    events = get_user_audit_events(active["user_id"], limit=12)
    return jsonify({"events": events}), 200


@pages_bp.get("/")
def home() -> Response:
    """Redirect authenticated users to dashboard, others to login."""
    if get_active_session(_get_session_cookie()) is not None:
        return redirect(url_for("pages.dashboard"))
    return redirect(url_for("pages.login_page"))


@pages_bp.get("/login")
def login_page() -> str | Response:
    if get_active_session(_get_session_cookie()) is not None:
        return redirect(url_for("pages.dashboard"))
    return render_template("login.html")


@pages_bp.get("/register")
def register_page() -> str | Response:
    if get_active_session(_get_session_cookie()) is not None:
        return redirect(url_for("pages.dashboard"))
    return render_template("register.html")


@pages_bp.get("/dashboard")
def dashboard() -> str | Response:
    active = get_active_session(_get_session_cookie())
    if active is None:
        response = redirect(url_for("pages.login_page"))
        clear_session_cookie(response)
        return response
    return render_template("dashboard.html", user_name=active["full_name"])


@pages_bp.get("/start-here")
def start_here_page() -> Response:
    start_file = Path(current_app.root_path).parent / "START-HERE.html"
    return send_file(start_file)
