"""Automated defensive authentication test suite for CampusGate."""

from __future__ import annotations

import json
import sqlite3
import sys
import time
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from auth_app import create_app
from auth_app.limiter import limiter
from auth_app.security import verify_password
from scripts.analyze_auth_logs import DEFAULT_CSV, analyze_events, parse_events

STRONG_PW = "LabSafe!2026"
OTHER_STRONG_PW = "Another#Pass99"


@pytest.fixture()
def app_factory(tmp_path: Path):
    """Create isolated Flask app instances with temporary SQLite DB and audit logs."""
    created_apps = []

    def _make_app(**overrides):
        idx = len(created_apps)
        config = {
            "TESTING": True,
            "DATABASE_PATH": str(tmp_path / f"auth_{idx}.db"),
            "AUDIT_LOG_PATH": str(tmp_path / f"audit_{idx}.jsonl"),
            "BCRYPT_ROUNDS": 12,
            "COOKIE_SECURE": True,
            "COOKIE_SAMESITE": "Strict",
            "SESSION_COOKIE_NAME": "portal_session",
            "SESSION_MAX_AGE_SECONDS": 60,
            "SESSION_IDLE_MINUTES": 10,
            "LOGIN_RATE_LIMIT": "5 per 15 minutes",
            "REGISTER_RATE_LIMIT": "20 per hour",
            "LOGOUT_RATE_LIMIT": "30 per minute",
            "DEFAULT_RATE_LIMIT": "200 per minute",
            "RATELIMIT_STORAGE_URI": "memory://",
        }
        config.update(overrides)
        app = create_app(config)
        # Ensure each isolated test app starts with clean rate-limit counters
        with app.app_context():
            limiter.reset()
        created_apps.append(app)
        return app

    return _make_app


def _register(client, email="student@portal.example", password=STRONG_PW, full_name="Priya Nair"):
    return client.post(
        "/api/auth/register",
        json={"email": email, "password": password, "full_name": full_name},
    )


def _login(client, email="student@portal.example", password=STRONG_PW, headers=None):
    return client.post(
        "/api/auth/login",
        json={"email": email, "password": password},
        headers=headers or {},
    )


def _extract_cookie_header(response, name="portal_session") -> str:
    for header in response.headers.getlist("Set-Cookie"):
        if header.startswith(f"{name}="):
            return header
    raise AssertionError(f"Set-Cookie header for {name!r} not found.")


def _extract_cookie_value(response, name="portal_session") -> str:
    header = _extract_cookie_header(response, name)
    return header.split(";", 1)[0].split("=", 1)[1]


def test_health_endpoint_and_security_headers(app_factory):
    app = app_factory()
    client = app.test_client()

    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.get_json() == {"status": "ok", "service": "campusgate-auth"}
    assert res.headers["X-Content-Type-Options"] == "nosniff"
    assert res.headers["X-Frame-Options"] == "DENY"
    assert "strict-origin-when-cross-origin" in res.headers["Referrer-Policy"]
    assert "default-src 'self'" in res.headers["Content-Security-Policy"]
    assert "no-store" in res.headers["Cache-Control"]


def test_password_is_hashed_with_bcrypt_and_unique_salt(app_factory):
    app = app_factory()
    client = app.test_client()

    r1 = _register(client, email="one@portal.example", password=STRONG_PW, full_name="Student One")
    r2 = _register(client, email="two@portal.example", password=STRONG_PW, full_name="Student Two")
    assert r1.status_code == 201
    assert r2.status_code == 201

    with sqlite3.connect(app.config["DATABASE_PATH"]) as conn:
        rows = conn.execute("SELECT email, password_hash FROM users ORDER BY email").fetchall()

    assert len(rows) == 2
    hash_one, hash_two = rows[0][1], rows[1][1]
    assert hash_one != STRONG_PW
    assert hash_two != STRONG_PW
    assert hash_one.startswith("$2b$12$")
    assert hash_two.startswith("$2b$12$")
    assert hash_one != hash_two, "Identical passwords must produce distinct salted hashes"
    assert verify_password(STRONG_PW, hash_one)
    assert not verify_password(OTHER_STRONG_PW, hash_one)


def test_registration_validation_rejects_invalid_inputs(app_factory):
    app = app_factory(BCRYPT_ROUNDS=4)
    client = app.test_client()

    cases = [
        {"email": "not-an-email", "password": STRONG_PW, "full_name": "Valid Name"},
        {"email": "a@portal.example", "password": "short", "full_name": "Valid Name"},
        {"email": "a@portal.example", "password": "alllowercase1!", "full_name": "Valid Name"},
        {"email": "a@portal.example", "password": "ALLUPPERCASE1!", "full_name": "Valid Name"},
        {"email": "a@portal.example", "password": "NoNumbersHere!", "full_name": "Valid Name"},
        {"email": "a@portal.example", "password": "NoSpecialChar1", "full_name": "Valid Name"},
        {"email": "a@portal.example", "password": "A1!a" * 20, "full_name": "Valid Name"},  # > 72 bytes
        {"email": "a@portal.example", "password": STRONG_PW, "full_name": "X"},
        {"email": "a@portal.example", "password": STRONG_PW, "full_name": "Bad<script>Name"},
    ]

    for payload in cases:
        res = client.post("/api/auth/register", json=payload)
        assert res.status_code == 400, f"Expected 400 for payload: {payload}"
        assert "fields" in res.get_json()


def test_unexpected_fields_and_bad_types_rejected(app_factory):
    app = app_factory(BCRYPT_ROUNDS=4)
    client = app.test_client()

    # Non-JSON content type
    res_ct = client.post("/api/auth/login", data="email=a@b.com&password=123")
    assert res_ct.status_code == 400

    # Malformed JSON body
    res_malformed = client.post(
        "/api/auth/login",
        data="{invalid-json",
        content_type="application/json",
    )
    assert res_malformed.status_code == 400

    # Unexpected mass-assignment field (role)
    res_extra = client.post(
        "/api/auth/register",
        json={
            "email": "mass@portal.example",
            "password": STRONG_PW,
            "full_name": "Mass Test",
            "role": "admin",
        },
    )
    assert res_extra.status_code == 400
    assert "role" in res_extra.get_json()["fields"]

    # Wrong JSON data types
    res_types = client.post(
        "/api/auth/login",
        json={"email": ["not", "a", "string"], "password": 12345},
    )
    assert res_types.status_code == 400


def test_duplicate_registration_rejected(app_factory):
    app = app_factory(BCRYPT_ROUNDS=4)
    client = app.test_client()

    assert _register(client, email="dup@portal.example").status_code == 201
    dup = _register(client, email="DUP@portal.example")
    assert dup.status_code == 409


def test_cookie_security_attributes(app_factory):
    app = app_factory(BCRYPT_ROUNDS=4, COOKIE_SECURE=True, COOKIE_SAMESITE="Strict")
    client = app.test_client()

    _register(client)
    res = _login(client)
    assert res.status_code == 200

    cookie_header = _extract_cookie_header(res)
    attrs = [part.strip().lower() for part in cookie_header.split(";")[1:]]
    assert "httponly" in attrs
    assert "samesite=strict" in attrs
    assert "secure" in attrs
    assert "path=/" in attrs
    assert any(a.startswith("max-age=60") for a in attrs)


def test_session_tokens_stored_hashed_in_db(app_factory):
    app = app_factory(BCRYPT_ROUNDS=4, COOKIE_SECURE=False)
    client = app.test_client()

    _register(client)
    login_res = _login(client)
    raw_token = _extract_cookie_value(login_res)

    with sqlite3.connect(app.config["DATABASE_PATH"]) as conn:
        rows = conn.execute("SELECT token_hash FROM sessions").fetchall()

    assert len(rows) == 1
    assert rows[0][0] != raw_token, "Raw session cookie token must never be stored in DB"
    assert len(rows[0][0]) == 64  # SHA-256 hex digest


def test_logout_revokes_session_and_blocks_reuse(app_factory):
    app = app_factory(BCRYPT_ROUNDS=4, COOKIE_SECURE=False)
    client = app.test_client()

    _register(client)
    login_res = _login(client)
    raw_token = _extract_cookie_value(login_res)
    csrf_token = login_res.get_json()["session"]["csrf_token"]

    # Active session works
    me_ok = client.get("/api/auth/me")
    assert me_ok.status_code == 200
    assert me_ok.get_json()["user"]["email"] == "student@portal.example"

    # Cross-origin logout without CSRF is rejected
    csrf_fail = client.post(
        "/api/auth/logout",
        headers={"Origin": "https://attacker.example"},
    )
    assert csrf_fail.status_code == 403

    # Proper logout destroys session and clears cookie
    logout_res = client.post(
        "/api/auth/logout",
        headers={"Origin": "http://localhost", "X-CSRF-Token": csrf_token},
    )
    assert logout_res.status_code == 200
    assert logout_res.get_json()["session_revoked"] is True
    cleared_header = _extract_cookie_header(logout_res)
    assert "max-age=0" in cleared_header.lower()

    # Replaying the captured old cookie must fail with 401
    replay_client = app.test_client()
    replay_client.set_cookie("portal_session", raw_token)
    replay_res = replay_client.get("/api/auth/me")
    assert replay_res.status_code == 401


def test_expired_session_rejected(app_factory):
    app = app_factory(BCRYPT_ROUNDS=4, COOKIE_SECURE=False, SESSION_MAX_AGE_SECONDS=1)
    client = app.test_client()

    _register(client)
    login_res = _login(client)
    assert login_res.status_code == 200
    assert client.get("/api/auth/me").status_code == 200

    # Fast-forward expiry in SQLite cleanly to avoid slow sleeping
    with sqlite3.connect(app.config["DATABASE_PATH"]) as conn:
        conn.execute("UPDATE sessions SET expires_at = ?", (int(time.time()) - 5,))
        conn.commit()

    after_expiry = client.get("/api/auth/me")
    assert after_expiry.status_code == 401


def test_session_rotates_on_relogin(app_factory):
    app = app_factory(BCRYPT_ROUNDS=4, COOKIE_SECURE=False)
    client = app.test_client()

    _register(client)
    first = _login(client)
    first_token = _extract_cookie_value(first)

    second = _login(client)
    second_token = _extract_cookie_value(second)

    assert first_token != second_token

    old_client = app.test_client()
    old_client.set_cookie("portal_session", first_token)
    assert old_client.get("/api/auth/me").status_code == 401

    assert client.get("/api/auth/me").status_code == 200


def test_generic_login_errors_prevent_enumeration(app_factory):
    app = app_factory(BCRYPT_ROUNDS=4)
    client = app.test_client()

    _register(client, email="exists@portal.example", password=STRONG_PW)

    wrong_pw = _login(client, email="exists@portal.example", password="WrongPassword!1")
    unknown_email = _login(client, email="nobody@portal.example", password="WrongPassword!1")

    assert wrong_pw.status_code == 401
    assert unknown_email.status_code == 401
    assert wrong_pw.get_json() == unknown_email.get_json()
    assert wrong_pw.get_json() == {"error": "Invalid email or password."}


def test_login_rate_limiting_returns_429(app_factory):
    app = app_factory(BCRYPT_ROUNDS=4, LOGIN_RATE_LIMIT="5 per 15 minutes")
    client = app.test_client()

    _register(client, email="target@portal.example", password=STRONG_PW)

    for attempt in range(5):
        res = _login(client, email="target@portal.example", password=f"Wrong!{attempt}Pass")
        assert res.status_code == 401, f"Attempt {attempt + 1} should return 401"

    blocked = _login(client, email="target@portal.example", password=STRONG_PW)
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers
    assert "too many" in blocked.get_json()["error"].lower()


def test_audit_log_redacts_secrets_and_tokens(app_factory):
    app = app_factory(BCRYPT_ROUNDS=4, COOKIE_SECURE=False)
    client = app.test_client()

    _register(client, email="secretcheck@portal.example", password=STRONG_PW)
    login_res = _login(client, email="secretcheck@portal.example", password=STRONG_PW)
    raw_token = _extract_cookie_value(login_res)

    audit_path = Path(app.config["AUDIT_LOG_PATH"])
    raw_log = audit_path.read_text(encoding="utf-8")

    assert STRONG_PW not in raw_log
    assert raw_token not in raw_log
    assert "secretcheck@portal.example" not in raw_log
    assert "s***@portal.example" in raw_log

    # Ensure each line is valid JSON
    entries = [json.loads(line) for line in raw_log.strip().splitlines()]
    assert len(entries) >= 2


def test_html_portal_routes_and_auth_redirect(app_factory):
    app = app_factory(BCRYPT_ROUNDS=4, COOKIE_SECURE=False)
    client = app.test_client()

    assert client.get("/login").status_code == 200
    assert client.get("/register").status_code == 200
    assert client.get("/start-here").status_code == 200

    unauth_dash = client.get("/dashboard", follow_redirects=False)
    assert unauth_dash.status_code == 302
    assert "/login" in unauth_dash.headers["Location"]

    _register(client)
    _login(client)
    auth_dash = client.get("/dashboard")
    assert auth_dash.status_code == 200
    assert b"Priya Nair" in auth_dash.data


def test_synthetic_auth_log_analyzer_detects_clusters():
    events = parse_events(DEFAULT_CSV)
    summary = analyze_events(events)

    assert summary["total_events"] == 41
    suspicious_ips = {c["source_ip"] for c in summary["suspicious_clusters"]}
    assert suspicious_ips == {"198.51.100.22", "203.0.113.45"}
    assert len(summary["likely_user_mistakes"]) == 4

    # Confirm all CSV IPs stay strictly inside RFC 5737 documentation blocks
    doc_prefixes = ("192.0.2.", "198.51.100.", "203.0.113.")
    for ev in events:
        assert ev["source_ip"].startswith(doc_prefixes)
