# Authentication Security Note (`SECURITY.md`)

**Project:** Internship Project 2 — CampusGate Student Portal (Local Defensive Authentication Service)  
**Environment:** Localhost (`127.0.0.1:5000`) / isolated lab VM only  
**Stack:** Python 3.12, Flask 3.1, `bcrypt` 5.1, `Flask-Limiter` 4.1, SQLite 3, `pytest`

## 1. Summary of Vulnerabilities Addressed

| Risk / Weakness | Defensive Control Implemented | Primary Module |
|---|---|---|
| Plaintext or weak fast-hashed passwords (MD5/SHA-1) | Salted `bcrypt` password hashing with configurable cost factor (`BCRYPT_ROUNDS=12`) and explicit 72-byte upper bound (no silent truncation) | `auth_app/security.py` |
| Account enumeration via error messages or timing | Identical `401` payload (`"Invalid email or password."`) for unknown email and wrong password, plus cached dummy `bcrypt.checkpw` call when email is missing | `auth_app/routes.py`, `auth_app/security.py` |
| Malformed payloads, type confusion, mass assignment | Strict JSON object parsing, `Content-Type: application/json` enforcement, field allow-lists, email regex, password complexity rules, full-name allow-list, 16 KB body limit | `auth_app/validation.py` |
| SQL injection | Parameterized SQLite queries (`?` placeholders) everywhere; zero string-interpolated SQL | `auth_app/db.py`, `auth_app/routes.py`, `auth_app/sessions.py` |
| Cookie theft (XSS) & CSRF | `HttpOnly=True`, `SameSite=Strict`, conditional `Secure=True` (enabled in production/HTTPS), `Path=/`, Origin header check, and per-session synchronizer CSRF token (`X-CSRF-Token`) | `auth_app/sessions.py`, `auth_app/routes.py` |
| Session leakage from database compromise | 256-bit CSPRNG opaque session tokens (`secrets.token_urlsafe(32)`) stored **only as SHA-256 hashes** in SQLite | `auth_app/security.py`, `auth_app/sessions.py` |
| Session fixation & stale sessions | Old session revoked and fresh token issued on every login; strict absolute expiry (`SESSION_MAX_AGE_SECONDS=1800`) and idle timeout (`SESSION_IDLE_MINUTES=30`); logout deletes DB row and clears cookie | `auth_app/sessions.py`, `auth_app/routes.py` |
| Brute-force & credential stuffing | `Flask-Limiter` rate limits on `/api/auth/login` (`5 per 15 minutes` per IP) and `/api/auth/register` (`10 per hour`), returning HTTP `429 Too Many Requests` with `Retry-After` | `auth_app/limiter.py`, `auth_app/__init__.py` |
| XSS & clickjacking / MIME sniffing | Strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Cache-Control: no-store` on auth responses, and safe DOM writes via `textContent` | `auth_app/__init__.py`, `auth_app/static/app.js` |
| Sensitive data exposure in logs | Structured audit logging masks emails (`a***@portal.example`) and never logs plaintext passwords, password hashes, or raw session tokens | `auth_app/audit.py`, `auth_app/security.py` |

## 2. How Each Core Control Works

### Password Storage (`bcrypt`)
- On registration, passwords are checked against length (`8–72` UTF-8 bytes) and complexity rules (uppercase, lowercase, digit, symbol).
- A fresh random salt is generated with `bcrypt.gensalt(rounds=12)` before computing the hash via `bcrypt.hashpw`.
- Because `bcrypt` silently truncates inputs longer than 72 bytes, server-side validation explicitly rejects payloads exceeding 72 UTF-8 bytes.
- During login, unknown emails still invoke `bcrypt.checkpw` against a cached dummy hash so attacker-observable response latency does not reveal whether an email exists.

### Secure Sessions & Cookies
- Sessions are server-side opaque tokens (not client-side signed cookies carrying user data).
- The cookie contains a 256-bit random token; SQLite stores only `SHA-256(token)`.
- Cookies are emitted with `HttpOnly`, `SameSite=Strict`, `Path=/`, and `Max-Age`. `Secure` defaults to `True` when `APP_ENV=production` or `COOKIE_SECURE=true`.
- Localhost note: plain `http://127.0.0.1:5000` does not transmit `Secure` cookies over HTTP, so `.env.example` sets `COOKIE_SECURE=false` strictly for local HTTP testing. Automated tests explicitly verify that `COOKIE_SECURE=true` emits the `Secure` attribute.
- `POST /api/auth/logout` deletes the session row from SQLite immediately, logs a redacted event, and clears the client cookie with matching attributes. Reusing a logged-out or expired cookie returns HTTP `401`.

### Rate Limiting & Generic Errors
- `POST /api/auth/login` enforces `5 per 15 minutes` per remote address via `Flask-Limiter` (fixed-window strategy with response headers enabled).
- Exceeding the limit returns HTTP `429 Too Many Requests` with `Retry-After` and a generic JSON error body.
- All failed logins (unknown account, wrong password, inactive account) return HTTP `401` with the identical JSON body `{"error": "Invalid email or password."}`.

### Secret & Redaction Hygiene
- No real passwords, API keys, or hardcoded `SECRET_KEY` values exist in source control.
- `.gitignore` excludes `.env`, SQLite `instance/*.db` files, and runtime `*.jsonl` audit logs.
- `scripts/seed_demo.py` generates an ephemeral password at runtime for localhost testing only.
- `data/synthetic_auth_logs.csv` uses exclusively RFC 5737 documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and masked `@portal.example` addresses.

## 3. Running & Verifying

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Run automated tests and regenerate proof log
pytest -v | tee reports/test_output.txt

# Run synthetic authentication log analyzer
python3 scripts/analyze_auth_logs.py

# Start the local service (127.0.0.1:5000)
python3 app.py
```

## 4. Production Considerations (Out of Scope for Local Lab)
- Terminate TLS (HTTPS) in front of a production WSGI server (e.g., Gunicorn) and enforce `APP_ENV=production` / `COOKIE_SECURE=true`.
- Back `Flask-Limiter` with a shared Redis store (`RATELIMIT_STORAGE_URI=redis://...`) instead of in-memory storage when running multiple workers.
- Layer per-account lockout/MFA and anomaly alerts (see [docs/INCIDENT_REPORT.md](docs/INCIDENT_REPORT.md)) on top of IP-based rate limiting.
