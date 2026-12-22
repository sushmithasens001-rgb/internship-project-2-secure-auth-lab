# Internship Project 2 — Local Secure Authentication Service (CampusGate)

A complete, self-contained defensive authentication service built with **Python 3.12**, **Flask 3.1**, **bcrypt**, **Flask-Limiter**, and **SQLite** for a fictional student portal running strictly on `localhost`.

This repository packages every required lab deliverable in one place so a single repository link covers the source code, automated tests, captured test output, security note, threat model, and synthetic authentication-log analysis.

> **Scope notice:** All testing targets `127.0.0.1` or an isolated VM. Never scan external systems, never commit real secrets, and never use real passwords for local lab accounts.

---

## Security Controls Implemented

- **Safe password storage:** `bcrypt` hashing with unique per-user salts (`BCRYPT_ROUNDS=12`) and an explicit 72-byte ceiling (no silent truncation).
- **Timing & enumeration defense:** Generic `401` error (`"Invalid email or password."`) on every failed login plus a cached dummy `bcrypt.checkpw` call for unknown emails.
- **Strict server-side input validation:** Enforces `application/json`, JSON object schema, field allow-lists, email format/length bounds, password complexity rules, printable full names, and a 16 KB payload cap.
- **Secure cookies & sessions:**
  - `HttpOnly=True`, `SameSite=Strict`, `Path=/`, and conditional `Secure=True` (`APP_ENV=production` or `COOKIE_SECURE=true`).
  - Opaque 256-bit CSPRNG session tokens stored **only as SHA-256 hashes** in SQLite.
  - Session rotation on every login (prevents session fixation).
  - Strict absolute expiry (`SESSION_MAX_AGE_SECONDS=1800`) and idle timeout (`SESSION_IDLE_MINUTES=30`).
  - `POST /api/auth/logout` deletes the server-side session row and clears the client cookie with matching attributes.
  - Origin check and per-session `X-CSRF-Token` validation on browser-originated logout requests.
- **Rate limiting:** `Flask-Limiter` enforces `5 per 15 minutes` on login and `10 per hour` on registration, returning `429 Too Many Requests` with `Retry-After`.
- **Hardened headers & redacted logging:** Strict CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Cache-Control: no-store`, and masked audit events (`a***@portal.example`) with zero logged secrets.

---

## Repository Structure

```text
secure-auth-lab/
├── START-HERE.html               # Local lab orientation page
├── app.py                        # Localhost runner (127.0.0.1:5000, debug=False)
├── requirements.txt              # Pinned Python dependencies
├── .env.example                  # Safe sample configuration (no real secrets)
├── .gitignore                    # Excludes .venv, .env, instance/*.db, logs
├── README.md                     # Setup, API docs, and deliverable index
├── SECURITY.md                   # Authentication Security Note
├── auth_app/
│   ├── __init__.py               # Flask app factory, CSP/security headers, 429 handler
│   ├── config.py                 # Env-driven defensive config
│   ├── db.py                     # SQLite schema & parameterized DB helper
│   ├── security.py               # bcrypt, dummy hash, token hashing, CSRF, redaction
│   ├── validation.py             # Strict server-side JSON & field validation
│   ├── sessions.py               # Opaque session CRUD, expiry, rotation, cookies
│   ├── audit.py                  # Redacted SQLite & JSONL security event logger
│   ├── limiter.py                # Flask-Limiter setup
│   ├── routes.py                 # Auth API & student portal page routes
│   ├── static/                   # Vanilla CSS & XSS-safe JS
│   └── templates/                # Accessible login, register, and dashboard views
├── data/
│   └── synthetic_auth_logs.csv   # RFC 5737 synthetic auth logs
├── docs/
│   ├── THREAT_MODEL.md           # 6-field threat model from the lab brief
│   ├── INCIDENT_REPORT.md        # Log baseline, failure clusters, timeline, controls
│   └── Defensive Lab Brief and Incident Template.docx
├── reports/
│   ├── test_output.txt           # Captured passing pytest output
│   └── auth_log_analysis.md      # Generated log analysis report
├── scripts/
│   ├── analyze_auth_logs.py      # Synthetic CSV analyzer
│   └── seed_demo.py              # Optional fictional localhost demo account creator
└── tests/
    └── test_security_controls.py # Automated security & integration tests
```

---

## Quick Start

```bash
# 1. Create virtual environment and install dependencies
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 2. (Optional) Seed a fictional local student account with an ephemeral password
python3 scripts/seed_demo.py

# 3. Run the local student portal (binds strictly to 127.0.0.1:5000)
python3 app.py
```

Open `http://127.0.0.1:5000` in your browser (or `http://127.0.0.1:5000/start-here` for the orientation guide).

> **Local HTTP vs HTTPS Cookie Flag:** `COOKIE_SECURE` defaults to `true` when `APP_ENV=production` and `false` only in local HTTP `development` mode so browsers send the session cookie on `http://127.0.0.1`. Automated tests explicitly verify that `COOKIE_SECURE=true` sets the `Secure` attribute on `Set-Cookie`.

---

## Automated Tests & Log Analysis

```bash
# Run automated security test suite and save proof output
pytest -v | tee reports/test_output.txt

# Run synthetic authentication log analyzer
python3 scripts/analyze_auth_logs.py
```

See [reports/test_output.txt](reports/test_output.txt) and [reports/auth_log_analysis.md](reports/auth_log_analysis.md) for the captured outputs.

---

## API Endpoints

| Method | Path | Protection | Purpose |
|---|---|---|---|
| `GET` | `/api/health` | Exempt | Minimal service liveness check |
| `POST` | `/api/auth/register` | Validation + `10/hour` limit | Create student account with bcrypt hash |
| `POST` | `/api/auth/login` | Validation + `5/15min` limit + generic 401 | Authenticate, rotate session token, set cookie |
| `POST` | `/api/auth/logout` | Origin + CSRF check (when Origin present) | Delete server session and clear cookie |
| `GET` | `/api/auth/me` | Active session required | Return user profile, expiry countdown, CSRF token |
| `GET` | `/api/auth/events` | Active session required | Return user's recent redacted audit events |

---

## Supporting Deliverables

- **Authentication Security Note:** [SECURITY.md](SECURITY.md)
- **Threat Model:** [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- **Incident Analysis Report:** [docs/INCIDENT_REPORT.md](docs/INCIDENT_REPORT.md)
- **Captured Test Output:** [reports/test_output.txt](reports/test_output.txt)
- **Synthetic Log Analysis Output:** [reports/auth_log_analysis.md](reports/auth_log_analysis.md)
- **Lab Orientation Page:** [START-HERE.html](START-HERE.html)
