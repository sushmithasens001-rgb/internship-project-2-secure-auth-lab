# Threat Model — Internship Project 2 (CampusGate Student Portal)

Structured using the 6-part template from *Defensive Lab Brief and Incident Template.docx*.  
Scope: Fictional local student portal running only on `127.0.0.1` or an isolated VM.

---

## TM-01: Credential Theft via Database Disclosure
- **Asset and owner:** Student account credentials (`users.password_hash`) — owned by Portal Identity Service team.
- **Trust boundary and entry point:** Application-to-SQLite storage layer (`auth_app/db.py`, `instance/auth_lab.db`).
- **Threat scenario and precondition:** An attacker obtains a copy of the SQLite database file (backup leak, misconfiguration, or host compromise) and attempts offline cracking of user passwords.
- **Existing control and evidence:** Passwords are stored exclusively as salted `bcrypt` hashes (cost factor 12, `$2b$12$...`), with no plaintext column. Verified by `test_password_is_hashed_with_bcrypt_and_unique_salt`.
- **Risk rating with rationale:** **Low–Medium** (Impact: High, Likelihood after control: Low). Cost-12 bcrypt slows offline brute-force substantially, though weak reused user passwords remain a residual risk.
- **Recommended mitigation and verification step:** Keep `BCRYPT_ROUNDS >= 12` (or migrate to Argon2id), restrict filesystem permissions on `instance/`, and verify via automated tests that no plaintext password appears in SQLite or logs.

---

## TM-02: Automated Brute-Force & Credential Stuffing on Login
- **Asset and owner:** Student and faculty portal accounts — owned by Portal Operations.
- **Trust boundary and entry point:** Public-facing local HTTP interface → `POST /api/auth/login`.
- **Threat scenario and precondition:** A script sends rapid login guesses across one or many accounts (as modeled in `data/synthetic_auth_logs.csv` from `203.0.113.45` and `198.51.100.22`).
- **Existing control and evidence:** `Flask-Limiter` enforces `5 per 15 minutes` per IP and returns HTTP `429 Too Many Requests` with `Retry-After`. Verified by `test_login_rate_limiting_returns_429`.
- **Risk rating with rationale:** **Medium** (Impact: High, Likelihood: Medium). IP-based limits block single-origin bursts, though distributed botnets using multiple IPs require additional controls.
- **Recommended mitigation and verification step:** Use Redis-backed distributed rate limiting in multi-worker deployments, add per-account throttling and MFA for privileged roles, and monitor auth logs for multi-account bursts.

---

## TM-03: Account Enumeration via Error Messages or Timing
- **Asset and owner:** User directory confidentiality (registered student email addresses) — owned by Portal Identity Service.
- **Trust boundary and entry point:** Client HTTP request → `POST /api/auth/login`.
- **Threat scenario and precondition:** An attacker probes email addresses to discover valid accounts by comparing HTTP status codes, JSON error strings, or response latency.
- **Existing control and evidence:** Unknown emails and wrong passwords return byte-for-byte identical `401` JSON responses (`{"error": "Invalid email or password."}`), and missing users still execute a cached dummy `bcrypt.checkpw`. Verified by `test_generic_login_errors_prevent_enumeration`.
- **Risk rating with rationale:** **Low** (Impact: Medium, Likelihood: Low).
- **Recommended mitigation and verification step:** Maintain uniform response shapes on all auth failures and review future endpoints (such as password reset) for identical non-enumerating responses.

---

## TM-04: Session Hijacking, Fixation, or Replay After Logout
- **Asset and owner:** Authenticated student session state (`sessions` table and `portal_session` cookie) — owned by Portal Web Application.
- **Trust boundary and entry point:** Browser cookie jar ↔ HTTP `Set-Cookie` / `Cookie` header ↔ `auth_app/sessions.py`.
- **Threat scenario and precondition:** An attacker steals a cookie via XSS, observes it over plaintext HTTP, reuses a stale cookie after logout, or attempts session fixation before login.
- **Existing control and evidence:**
  - `HttpOnly=True` blocks JavaScript `document.cookie` access.
  - `SameSite=Strict` and synchronizer `X-CSRF-Token` mitigate CSRF.
  - `Secure=True` enforced when `APP_ENV=production` / `COOKIE_SECURE=true`.
  - Session tokens are CSPRNG 256-bit values stored only as SHA-256 hashes in SQLite.
  - Login revokes any prior cookie token (rotation). Logout deletes the DB row and clears the cookie.
  - Verified by `test_cookie_security_attributes`, `test_session_tokens_stored_hashed_in_db`, `test_logout_revokes_session_and_blocks_reuse`, `test_expired_session_rejected`, and `test_session_rotates_on_relogin`.
- **Risk rating with rationale:** **Low** (Impact: High, Likelihood: Low under HTTPS).
- **Recommended mitigation and verification step:** Require TLS termination in any non-localhost deployment with HSTS and `COOKIE_SECURE=true`; verify `Set-Cookie` contains `HttpOnly`, `SameSite=Strict`, and `Secure`.

---

## TM-05: Input Validation Bypass, Injection, and Unexpected Types
- **Asset and owner:** Application availability and database integrity — owned by Backend Engineering.
- **Trust boundary and entry point:** Untrusted JSON payloads → `POST /api/auth/register` and `POST /api/auth/login`.
- **Threat scenario and precondition:** An attacker submits SQL metacharacters, non-string types (arrays/objects/integers), oversized payloads, extra privilege fields (`"role": "admin"`), or >72-byte passwords targeting bcrypt truncation.
- **Existing control and evidence:** Strict `parse_json_object` field allow-list, type/format checks in `auth_app/validation.py`, 16 KB `MAX_CONTENT_LENGTH`, parameterized SQLite queries. Verified by `test_registration_validation_rejects_invalid_inputs` and `test_unexpected_fields_and_bad_types_rejected`.
- **Risk rating with rationale:** **Low** (Impact: High, Likelihood: Very Low).
- **Recommended mitigation and verification step:** Keep schema validation centralized on the server and run regression tests whenever adding new request fields.

---

## TM-06: Sensitive Data Leakage in Application Logs
- **Asset and owner:** User credentials and session tokens — owned by Security Operations.
- **Trust boundary and entry point:** Auth request lifecycle → `auth_app/audit.py` → SQLite `audit_events` and `instance/auth_audit.jsonl`.
- **Threat scenario and precondition:** A bug logs raw request bodies, passwords, hashes, or session cookies into log files shared during debugging or incident triage.
- **Existing control and evidence:** `record_audit_event` records only timestamp, event type, outcome, masked email (`a***@portal.example`), IP, and static detail string. Verified by `test_audit_log_redacts_secrets_and_tokens`.
- **Risk rating with rationale:** **Low** (Impact: High, Likelihood: Very Low).
- **Recommended mitigation and verification step:** Enforce secret-scanning checks before committing and redact PII/secrets from all screenshots and reports.
