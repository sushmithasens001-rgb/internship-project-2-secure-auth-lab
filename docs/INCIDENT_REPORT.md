# Incident Analysis Report — Internship Project 2 (Synthetic Authentication Logs)

**Data Source:** `data/synthetic_auth_logs.csv` (fictional CampusGate portal logs)  
**Generated Output:** `reports/auth_log_analysis.md` (via `python3 scripts/analyze_auth_logs.py`)  
**Privacy / Redaction:** All IP addresses use RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). All emails are masked (`@portal.example`).

---

## 1. Baseline Activity

Normal student traffic spans daytime hours (`08:00–17:00 UTC`) from unique documentation IPs in `192.0.2.0/24` using standard desktop and mobile browser User-Agents. Most logins succeed on the first attempt, with occasional isolated failures (1–2 tries) followed immediately by a successful login from the same IP and browser.

- **Total events:** 41
- **Total login attempts:** 39
- **Successful logins:** 20
- **Failed logins (`failure`):** 15
- **Blocked attempts (`rate_limited`):** 4
- **Logouts:** 2

## 2. Failure Clusters & Classification

### Suspicious Patterns (Automated Abuse)

1. **Multi-Account Credential-Stuffing Burst (`203.0.113.45`)**
   - **Window:** `2026-12-20T22:14:01Z` – `2026-12-20T22:14:51Z` (50 seconds)
   - **Volume:** 8 attempts across 8 distinct masked student accounts (`a***`–`h***`)
   - **Client:** `python-requests/2.32` (scripted HTTP client, off-hours)
   - **Control response:** First 5 attempts failed with `invalid_credentials`; attempts 6–8 were blocked by rate limiting (`rate_limited` / HTTP `429`).

2. **Targeted Off-Hours Brute-Force (`198.51.100.22`)**
   - **Window:** `2026-12-21T02:31:10Z` – `2026-12-21T02:33:47Z` (157 seconds)
   - **Volume:** 6 attempts targeting a single account (`f***@portal.example`)
   - **Client:** `curl/8.5.0` (CLI client, overnight hours)
   - **Control response:** First 5 attempts failed with `invalid_credentials`; attempt 6 was blocked by rate limiting (`429`).

### Likely Benign User Mistakes

| Source IP | Failures | Time Gap to Success | Interpretation |
|---|---:|---|---|
| `192.0.2.12` | 1 | 19 seconds | Single password typo with standard Linux browser |
| `192.0.2.16` | 2 | 56 seconds | Two typos followed by valid login (Windows browser) |
| `192.0.2.22` | 1 | 28 seconds | Single typo followed by valid login |
| `192.0.2.32` | 1 | 25 seconds | Single typo followed by valid login |

## 3. Incident Timeline (UTC)

| Timestamp | Event | Classification |
|---|---|---|
| `2026-12-20T08:02:14Z` | Morning baseline logins begin across `192.0.2.0/24` | Normal |
| `2026-12-20T08:28:05Z` | `192.0.2.12` fails once, succeeds at `08:28:24Z` | Benign typo |
| `2026-12-20T09:14:22Z` | `192.0.2.16` fails twice, succeeds at `09:15:18Z` | Benign typo |
| `2026-12-20T22:14:01Z` | `203.0.113.45` begins rapid multi-account guessing (`python-requests/2.32`) | **Suspicious** |
| `2026-12-20T22:14:38Z` | Rate limiter triggers (`429`) on attempts 6–8 from `203.0.113.45` | Control effective |
| `2026-12-21T02:31:10Z` | `198.51.100.22` starts repeated single-account attempts (`curl/8.5.0`) | **Suspicious** |
| `2026-12-21T02:33:47Z` | Rate limiter triggers (`429`) on attempt 6 from `198.51.100.22` | Control effective |
| `2026-12-21T08:05:11Z` | Normal student login activity resumes | Normal |

## 4. Recommended Detection & Rate-Limit Controls

1. **Maintain IP Rate Limits:** Enforce `5 per 15 minutes` on `POST /api/auth/login` with HTTP `429` and `Retry-After` (already implemented via `Flask-Limiter`).
2. **Prevent Enumeration:** Return generic `Invalid email or password.` messages and execute dummy bcrypt verification for unknown emails.
3. **Add Alerting Rules:** Trigger a SIEM/log alert when a single IP hits >= 3 unique accounts in 15 minutes, exceeds 5 failures in 15 minutes, or generates scripted User-Agent bursts outside normal campus hours.
4. **Harden High-Value Accounts:** Layer per-account exponential backoff and MFA on faculty/admin accounts in production.
5. **Reproduce Analysis:** Run `python3 scripts/analyze_auth_logs.py` to regenerate `reports/auth_log_analysis.md`.
