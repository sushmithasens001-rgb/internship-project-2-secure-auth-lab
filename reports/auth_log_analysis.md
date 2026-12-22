# Synthetic Authentication Log Analysis

All source IP addresses belong to RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
Account identifiers are redacted (`@portal.example`).

## Baseline Summary

- **Observation window:** `2026-12-20T08:02:14Z` to `2026-12-21T12:10:09Z`
- **Total log events:** 41
- **Total login attempts:** 39
- **Unique source IPs:** 22
- **Outcome breakdown:** {'success': 22, 'failure': 15, 'rate_limited': 4}

## Suspicious Failure Clusters

| Source IP | Pattern | Failures | Rate-Limited | Target Accounts | Window (UTC) | User Agent |
|---|---|---:|---:|---:|---|---|
| `198.51.100.22` | Targeted brute-force / repeated guessing | 6 | 1 | 1 | `2026-12-21T02:31:10Z` – `2026-12-21T02:33:47Z` | `curl/8.5.0` |
| `203.0.113.45` | Credential stuffing / multi-account burst | 8 | 3 | 8 | `2026-12-20T22:14:01Z` – `2026-12-20T22:14:51Z` | `python-requests/2.32` |

## Likely Benign User Mistakes

| Source IP | Failures | Followed by Success | Account | Timestamp (UTC) |
|---|---:|---|---|---|
| `192.0.2.12` | 1 | Yes | `c***@portal.example` | `2026-12-20T08:28:05Z` |
| `192.0.2.16` | 2 | Yes | `f***@portal.example` | `2026-12-20T09:14:22Z` |
| `192.0.2.22` | 1 | Yes | `l***@portal.example` | `2026-12-20T13:02:11Z` |
| `192.0.2.32` | 1 | Yes | `r***@portal.example` | `2026-12-21T09:12:04Z` |

## Recommended Controls

1. Keep strict rate limiting on `POST /api/auth/login` (`5 per 15 minutes` per IP) to stop rapid guessing and emit `429 Too Many Requests`.
2. Return generic `401 Invalid email or password.` responses and run dummy bcrypt checks to prevent account enumeration.
3. Alert on any IP hitting 3+ distinct accounts within 15 minutes or showing scripted User-Agents (`python-requests`, `curl`) during off-hours.
4. Add progressive per-account throttling / MFA for privileged accounts (`faculty-admin` roles) in production.
