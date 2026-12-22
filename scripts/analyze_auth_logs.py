"""Analyze synthetic authentication logs to detect failure bursts and build a timeline."""

from __future__ import annotations

import csv
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_CSV = ROOT_DIR / "data" / "synthetic_auth_logs.csv"
DEFAULT_REPORT = ROOT_DIR / "reports" / "auth_log_analysis.md"

ISO_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def parse_events(csv_path: Path) -> list[dict[str, Any]]:
    """Read synthetic CSV events into sorted dictionaries with parsed timestamps."""
    events: list[dict[str, Any]] = []
    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            dt = datetime.strptime(row["timestamp"], ISO_FORMAT)
            events.append({**row, "dt": dt})
    events.sort(key=lambda item: item["dt"])
    return events


def analyze_events(events: list[dict[str, Any]], window_minutes: int = 15) -> dict[str, Any]:
    """Compute baseline stats, failure clusters, and classify mistakes vs suspicious bursts."""
    outcome_counts = Counter(ev["outcome"] for ev in events)
    login_events = [ev for ev in events if ev["event_type"] == "login"]
    by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in login_events:
        by_ip[ev["source_ip"]].append(ev)

    window = timedelta(minutes=window_minutes)
    suspicious_clusters: list[dict[str, Any]] = []
    likely_user_mistakes: list[dict[str, Any]] = []

    for ip, ip_events in sorted(by_ip.items()):
        failures = [ev for ev in ip_events if ev["outcome"] in {"failure", "rate_limited"}]
        if not failures:
            continue

        # Identify whether failures span a tight window and how many accounts are hit
        unique_accounts = sorted({ev["email_masked"] for ev in failures})
        has_success_after = any(
            ev["outcome"] == "success" and ev["dt"] > failures[0]["dt"] for ev in ip_events
        )
        duration = failures[-1]["dt"] - failures[0]["dt"]
        in_burst_window = duration <= window
        rate_limited_count = sum(1 for ev in failures if ev["outcome"] == "rate_limited")

        user_agents = sorted({ev["user_agent"] for ev in failures})
        entry = {
            "source_ip": ip,
            "failure_count": len(failures),
            "rate_limited_count": rate_limited_count,
            "unique_accounts": unique_accounts,
            "first_seen": failures[0]["timestamp"],
            "last_seen": failures[-1]["timestamp"],
            "duration_seconds": int(duration.total_seconds()),
            "followed_by_success": has_success_after,
            "user_agents": user_agents,
        }

        if (len(failures) >= 5 and in_burst_window) or rate_limited_count > 0:
            if len(unique_accounts) > 1:
                entry["pattern"] = "Credential stuffing / multi-account burst"
            else:
                entry["pattern"] = "Targeted brute-force / repeated guessing"
            suspicious_clusters.append(entry)
        else:
            entry["pattern"] = "Isolated typo or forgotten password"
            likely_user_mistakes.append(entry)

    return {
        "total_events": len(events),
        "total_logins": len(login_events),
        "outcome_counts": dict(outcome_counts),
        "unique_source_ips": len({ev["source_ip"] for ev in events}),
        "suspicious_clusters": suspicious_clusters,
        "likely_user_mistakes": likely_user_mistakes,
        "time_range": (
            events[0]["timestamp"] if events else "",
            events[-1]["timestamp"] if events else "",
        ),
    }


def render_markdown_report(summary: dict[str, Any]) -> str:
    """Format the authentication log analysis as a clean Markdown report."""
    lines = [
        "# Synthetic Authentication Log Analysis",
        "",
        "All source IP addresses belong to RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).",
        "Account identifiers are redacted (`@portal.example`).",
        "",
        "## Baseline Summary",
        "",
        f"- **Observation window:** `{summary['time_range'][0]}` to `{summary['time_range'][1]}`",
        f"- **Total log events:** {summary['total_events']}",
        f"- **Total login attempts:** {summary['total_logins']}",
        f"- **Unique source IPs:** {summary['unique_source_ips']}",
        f"- **Outcome breakdown:** {summary['outcome_counts']}",
        "",
        "## Suspicious Failure Clusters",
        "",
        "| Source IP | Pattern | Failures | Rate-Limited | Target Accounts | Window (UTC) | User Agent |",
        "|---|---|---:|---:|---:|---|---|",
    ]
    for cluster in summary["suspicious_clusters"]:
        lines.append(
            f"| `{cluster['source_ip']}` | {cluster['pattern']} | "
            f"{cluster['failure_count']} | {cluster['rate_limited_count']} | "
            f"{len(cluster['unique_accounts'])} | "
            f"`{cluster['first_seen']}` – `{cluster['last_seen']}` | "
            f"`{', '.join(cluster['user_agents'])}` |"
        )

    lines.extend(
        [
            "",
            "## Likely Benign User Mistakes",
            "",
            "| Source IP | Failures | Followed by Success | Account | Timestamp (UTC) |",
            "|---|---:|---|---|---|",
        ]
    )
    for item in summary["likely_user_mistakes"]:
        lines.append(
            f"| `{item['source_ip']}` | {item['failure_count']} | "
            f"{'Yes' if item['followed_by_success'] else 'No'} | "
            f"`{', '.join(item['unique_accounts'])}` | `{item['first_seen']}` |"
        )

    lines.extend(
        [
            "",
            "## Recommended Controls",
            "",
            "1. Keep strict rate limiting on `POST /api/auth/login` (`5 per 15 minutes` per IP) to stop rapid guessing and emit `429 Too Many Requests`.",
            "2. Return generic `401 Invalid email or password.` responses and run dummy bcrypt checks to prevent account enumeration.",
            "3. Alert on any IP hitting 3+ distinct accounts within 15 minutes or showing scripted User-Agents (`python-requests`, `curl`) during off-hours.",
            "4. Add progressive per-account throttling / MFA for privileged accounts (`faculty-admin` roles) in production.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> None:
    events = parse_events(DEFAULT_CSV)
    summary = analyze_events(events)
    report_md = render_markdown_report(summary)
    DEFAULT_REPORT.parent.mkdir(parents=True, exist_ok=True)
    DEFAULT_REPORT.write_text(report_md, encoding="utf-8")
    print(report_md)


if __name__ == "__main__":
    main()
