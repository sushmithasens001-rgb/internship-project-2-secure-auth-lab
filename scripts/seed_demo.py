"""Seed a fictional local student account for manual localhost testing.

Never use real credentials or run against a production environment.
"""

from __future__ import annotations

import os
import secrets
import sys
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from auth_app import create_app
from auth_app.db import get_db
from auth_app.security import hash_password


def main() -> None:
    app = create_app()
    demo_email = os.getenv("DEMO_EMAIL", "student@portal.example").strip().lower()
    demo_name = os.getenv("DEMO_NAME", "Priya Nair").strip()
    demo_password = os.getenv("DEMO_PASSWORD") or f"Lab!{secrets.token_urlsafe(9)}9"

    with app.app_context():
        db = get_db()
        existing = db.execute(
            "SELECT id FROM users WHERE email = ?", (demo_email,)
        ).fetchone()
        if existing:
            print(f"Fictional demo account already exists: {demo_email}")
            return

        now = int(time.time())
        pw_hash = hash_password(demo_password, rounds=app.config["BCRYPT_ROUNDS"])
        db.execute(
            """
            INSERT INTO users (email, full_name, password_hash, role, is_active, created_at, updated_at)
            VALUES (?, ?, ?, 'student', 1, ?, ?)
            """,
            (demo_email, demo_name, pw_hash, now, now),
        )
        db.commit()

    print("Seeded fictional localhost demo account:")
    print(f"  Email:    {demo_email}")
    print(f"  Password: {demo_password}")
    print("Note: generated for localhost lab use only; do not commit credentials.")


if __name__ == "__main__":
    main()
