"""Localhost runner for the CampusGate Secure Authentication Lab."""

from __future__ import annotations

import os

from auth_app import create_app

app = create_app()

if __name__ == "__main__":
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "5000"))
    # Bind to localhost by default; debug mode is intentionally kept off.
    app.run(host=host, port=port, debug=False)
