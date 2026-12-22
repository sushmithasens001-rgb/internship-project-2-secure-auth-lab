"""Flask application factory for the CampusGate Secure Authentication Lab."""

from __future__ import annotations

from typing import Any

from flask import Flask, Response, jsonify, request
from flask_limiter.errors import RateLimitExceeded

from auth_app.config import Config
from auth_app.db import init_db
from auth_app.limiter import limiter
from auth_app.routes import auth_bp, pages_bp


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Create and configure the Flask application instance."""
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config.from_object(Config)

    if test_config:
        app.config.update(test_config)

    init_db(app)

    # Configure Flask-Limiter after overrides so tests can customize storage/limits
    app.config.setdefault("RATELIMIT_DEFAULT", app.config["DEFAULT_RATE_LIMIT"])
    limiter.init_app(app)

    app.register_blueprint(auth_bp)
    app.register_blueprint(pages_bp)

    @app.after_request
    def apply_security_headers(response: Response) -> Response:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault(
            "Referrer-Policy", "strict-origin-when-cross-origin"
        )
        style_src = "'self' 'unsafe-inline'" if request.path == "/start-here" else "'self'"
        response.headers.setdefault(
            "Content-Security-Policy",
            f"default-src 'self'; script-src 'self'; style-src {style_src}; "
            "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
            "frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        )
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        if request.path.startswith("/api/") or request.path == "/dashboard":
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
        return response

    @app.errorhandler(RateLimitExceeded)
    def handle_rate_limit(exc: RateLimitExceeded) -> tuple[Response, int]:
        retry_after = exc.get_headers()
        response = jsonify(
            {
                "error": "Too many authentication attempts. Please wait and try again later."
            }
        )
        response.status_code = 429
        if retry_after:
            for key, value in retry_after:
                if key.lower() == "retry-after":
                    response.headers["Retry-After"] = value
        return response, 429

    @app.errorhandler(404)
    def handle_not_found(_exc: Exception) -> tuple[Response, int] | tuple[str, int]:
        if request.path.startswith("/api/"):
            return jsonify({"error": "Endpoint not found."}), 404
        return "Not Found", 404

    @app.errorhandler(413)
    def handle_payload_too_large(_exc: Exception) -> tuple[Response, int]:
        return jsonify({"error": "Request payload is too large."}), 413

    @app.errorhandler(500)
    def handle_internal_error(_exc: Exception) -> tuple[Response, int]:
        return jsonify({"error": "An unexpected server error occurred."}), 500

    return app
