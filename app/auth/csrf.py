"""
VEYON OPS - Cross-Site Request Forgery (CSRF) Protection
Wraps Flask-WTF CSRFProtect with API-friendly error responses.
"""

from typing import Any

from flask import Flask, jsonify, request
from flask_wtf.csrf import CSRFError, CSRFProtect

csrf = CSRFProtect()


def init_csrf(app: Flask) -> None:
    """Initialize CSRF protection on the Flask application."""
    csrf.init_app(app)

    @app.errorhandler(CSRFError)
    def handle_csrf_error(e: CSRFError) -> Any:
        if request.path.startswith("/api/"):
            return (
                jsonify({
                    "error": "CSRF verification failed",
                    "code": 403,
                    "details": e.description,
                }),
                403,
            )
        return f"<h3>403 Forbidden: CSRF verification failed</h3><p>{e.description}</p>", 403
