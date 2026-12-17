"""
VEYON OPS - Security Response Headers
Hardens all HTTP responses with strict security headers (Section 5).
"""

from flask import Flask, Response


def init_security_headers(app: Flask) -> None:
    """Register after_request hook to apply security headers."""

    @app.after_request
    def apply_headers(response: Response) -> Response:
        # Anti-Clickjacking
        response.headers["X-Frame-Options"] = "DENY"

        # Anti-MIME-sniffing
        response.headers["X-Content-Type-Options"] = "nosniff"

        # Referrer Policy
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

        # Content Security Policy (allows inline scripts/styles for local hacker-terminal UI and chart.js)
        csp = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; "
            "style-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://cdn.jsdelivr.net; "
            "img-src 'self' data:; "
            "font-src 'self' https://fonts.gstatic.com; "
            "connect-src 'self'; "
            "frame-ancestors 'none';"
        )
        response.headers["Content-Security-Policy"] = csp

        # Feature / Permissions Policy
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"

        return response
