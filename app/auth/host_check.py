"""
VEYON OPS - Anti-DNS Rebinding Host Check
Enforces strict allow-list on the Host request header to protect against DNS rebinding.
"""

from typing import Any

from flask import Flask, abort, current_app, request


def init_host_check(app: Flask) -> None:
    """Register before_request hook to validate Host header."""

    @app.before_request
    def check_host_header() -> Any:
        allowed = current_app.config.get("ALLOWED_HOSTS", ["127.0.0.1", "localhost", "::1"])

        host_header = request.host
        # Normalize: strip port if needed for comparison or check exact match
        host_no_port = host_header.split(":")[0]

        if host_header not in allowed and host_no_port not in allowed:
            # Reject invalid host with 400 Bad Request
            abort(400, f"Host '{host_header}' rejected by anti-DNS-rebinding policy.")
