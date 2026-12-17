"""
VEYON OPS - Website Control Session Token Manager.
Issues and validates machine-bound, short-lived, HMAC-SHA256 signed tokens
for website policy dispatch and browser command authorization.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any

from flask import current_app


class WebsiteTokenManager:
    """Manages secure, short-lived tokens for student browser policy enforcement."""

    DEFAULT_EXPIRY_SEC: int = 300  # 5 minutes validity

    @classmethod
    def get_secret(cls) -> bytes:
        """Retrieve application SECRET_KEY as bytes."""
        secret = current_app.config.get("SECRET_KEY", "veyon-ops-default-cluster-secret-2026")
        if isinstance(secret, str):
            return secret.encode("utf-8")
        return secret

    @classmethod
    def generate_token(
        cls,
        machine_id: int,
        actor: str,
        mode: str,
        target_url: str,
        role: str = "admin",
        expiry_sec: int | None = None,
    ) -> str:
        """Generate a tamper-evident HMAC-SHA256 signed session token."""
        now = int(time.time())
        exp = now + (expiry_sec or cls.DEFAULT_EXPIRY_SEC)

        payload: dict[str, Any] = {
            "v": 1,
            "mid": machine_id,
            "sub": actor,
            "role": role,
            "mode": mode,
            "url": target_url,
            "iat": now,
            "exp": exp,
        }

        payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        payload_b64 = base64.urlsafe_b64encode(payload_bytes).decode("ascii").rstrip("=")

        signature = hmac.new(cls.get_secret(), payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{payload_b64}.{signature}"

    @classmethod
    def verify_token(cls, token: str, expected_machine_id: int | None = None) -> dict[str, Any]:
        """
        Verify the signature, expiration, and machine binding of a token.
        Raises ValueError on any invalidity.
        """
        if not token or "." not in token:
            raise ValueError("Malformed token format.")

        payload_b64, signature = token.split(".", 1)

        # Verify HMAC signature in constant time
        expected_sig = hmac.new(cls.get_secret(), payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected_sig):
            raise ValueError("Token signature verification failed.")

        # Decode payload
        rem = len(payload_b64) % 4
        padded = payload_b64 + ("=" * (4 - rem) if rem else "")
        try:
            payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        except Exception as exc:
            raise ValueError(f"Invalid payload encoding: {exc}") from exc

        # Check expiration
        now = int(time.time())
        if payload.get("exp", 0) < now:
            raise ValueError("Token has expired.")

        # Check machine binding
        if expected_machine_id is not None and payload.get("mid") != expected_machine_id:
            raise ValueError("Token was issued for a different machine ID.")

        return payload
