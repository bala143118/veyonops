"""
VEYON OPS - Remote Desktop Security & Token Management.

Implements Condition 5 & 6:
- Short-lived, single-session, machine-bound, revocable HMAC-SHA256 signed tokens.
- Strict authorization separation between View Only and View + Control.
- Active session tracking and instant revocation registry.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import uuid
from typing import Any


class RemoteDesktopSecurityError(Exception):
    """Raised on security violation in Remote Desktop sessions."""


class SessionRegistry:
    """In-memory active and revoked session registry."""

    def __init__(self) -> None:
        self._active_sessions: dict[str, dict[str, Any]] = {}
        self._revoked_sessions: set[str] = set()

    def register_session(self, session_data: dict[str, Any]) -> None:
        sid = session_data["session_id"]
        self._active_sessions[sid] = session_data

    def is_active(self, session_id: str) -> bool:
        if session_id in self._revoked_sessions:
            return False
        sess = self._active_sessions.get(session_id)
        if not sess:
            return False
        if time.time() > sess.get("expires_at", 0):
            self.revoke(session_id, reason="expired")
            return False
        return True

    def revoke(self, session_id: str, reason: str = "revoked") -> bool:
        self._revoked_sessions.add(session_id)
        if session_id in self._active_sessions:
            self._active_sessions[session_id]["status"] = "revoked"
            self._active_sessions[session_id]["revoke_reason"] = reason
            return True
        return False

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        return self._active_sessions.get(session_id)

    def prune_expired(self) -> None:
        now = time.time()
        expired = [sid for sid, s in self._active_sessions.items() if s.get("expires_at", 0) < now]
        for sid in expired:
            self.revoke(sid, reason="expired_pruned")


# Global singleton registry
session_registry = SessionRegistry()


def generate_session_token(
    machine_id: int,
    target_ip: str,
    actor: str,
    role: str,
    mode: str,
    secret_key: str,
    expiry_sec: int = 300,
) -> tuple[str, dict[str, Any]]:
    """Generate a cryptographically signed, short-lived, machine-bound session token.

    Enforces Condition 5 (machine-bound, short-lived) and Condition 6 (separate authorization).
    """
    mode = "control" if mode == "control" else "view"

    # Condition 6: Control mode requires administrator privilege
    if mode == "control" and role != "admin":
        raise RemoteDesktopSecurityError("View + Control mode requires 'admin' role privileges.")

    now = int(time.time())
    session_id = str(uuid.uuid4())
    payload = {
        "session_id": session_id,
        "machine_id": machine_id,
        "target_ip": target_ip,
        "actor": actor,
        "role": role,
        "mode": mode,
        "issued_at": now,
        "expires_at": now + expiry_sec,
    }

    # Deterministic JSON representation
    payload_raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(payload_raw).decode("utf-8").rstrip("=")

    # HMAC-SHA256 signature
    sig = hmac.new(secret_key.encode("utf-8"), payload_raw, hashlib.sha256).hexdigest()
    token = f"{payload_b64}.{sig}"

    # Register in active session tracking
    session_registry.register_session({**payload, "token": token, "status": "active"})

    return token, payload


def verify_session_token(
    token: str,
    secret_key: str,
    expected_machine_id: int | None = None,
    expected_ip: str | None = None,
) -> tuple[bool, str, dict[str, Any] | None]:
    """Verify cryptographic signature, validity, machine binding and revocation status."""
    if not token or "." not in token:
        return False, "Malformed token structure.", None

    payload_b64, signature = token.split(".", 1)
    # Add padding back if necessary
    padding = len(payload_b64) % 4
    if padding > 0:
        payload_b64 += "=" * (4 - padding)

    try:
        payload_raw = base64.urlsafe_b64decode(payload_b64)
        payload = json.loads(payload_raw.decode("utf-8"))
    except Exception as err:
        return False, f"Failed to decode token payload: {err}", None

    # 1. Verify HMAC signature
    expected_sig = hmac.new(secret_key.encode("utf-8"), payload_raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected_sig):
        return False, "Invalid cryptographic token signature.", None

    session_id = payload.get("session_id", "")

    # 2. Check revocation status (Condition 5 & 7)
    if not session_registry.is_active(session_id):
        return False, "Session has been revoked or expired.", payload

    # 3. Check expiration timestamp
    now = time.time()
    if now > payload.get("expires_at", 0):
        session_registry.revoke(session_id, reason="expired")
        return False, "Token has expired.", payload

    # 4. Check machine binding (Condition 5: machine-bound)
    if expected_machine_id is not None and payload.get("machine_id") != expected_machine_id:
        return False, (
            f"Machine binding mismatch: Token is bound to machine {payload.get('machine_id')}, "
            f"not {expected_machine_id}."
        ), payload

    if expected_ip is not None and payload.get("target_ip") != expected_ip:
        return False, (
            f"IP binding mismatch: Token is bound to IP {payload.get('target_ip')}, not {expected_ip}."
        ), payload

    return True, "Valid", payload
