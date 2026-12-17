"""
VEYON OPS - Remote Desktop Broker & Session Manager.

Manages dynamic session creation, token issuance, proxying, and audit logging.
Strictly adheres to:
- Condition 2: Preserves all existing models, APIs, and auth.
- Condition 4: Zero access to private keys.
- Condition 5: Short-lived, machine-bound, revocable tokens.
- Condition 6: Gated View vs Control authorization.
- Condition 7: Immediate teardown and revocation.
"""

from __future__ import annotations

import logging
import socket
from typing import Any

from flask import current_app

from app.core.audit import AuditEngine
from app.core.remote_desktop.tokens import (
    RemoteDesktopSecurityError,
    generate_session_token,
    session_registry,
)
from app.models import Machine, db

logger = logging.getLogger(__name__)


class RemoteDesktopBroker:
    """Orchestrates dynamic browser-based remote desktop sessions."""

    @staticmethod
    def is_feature_enabled() -> bool:
        """Check if the browser-based remote desktop feature flag is active (Condition 1)."""
        return bool(current_app.config.get("FEATURE_BROWSER_REMOTE_DESKTOP", False))

    @classmethod
    def create_session(
        cls,
        machine_id: int,
        actor: str,
        role: str,
        mode: str = "view",
    ) -> dict[str, Any]:
        """Dynamically create an authenticated, machine-bound remote desktop session."""
        if not cls.is_feature_enabled():
            return {
                "success": False,
                "error": "Browser-based Remote Desktop feature is disabled by configuration.",
                "code": 404,
            }

        machine = db.session.get(Machine, machine_id)
        if not machine:
            return {
                "success": False,
                "error": f"Machine with ID {machine_id} does not exist in inventory.",
                "code": 404,
            }

        target_ip = machine.last_ip or machine.hostname
        if not target_ip:
            return {
                "success": False,
                "error": f"Machine '{machine.hostname}' has no IP address configured.",
                "code": 400,
            }

        # Condition 6: Separate authorization for View Only vs View + Control
        submode = "control" if mode == "control" else "view"
        if submode == "control" and role != "admin":
            return {
                "success": False,
                "error": "Forbidden: View + Control mode requires 'admin' role privileges.",
                "code": 403,
            }

        secret_key = current_app.config.get("SECRET_KEY", "fallback-secret")
        expiry_sec = current_app.config.get("REMOTE_DESKTOP_TOKEN_EXPIRY_SEC", 300)
        slave_port = current_app.config.get("SLAVE_AGENT_PORT", 11105)

        try:
            token, payload = generate_session_token(
                machine_id=machine.id,
                target_ip=target_ip,
                actor=actor,
                role=role,
                mode=submode,
                secret_key=secret_key,
                expiry_sec=expiry_sec,
            )
        except RemoteDesktopSecurityError as err:
            return {"success": False, "error": str(err), "code": 403}

        # Record tamper-evident audit ledger event (Condition 7 & Rule 5)
        AuditEngine.record_event(
            db.session,
            actor=actor,
            action=f"browser_remote_desktop_{submode}_started",
            target=f"{machine.hostname} ({target_ip})",
            params={
                "session_id": payload["session_id"],
                "machine_id": machine.id,
                "mode": submode,
                "role": role,
                "expires_at": payload["expires_at"],
            },
            result="SUCCESS",
        )

        # Non-blocking probe of agent port and Veyon port to assist UI diagnostics
        agent_reachable = False
        veyon_reachable = False
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.8)
                agent_reachable = (s.connect_ex((target_ip, int(slave_port))) == 0)
        except Exception:
            pass

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.8)
                veyon_reachable = (s.connect_ex((target_ip, 11100)) == 0)
        except Exception:
            pass

        return {
            "success": True,
            "session_id": payload["session_id"],
            "token": token,
            "machine": {
                "id": machine.id,
                "hostname": machine.hostname,
                "ip": target_ip,
                "role": machine.role,
            },
            "mode": submode,
            "slave_port": slave_port,
            "agent_reachable": agent_reachable,
            "veyon_service_reachable": veyon_reachable,
            "stream_url": f"/api/remote-desktop/stream/{payload['session_id']}?token={token}",
            "expires_at": payload["expires_at"],
            "code": 200,
        }

    @classmethod
    def revoke_session(cls, session_id: str, actor: str, reason: str = "operator_stop") -> dict[str, Any]:
        """Revoke active remote desktop session immediately (Condition 7)."""
        session = session_registry.get_session(session_id)
        if not session:
            return {"success": False, "error": f"Session {session_id} not found.", "code": 404}

        revoked = session_registry.revoke(session_id, reason=reason)

        # Notify slave agent to stop immediately if target IP is known
        target_ip = session.get("target_ip")
        slave_port = current_app.config.get("SLAVE_AGENT_PORT", 11105)
        token = session.get("token")
        if target_ip and token:
            try:
                import requests
                requests.post(
                    f"http://{target_ip}:{slave_port}/stop?token={token}",
                    timeout=1.5,
                )
            except Exception:
                pass

        # Record audit event
        AuditEngine.record_event(
            db.session,
            actor=actor,
            action="browser_remote_desktop_revoked",
            target=f"{session.get('target_ip', 'unknown')} (Session {session_id})",
            params={"session_id": session_id, "reason": reason},
            result="SUCCESS",
        )

        return {
            "success": True,
            "session_id": session_id,
            "revoked": revoked,
            "message": "Remote desktop session revoked and stopped.",
            "code": 200,
        }
