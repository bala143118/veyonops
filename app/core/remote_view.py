"""
VEYON OPS - Dynamic Remote View Service Module
Provides isolated dynamic remote view session launching for fleet computers.
Reuses existing backend adapters and models without modifying existing schemas.
"""

from typing import Any

from app.backends.base import BaseBackend
from app.core.audit import AuditEngine
from app.models import Machine, db
from app.schemas import COMMAND_INJECTION_PATTERN


class RemoteViewService:
    """Orchestrates dynamic Remote View sessions for fleet machines."""

    def __init__(self, backend: BaseBackend) -> None:
        self.backend = backend

    def launch_for_machine(self, machine_id: int, actor: str = "admin", mode: str = "view") -> dict[str, Any]:
        """Validate machine and initiate dynamic remote view session."""
        machine = db.session.get(Machine, machine_id)
        if not machine:
            return {
                "success": False,
                "error": f"Machine with ID {machine_id} not found.",
                "code": 404,
            }

        # Select target host: IP preferred if present, otherwise hostname
        target_host = machine.last_ip or machine.hostname
        if not target_host:
            return {
                "success": False,
                "error": f"Machine '{machine.hostname}' has no valid IP or hostname configured.",
                "code": 400,
            }

        # Sanitize / validate target host against command injection characters
        if COMMAND_INJECTION_PATTERN.search(target_host):
            return {
                "success": False,
                "error": "Security violation: Target host contains forbidden command injection characters.",
                "code": 400,
            }

        # Sanitize mode
        submode = "control" if mode == "control" else "view"

        # Delegate execution to backend adapter (Windows or Fake simulation)
        result = self.backend.launch_remote_view(target_host, mode=submode)

        # Record tamper-evident audit ledger entry
        if result.get("success", False):
            AuditEngine.record_event(
                db.session,
                actor=actor,
                action="remote_view_launched",
                target=f"{machine.hostname} ({target_host})",
                params={"machine_id": machine.id, "host": target_host, "mode": submode},
                result="SUCCESS",
            )
        else:
            AuditEngine.record_event(
                db.session,
                actor=actor,
                action="remote_view_failed",
                target=f"{machine.hostname} ({target_host})",
                params={"machine_id": machine.id, "host": target_host, "mode": submode, "error": result.get("error")},
                result="FAILURE",
            )

        return {
            "success": result.get("success", False),
            "machine_id": machine.id,
            "hostname": machine.hostname,
            "host": target_host,
            "message": result.get("message", f"Remote view initiated for {target_host}"),
            "error": result.get("error"),
            "code": 200 if result.get("success", False) else 500,
        }
