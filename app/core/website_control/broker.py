"""
VEYON OPS - Website Control Orchestrator Broker.
Coordinates policy dispatch, dynamic machine resolution, pre-flight agent reachability,
acknowledgement verification, and tamper-evident audit logging.
"""

from __future__ import annotations

import json
import logging
import socket
import urllib.error
import urllib.request
from datetime import UTC, datetime
from typing import Any

from flask import current_app
from sqlalchemy.orm import Session

from app.core.audit import AuditEngine
from app.models import Machine, WebsiteNavigationLog, WebsitePolicy

from .tokens import WebsiteTokenManager

logger = logging.getLogger("WebsiteControlBroker")


class WebsiteControlBroker:
    """Manages dynamic browser policies and enforcement dispatch for fleet PCs."""

    DEFAULT_AGENT_PORT: int = 11105
    PREFLIGHT_TIMEOUT_SEC: float = 1.0
    HTTP_TIMEOUT_SEC: float = 3.0

    @classmethod
    def is_feature_enabled(cls) -> bool:
        """Check if the Website Control feature flag is enabled."""
        return bool(current_app.config.get("FEATURE_WEBSITE_CONTROL", False))

    @classmethod
    def check_agent_reachability(cls, host: str, port: int | None = None) -> bool:
        """Perform a non-blocking TCP reachability pre-flight on port 11105."""
        target_port = port or cls.DEFAULT_AGENT_PORT
        try:
            with socket.create_connection((host, target_port), timeout=cls.PREFLIGHT_TIMEOUT_SEC):
                return True
        except (TimeoutError, OSError):
            return False

    @classmethod
    def get_machine_policy(cls, session: Session, machine_id: int) -> dict[str, Any]:
        """Retrieve real-time policy and active status for a given machine."""
        machine = session.get(Machine, machine_id)
        if not machine:
            raise ValueError(f"Machine #{machine_id} does not exist.")

        ip = machine.last_ip or machine.hostname
        reachable = cls.check_agent_reachability(ip)

        policy = (
            session.query(WebsitePolicy)
            .filter_by(machine_id=machine.id)
            .order_by(WebsitePolicy.updated_at.desc())
            .first()
        )

        # If agent is online, query its live status directly
        live_telemetry: dict[str, Any] = {}
        if reachable:
            try:
                url = f"http://{ip}:{cls.DEFAULT_AGENT_PORT}/api/browser/status"
                req = urllib.request.Request(url, method="GET")
                with urllib.request.urlopen(req, timeout=cls.HTTP_TIMEOUT_SEC) as resp:
                    if resp.status == 200:
                        live_telemetry = json.loads(resp.read().decode("utf-8"))
            except Exception as err:
                logger.debug("Failed querying live telemetry from %s: %s", ip, err)

        # Determine real-time state
        if not reachable:
            state = "OFFLINE"
        elif live_telemetry.get("state") == "ENFORCEMENT_FAILED" or (
            policy and policy.mode == "STRICT_LOCK" and live_telemetry.get("extension_active") is False
        ):
            state = "ENFORCEMENT_FAILED"
        elif live_telemetry.get("enforced") and live_telemetry.get("mode") == "strict_lock":
            state = "LOCKED"
        elif policy and policy.mode == "STRICT_LOCK" and not live_telemetry.get("enforced"):
            state = "POLICY_PENDING"
        elif reachable:
            state = "MONITORING"
        else:
            state = "DISCONNECTED"

        return {
            "machine_id": machine.id,
            "hostname": machine.hostname,
            "ip": ip,
            "role": machine.role,
            "agent_reachable": reachable,
            "state": state,
            "mode": live_telemetry.get("mode") or (policy.mode if policy else "MONITOR"),
            "target_url": policy.target_url if policy else None,
            "allowed_domains": json.loads(policy.allowed_domains) if (policy and policy.allowed_domains) else [],
            "current_url": live_telemetry.get("current_url") or (policy.current_url if policy else None),
            "current_title": live_telemetry.get("current_title") or (policy.current_title if policy else None),
            "browser_name": live_telemetry.get("browser_name") or (policy.browser_name if policy else None),
            "last_reported_at": (policy.last_reported_at.isoformat() if policy and policy.last_reported_at else None),
        }

    @classmethod
    def open_website(
        cls,
        session: Session,
        machine_id: int,
        target_url: str,
        actor: str = "admin",
        role: str = "admin",
    ) -> dict[str, Any]:
        """Instruct the student agent to open/navigate the target URL in the default browser."""
        machine = session.get(Machine, machine_id)
        if not machine:
            raise ValueError(f"Machine #{machine_id} does not exist.")

        ip = machine.last_ip or machine.hostname
        if not cls.check_agent_reachability(ip):
            raise ConnectionError(f"Slave agent on {machine.hostname} ({ip}) is offline on port {cls.DEFAULT_AGENT_PORT}.")

        token = WebsiteTokenManager.generate_token(
            machine_id=machine.id,
            actor=actor,
            mode="open",
            target_url=target_url,
            role=role,
        )

        payload = {
            "token": token,
            "url": target_url,
            "actor": actor,
        }

        # Send command to slave agent
        url = f"http://{ip}:{cls.DEFAULT_AGENT_PORT}/api/browser/open"
        data_bytes = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data_bytes,
            headers={"Content-Type": "application/json"},
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=cls.HTTP_TIMEOUT_SEC) as resp:
                result = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            raise RuntimeError(f"Agent on {machine.hostname} failed to execute open: {exc}") from exc

        # Persist navigation log
        log_entry = WebsiteNavigationLog(
            machine_id=machine.id,
            url=target_url,
            event_type="NAVIGATE",
            timestamp=datetime.now(UTC),
        )
        session.add(log_entry)

        # Audit ledger
        AuditEngine.record_event(
            session=session,
            actor=actor,
            action="website_opened",
            target=f"{machine.hostname} ({ip})",
            params={"machine_id": machine.id, "url": target_url},
        )
        session.commit()

        return {"success": True, "result": result, "url": target_url, "machine": machine.hostname}

    @classmethod
    def apply_policy(
        cls,
        session: Session,
        machine_id: int,
        mode: str,
        target_url: str,
        allowed_domains: list[str],
        actor: str = "admin",
        role: str = "admin",
    ) -> dict[str, Any]:
        """Apply a Monitor or Strict Lock policy to a student machine."""
        machine = session.get(Machine, machine_id)
        if not machine:
            raise ValueError(f"Machine #{machine_id} does not exist.")

        ip = machine.last_ip or machine.hostname
        if not cls.check_agent_reachability(ip):
            raise ConnectionError(f"Slave agent on {machine.hostname} ({ip}) is offline on port {cls.DEFAULT_AGENT_PORT}.")

        mode_clean = mode.lower()
        if mode_clean == "strict_lock" and role != "admin":
            raise PermissionError("Strict Lock mode requires administrator privileges.")

        token = WebsiteTokenManager.generate_token(
            machine_id=machine.id,
            actor=actor,
            mode=mode_clean,
            target_url=target_url,
            role=role,
        )

        payload = {
            "token": token,
            "mode": mode_clean,
            "target_url": target_url,
            "allowed_domains": allowed_domains,
            "actor": actor,
        }

        # Send policy to agent
        url = f"http://{ip}:{cls.DEFAULT_AGENT_PORT}/api/browser/policy"
        data_bytes = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data_bytes,
            headers={"Content-Type": "application/json"},
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=cls.HTTP_TIMEOUT_SEC) as resp:
                result = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            raise RuntimeError(f"Agent failed to acknowledge policy: {exc}") from exc

        # Strict Lock requires explicit enforcement confirmation
        enforced = result.get("enforced", False)
        state = "LOCKED" if (mode_clean == "strict_lock" and enforced) else ("MONITORING" if mode_clean == "monitor" else "ENFORCEMENT_FAILED")

        # Upsert or update active policy record in DB
        policy = session.query(WebsitePolicy).filter_by(machine_id=machine.id).first()
        now_utc = datetime.now(UTC)
        if not policy:
            policy = WebsitePolicy(
                machine_id=machine.id,
                mode=mode.upper(),
                target_url=target_url,
                allowed_domains=json.dumps(allowed_domains),
                state=state,
                last_reported_at=now_utc,
            )
            session.add(policy)
        else:
            policy.mode = mode.upper()
            policy.target_url = target_url
            policy.allowed_domains = json.dumps(allowed_domains)
            policy.state = state
            policy.last_reported_at = now_utc

        # Record audit event
        action = "website_strict_lock_applied" if mode_clean == "strict_lock" else "website_monitor_policy_applied"
        AuditEngine.record_event(
            session=session,
            actor=actor,
            action=action,
            target=f"{machine.hostname} ({ip})",
            params={
                "machine_id": machine.id,
                "mode": mode_clean,
                "url": target_url,
                "domains": allowed_domains,
                "enforced": enforced,
            },
        )
        session.commit()

        return {
            "success": True,
            "state": state,
            "enforced": enforced,
            "mode": mode_clean,
            "machine": machine.hostname,
            "target_url": target_url,
        }

    @classmethod
    def unlock_machine(
        cls,
        session: Session,
        machine_id: int,
        actor: str = "admin",
        role: str = "admin",
    ) -> dict[str, Any]:
        """Release strict lock and restore unrestricted navigation on student machine."""
        machine = session.get(Machine, machine_id)
        if not machine:
            raise ValueError(f"Machine #{machine_id} does not exist.")

        ip = machine.last_ip or machine.hostname
        if not cls.check_agent_reachability(ip):
            raise ConnectionError(f"Slave agent on {machine.hostname} ({ip}) is offline.")

        token = WebsiteTokenManager.generate_token(
            machine_id=machine.id,
            actor=actor,
            mode="unlock",
            target_url="",
            role=role,
        )

        payload = {"token": token, "actor": actor}
        url = f"http://{ip}:{cls.DEFAULT_AGENT_PORT}/api/browser/unlock"
        data_bytes = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data_bytes,
            headers={"Content-Type": "application/json"},
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=cls.HTTP_TIMEOUT_SEC) as resp:
                _ = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            raise RuntimeError(f"Agent failed to release lock: {exc}") from exc

        # Update policy in DB
        policy = session.query(WebsitePolicy).filter_by(machine_id=machine.id).first()
        if policy:
            policy.mode = "MONITOR"
            policy.state = "UNLOCKED"
            policy.last_reported_at = datetime.now(UTC)

        AuditEngine.record_event(
            session=session,
            actor=actor,
            action="website_unlocked",
            target=f"{machine.hostname} ({ip})",
            params={"machine_id": machine.id},
        )
        session.commit()

        return {"success": True, "state": "UNLOCKED", "machine": machine.hostname}
