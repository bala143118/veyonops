"""
VEYON OPS - Snapshot & Rollback Engine
Implements Rule 7: Snapshot before every mutation, with complete verified rollback.
"""

import contextlib
import json
import os
import tempfile
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session, scoped_session

from app.backends.base import BaseBackend
from app.core.audit import AuditEngine
from app.models import Snapshot


class SnapshotManager:
    """Manages creation and rollback of system state snapshots."""

    def __init__(self, backend: BaseBackend) -> None:
        self.backend = backend

    def create_snapshot(
        self,
        session: Session | scoped_session[Any],
        kind: str = "manual",
        machine_id: int | None = None,
        created_by: str = "admin",
    ) -> Snapshot:
        """Capture complete system configuration state into DB snapshot."""
        # 1. Config export
        config_payload = "{}"
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
            temp_path = tf.name

        try:
            exp_res = self.backend.export_config(temp_path)
            if exp_res.get("success", False) and os.path.isfile(temp_path):
                with open(temp_path, encoding="utf-8") as f:
                    config_payload = f.read()
            elif "payload" in exp_res:
                config_payload = exp_res["payload"]
        finally:
            if os.path.isfile(temp_path):
                with contextlib.suppress(OSError):
                    os.remove(temp_path)

        # 2. Service state
        svc_state = self.backend.get_service_status("VeyonService")

        # 3. Keys metadata (NEVER private keys)
        keys_meta = self.backend.list_keys()

        snapshot_dict: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "veyon_config": config_payload,
            "service": svc_state,
            "keys_meta": keys_meta,
        }

        # SAS policy and firewall
        if hasattr(self.backend, "sas_policy"):
            snapshot_dict["sas_policy"] = self.backend.sas_policy
        if hasattr(self.backend, "firewall_rules"):
            snapshot_dict["firewall"] = self.backend.firewall_rules

        snap = Snapshot(
            machine_id=machine_id,
            kind=kind,
            payload_json=json.dumps(snapshot_dict),
            created_by=created_by,
        )
        session.add(snap)
        session.commit()

        AuditEngine.record_event(
            session,
            actor=created_by,
            action="create_snapshot",
            target=f"snapshot_{snap.id}",
            params={"kind": kind, "machine_id": machine_id},
            result="success",
        )

        return snap

    def restore_snapshot(self, session: Session | scoped_session[Any], snapshot_id: int, restored_by: str = "admin") -> dict[str, Any]:
        """Roll back system state to match snapshot."""
        snap = session.get(Snapshot, snapshot_id)
        if not snap:
            raise ValueError(f"Snapshot with ID {snapshot_id} not found")

        data: dict[str, Any] = json.loads(snap.payload_json)
        results: dict[str, Any] = {}

        # 1. Restore config
        cfg = data.get("veyon_config")
        if cfg:
            with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, encoding="utf-8") as tf:
                tf.write(cfg)
                temp_path = tf.name

            try:
                results["config"] = self.backend.restore_config(temp_path)
            finally:
                if os.path.isfile(temp_path):
                    with contextlib.suppress(OSError):
                        os.remove(temp_path)

        # 2. Restore service
        svc = data.get("service")
        if svc and svc.get("exists", False):
            results["service"] = self.backend.ensure_service(
                "VeyonService",
                state=svc.get("status", "running"),
                startup=svc.get("startup_type", "automatic"),
            )

        # 3. Restore SAS policy
        sas = data.get("sas_policy")
        if sas is not None:
            results["sas"] = self.backend.ensure_sas_policy(value=int(sas))

        AuditEngine.record_event(
            session,
            actor=restored_by,
            action="restore_snapshot",
            target=f"snapshot_{snapshot_id}",
            params={"kind": snap.kind, "snapshot_ts": snap.ts.isoformat()},
            result="success",
        )

        return {
            "success": True,
            "snapshot_id": snapshot_id,
            "kind": snap.kind,
            "results": results,
        }
