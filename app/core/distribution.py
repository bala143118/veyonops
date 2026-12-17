"""
VEYON OPS - Key Distribution & Fleet Provisioning Engine
Implements Section 6.6: Remote key distribution and automated key rotation workflow.
Enforces the Core Security Invariant: Public key ONLY is transmitted to slaves.
"""

import contextlib
import os
import tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, scoped_session

from app.backends.base import BaseBackend
from app.core.audit import AuditEngine
from app.core.probe import STATE_CONNECTED, ProbeEngine
from app.core.snapshot import SnapshotManager
from app.models import Machine

DbSession = Session | scoped_session[Any]


class DistributionError(Exception):
    """Base error for key distribution failures."""


class InvariantViolationError(DistributionError):
    """Raised when an attempt to transmit private key material is intercepted."""


class DistributionEngine:
    """Orchestrates remote push of Veyon public keys and key rotation workflows."""

    def __init__(self, backend: BaseBackend, max_workers: int = 5) -> None:
        self.backend = backend
        self.max_workers = max_workers

    def push_public_key_to_machine(
        self,
        session: DbSession,
        machine: Machine,
        public_key_pem: str,
        actor: str = "admin",
    ) -> dict[str, Any]:
        """Push public key ONLY to a target slave machine.
        Strictly enforces the Core Security Invariant: Private keys are NEVER transmitted.
        """
        # CRITICAL INVARIANT ENFORCEMENT (Rule 4 & Core Security Invariant)
        if "PRIVATE KEY" in public_key_pem:
            AuditEngine.record_event(
                session,
                actor=actor,
                action="security_violation_blocked",
                target=machine.hostname,
                params={"details": "Attempted transmission of private key material; blocked."},
                result="failure",
            )
            raise InvariantViolationError(
                f"Security Invariant Violation: Private key material detected during push to {machine.hostname}. Aborting."
            )

        target_host = machine.last_ip or machine.hostname

        # 1. Connectivity check
        probe_engine = ProbeEngine(backend=self.backend)
        conn_res = probe_engine.probe_host(target_host)

        # 2. Push to target host via backend adapter (WinRM / Fake)
        push_res = self.backend.push_to_host(
            host=target_host,
            public_key_pem=public_key_pem,
        )

        success = push_res.get("success", False)

        # 3. Audit distribution
        AuditEngine.record_event(
            session,
            actor=actor,
            action="push_public_key",
            target=machine.hostname,
            params={
                "ip": target_host,
                "reachable": conn_res["icmp_ok"] or conn_res["tcp_ok"],
                "invariant_passed": push_res.get("invariant_passed", True),
            },
            result="success" if success else "failure",
        )

        return {
            "machine_id": machine.id,
            "hostname": machine.hostname,
            "ip": target_host,
            "success": success,
            "details": push_res,
        }

    def push_to_fleet(
        self,
        session: DbSession,
        key_name: str = "teacher",
        group_id: int | None = None,
        actor: str = "admin",
    ) -> dict[str, Any]:
        """Export public key and distribute to all slave machines in fleet or group."""
        # 1. Export public key to a secure temporary path
        with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as tf:
            temp_path = tf.name

        try:
            exp_res = self.backend.export_public_key(key_name, temp_path)
            if not exp_res.get("success", False) or not os.path.isfile(temp_path):
                raise DistributionError(f"Failed exporting public key '{key_name}': {exp_res.get('error')}")

            with open(temp_path, encoding="utf-8") as f:
                pub_pem = f.read()
        finally:
            if os.path.isfile(temp_path):
                with contextlib.suppress(OSError):
                    os.remove(temp_path)

        # Invariant check
        if "PRIVATE KEY" in pub_pem:
            raise InvariantViolationError("Exported key contains private key material.")

        # 2. Query target slave machines
        query = select(Machine).where(Machine.role == "Slave")
        if group_id is not None:
            query = query.where(Machine.group_id == group_id)

        slaves = session.execute(query).scalars().all()
        if not slaves:
            return {"total": 0, "successful": 0, "failed": 0, "results": []}

        results: list[dict[str, Any]] = []
        success_count = 0

        with ThreadPoolExecutor(max_workers=min(self.max_workers, len(slaves))) as executor:
            future_to_machine = {
                executor.submit(
                    self.backend.push_to_host,
                    m.last_ip or m.hostname,
                    pub_pem,
                ): m
                for m in slaves
            }

            for future in as_completed(future_to_machine):
                m = future_to_machine[future]
                target_host = m.last_ip or m.hostname
                try:
                    push_res = future.result()
                    success = push_res.get("success", False)
                    if success:
                        success_count += 1

                    AuditEngine.record_event(
                        session,
                        actor=actor,
                        action="push_public_key",
                        target=m.hostname,
                        params={
                            "ip": target_host,
                            "invariant_passed": push_res.get("invariant_passed", True),
                        },
                        result="success" if success else "failure",
                    )

                    results.append({
                        "machine_id": m.id,
                        "hostname": m.hostname,
                        "ip": target_host,
                        "success": success,
                        "details": push_res,
                    })
                except Exception as err:
                    results.append({
                        "machine_id": m.id,
                        "hostname": m.hostname,
                        "success": False,
                        "error": str(err),
                    })

        return {
            "total": len(slaves),
            "successful": success_count,
            "failed": len(slaves) - success_count,
            "results": results,
        }

    def rotate_fleet_keys(
        self,
        session: DbSession,
        key_name: str = "teacher",
        actor: str = "admin",
    ) -> dict[str, Any]:
        """Execute full key rotation workflow (Section 6.6):
        1. Snapshot local state (Rule 7).
        2. Generate new asymmetric keypair.
        3. Distribute new public key to all slaves in parallel.
        4. Probe all slaves and verify connectivity + invariant.
        5. If any fail: trigger rollback to pre-rotation snapshot.
        6. If all pass: commit rotation and record in audit chain.
        """
        # Step 1: Pre-rotation snapshot
        snap_mgr = SnapshotManager(backend=self.backend)
        snap = snap_mgr.create_snapshot(session, kind="pre_key_rotation", created_by=actor)

        # Step 2: Create new keypair
        create_res = self.backend.create_keypair(key_name)
        if not create_res.get("success", False):
            raise DistributionError(f"Failed creating new keypair '{key_name}': {create_res.get('error')}")

        # Step 3: Push new public key to all slaves
        dist_res = self.push_to_fleet(session, key_name=key_name, actor=actor)

        # Step 4: Verification probe across all slaves
        probe_engine = ProbeEngine(backend=self.backend)
        probe_results = probe_engine.probe_fleet(session)

        # Check if any slave failed distribution or is disconnected
        all_ok = dist_res["failed"] == 0
        if all_ok:
            for pr in probe_results:
                if pr.get("state") not in (STATE_CONNECTED, "AUTHENTICATED"):
                    all_ok = False
                    break

        if not all_ok:
            # Step 5: Rollback on failure
            snap_mgr.restore_snapshot(session, snapshot_id=snap.id, restored_by=actor)
            AuditEngine.record_event(
                session,
                actor=actor,
                action="key_rotation_rolled_back",
                target=key_name,
                params={"snapshot_id": snap.id, "dist_results": dist_res},
                result="failure",
            )
            return {
                "success": False,
                "message": "Key rotation failed verification; successfully rolled back to pre-rotation snapshot.",
                "snapshot_id": snap.id,
                "distribution": dist_res,
            }

        # Step 6: Rotation succeeded
        AuditEngine.record_event(
            session,
            actor=actor,
            action="key_rotation_committed",
            target=key_name,
            params={
                "public_fingerprint": create_res.get("public_fingerprint"),
                "slaves_updated": dist_res["successful"],
            },
            result="success",
        )

        return {
            "success": True,
            "message": f"Successfully rotated keypair '{key_name}' and updated {dist_res['successful']} slaves.",
            "public_fingerprint": create_res.get("public_fingerprint"),
            "distribution": dist_res,
        }
