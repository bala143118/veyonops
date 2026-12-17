"""
End-to-End Integration Flow Test (Section 8.4)
Executes complete lifecycle with FakeBackend:
1. Master install & initialization
2. Register 3 slave machines
3. Push public key to all slaves (enforcing invariant)
4. Probe fleet -> all CONNECTED
5. Simulate 1 slave service failure -> probe shows PING_REPLIED_PORT_CLOSED
6. Health inspection flags unreachable service
7. One-click remediation -> probe returns to CONNECTED
8. Tamper-evident cryptographic audit chain verified from genesis
9. Pre-mutation snapshot rollback verified
"""

import pytest
from flask import Flask
from flask.testing import FlaskClient

from app import create_app
from app.auth.passwords import hash_password
from app.backends.fake import FakeBackend
from app.config import TestConfig
from app.core.audit import AuditEngine
from app.core.distribution import DistributionEngine
from app.core.probe import STATE_CONNECTED, STATE_PING_REPLIED_PORT_CLOSED, ProbeEngine
from app.core.snapshot import SnapshotManager
from app.models import Base, Machine, User, db


@pytest.fixture
def app_and_backend() -> tuple[Flask, FakeBackend]:
    test_app = create_app(TestConfig)
    backend = FakeBackend()
    test_app.extensions["backend"] = backend

    with test_app.app_context():
        Base.metadata.create_all(bind=db.engine)
        admin = User(username="admin", pw_hash=hash_password("AdminPass123!"), role="admin")
        db.session.add(admin)
        db.session.commit()

    return test_app, backend


@pytest.fixture
def client(app_and_backend: tuple[Flask, FakeBackend]) -> FlaskClient:
    app, _ = app_and_backend
    return app.test_client()


def get_auth_headers(client: FlaskClient) -> dict[str, str]:
    csrf_resp = client.get("/api/auth/csrf")
    assert csrf_resp.status_code == 200
    csrf_token = csrf_resp.get_json()["csrf_token"]

    login_resp = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "AdminPass123!"},
        headers={"X-CSRFToken": csrf_token},
    )
    assert login_resp.status_code == 200
    fresh_csrf = login_resp.get_json().get("csrf_token") or csrf_token
    return {"X-CSRFToken": fresh_csrf}


def test_complete_integration_lifecycle(
    app_and_backend: tuple[Flask, FakeBackend], client: FlaskClient
) -> None:
    app, backend = app_and_backend
    headers = get_auth_headers(client)

    with app.app_context():
        # --- Step 1: Master Initialization & Initial Snapshot ---
        snap_mgr = SnapshotManager(backend=backend)
        init_snapshot = snap_mgr.create_snapshot(
            db.session, kind="initial_master_install", created_by="admin"
        )
        assert init_snapshot.id is not None

        # Create master keypair
        key_res = backend.create_keypair("teacher")
        assert key_res.get("success") is True

        # --- Step 2: Register 3 Slave Computers in Fleet ---
        slaves = [
            {"hostname": "slave-01", "mac": "00:11:22:33:44:01", "last_ip": "192.168.1.101", "role": "Slave"},
            {"hostname": "slave-02", "mac": "00:11:22:33:44:02", "last_ip": "192.168.1.102", "role": "Slave"},
            {"hostname": "slave-03", "mac": "00:11:22:33:44:03", "last_ip": "192.168.1.103", "role": "Slave"},
        ]

        created_machines: list[Machine] = []
        for s in slaves:
            resp = client.post("/api/fleet", json=s, headers=headers)
            assert resp.status_code == 201
            m = db.session.query(Machine).filter_by(mac=s["mac"]).first()
            assert m is not None
            created_machines.append(m)

        assert len(created_machines) == 3

        # Configure simulated host connectivity for all 3 slaves (initially healthy)
        for s in slaves:
            backend.simulated_hosts[s["last_ip"]] = {
                "icmp": True,
                "tcp": True,
                "latency": 2.5,
                "has_private_key": False,
            }

        # --- Step 3: Push Public Key to all 3 Slaves (Distribution Engine) ---
        dist_engine = DistributionEngine(backend=backend)
        dist_res = dist_engine.push_to_fleet(db.session, key_name="teacher", actor="admin")
        assert dist_res["total"] == 3
        assert dist_res["successful"] == 3
        assert dist_res["failed"] == 0

        # Verify Invariant: Slaves have zero private key material
        for s in slaves:
            host_state = backend.simulated_hosts[s["last_ip"]]
            assert host_state["has_private_key"] is False

        # --- Step 4: Fleet Probe -> All 3 CONNECTED ---
        probe_engine = ProbeEngine(backend=backend)
        probe_results = probe_engine.probe_fleet(db.session)
        assert len(probe_results) == 3
        for pr in probe_results:
            assert pr["state"] == STATE_CONNECTED
            assert pr["icmp_ok"] is True
            assert pr["tcp_ok"] is True

        # --- Step 5: Simulate Slave-02 Service Crash ---
        # Port 11100 closed, ping still replies
        backend.simulated_hosts["192.168.1.102"] = {
            "icmp": True,
            "tcp": False,
            "latency": 3.0,
            "has_private_key": False,
        }

        # Probe fleet again
        probe_results_degraded = probe_engine.probe_fleet(db.session)
        states = {pr["hostname"]: pr["state"] for pr in probe_results_degraded}
        assert states["slave-01"] == STATE_CONNECTED
        assert states["slave-02"] == STATE_PING_REPLIED_PORT_CLOSED
        assert states["slave-03"] == STATE_CONNECTED

        # --- Step 6: Health Inspection Flags Unready State ---
        readiness_resp = client.get("/api/readiness", headers=headers)
        assert readiness_resp.status_code == 200
        readiness_data = readiness_resp.get_json()
        assert readiness_data["ready_count"] == 2
        assert readiness_data["unready_count"] == 1

        # --- Step 7: One-Click Remediation on Slave-02 ---
        slave_02 = created_machines[1]
        remediate_resp = client.post(
            f"/api/fleet/{slave_02.id}/remediate",
            json={"action": "restart_service", "params": {"service_name": "VeyonService"}},
            headers=headers,
        )
        assert remediate_resp.status_code == 200

        # Simulate service recovery after remediation
        backend.simulated_hosts["192.168.1.102"] = {
            "icmp": True,
            "tcp": True,
            "latency": 1.8,
            "has_private_key": False,
        }

        # Re-probe: All machines back to CONNECTED
        probe_results_recovered = probe_engine.probe_fleet(db.session)
        recovered_states = {pr["hostname"]: pr["state"] for pr in probe_results_recovered}
        assert recovered_states["slave-02"] == STATE_CONNECTED

        # --- Step 8: Cryptographic Audit Chain Verification ---
        is_valid, msg, count = AuditEngine.verify_chain(db.session)
        assert is_valid is True
        assert count > 5, f"Expected multiple chained audit entries, got {count}"
        assert "Chain break" not in msg

        # --- Step 9: Pre-Mutation Snapshot Rollback ---
        restore_res = snap_mgr.restore_snapshot(
            db.session, snapshot_id=init_snapshot.id, restored_by="admin"
        )
        assert restore_res is not None

        # Post-rollback audit chain verification
        is_valid_after_rollback, msg_after, _ = AuditEngine.verify_chain(db.session)
        assert is_valid_after_rollback is True
