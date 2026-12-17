"""
Unit tests for Probe Engine (Section 6.2).
Verifies probe state truth table, latency measurement, concurrency, and retention.
"""

from datetime import UTC, datetime, timedelta

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.backends.fake import FakeBackend
from app.core.probe import (
    STATE_AUTHENTICATED,
    STATE_CONNECTED,
    STATE_DISCONNECTED,
    STATE_PING_REPLIED_PORT_CLOSED,
    STATE_PORT_OPEN_PING_BLOCKED,
    ProbeEngine,
    derive_probe_state,
)
from app.models import Base, Machine, ProbeResult


def test_probe_state_truth_table() -> None:
    # 1. ICMP=True, TCP=True -> CONNECTED (service reachable)
    assert derive_probe_state(icmp_ok=True, tcp_ok=True) == STATE_CONNECTED

    # 2. ICMP=False, TCP=True -> PORT_OPEN_PING_BLOCKED
    assert derive_probe_state(icmp_ok=False, tcp_ok=True) == STATE_PORT_OPEN_PING_BLOCKED

    # 3. ICMP=True, TCP=False -> PING_REPLIED_PORT_CLOSED
    assert derive_probe_state(icmp_ok=True, tcp_ok=False) == STATE_PING_REPLIED_PORT_CLOSED

    # 4. ICMP=False, TCP=False -> DISCONNECTED
    assert derive_probe_state(icmp_ok=False, tcp_ok=False) == STATE_DISCONNECTED

    # 5. Auth OK overrides to AUTHENTICATED
    assert derive_probe_state(icmp_ok=True, tcp_ok=True, auth_ok=True) == STATE_AUTHENTICATED


def test_probe_host_live() -> None:
    backend = FakeBackend()
    backend.set_host_state("192.168.1.10", icmp=True, tcp=True, latency=4.5)
    engine = ProbeEngine(backend=backend)

    res = engine.probe_host("192.168.1.10", port=11100)
    assert res["icmp_ok"] is True
    assert res["tcp_ok"] is True
    assert res["state"] == STATE_CONNECTED
    assert res["latency_ms"] == 4.5


def test_probe_fleet_and_machine() -> None:
    db_engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(bind=db_engine)

    backend = FakeBackend()
    backend.set_host_state("10.0.0.1", icmp=True, tcp=True, latency=1.5)
    backend.set_host_state("10.0.0.2", icmp=True, tcp=False, latency=2.0)
    backend.set_host_state("10.0.0.3", icmp=False, tcp=False, latency=0.0)

    probe_mgr = ProbeEngine(backend=backend, max_workers=3)

    with Session(db_engine) as session:
        m1 = Machine(hostname="lab-01", mac="00:11:22:33:44:01", last_ip="10.0.0.1", role="Slave")
        m2 = Machine(hostname="lab-02", mac="00:11:22:33:44:02", last_ip="10.0.0.2", role="Slave")
        m3 = Machine(hostname="lab-03", mac="00:11:22:33:44:03", last_ip="10.0.0.3", role="Slave")
        session.add_all([m1, m2, m3])
        session.commit()

        # Probe entire fleet
        fleet_results = probe_mgr.probe_fleet(session)
        assert len(fleet_results) == 3

        states = {r["hostname"]: r["state"] for r in fleet_results}
        assert states["lab-01"] == STATE_CONNECTED
        assert states["lab-02"] == STATE_PING_REPLIED_PORT_CLOSED
        assert states["lab-03"] == STATE_DISCONNECTED

        # Verify probe records saved in database
        db_probes = session.query(ProbeResult).all()
        assert len(db_probes) == 3


def test_probe_retention_pruning() -> None:
    db_engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(bind=db_engine)

    with Session(db_engine) as session:
        m = Machine(hostname="host1", mac="AA:BB:CC:DD:EE:01", last_ip="127.0.0.1", role="Slave")
        session.add(m)
        session.commit()

        # Add 1 probe 40 days old (should prune), 1 probe 5 days old (should keep)
        old_ts = datetime.now(UTC) - timedelta(days=40)
        recent_ts = datetime.now(UTC) - timedelta(days=5)

        p1 = ProbeResult(machine_id=m.id, ts=old_ts, icmp_ok=True, tcp_ok=True, state=STATE_CONNECTED)
        p2 = ProbeResult(machine_id=m.id, ts=recent_ts, icmp_ok=True, tcp_ok=True, state=STATE_CONNECTED)
        session.add_all([p1, p2])
        session.commit()

        # Prune older than 30 days
        pruned_count = ProbeEngine.prune_old_probes(session, retention_days=30)
        assert pruned_count == 1

        remaining = session.query(ProbeResult).all()
        assert len(remaining) == 1
        assert remaining[0].ts.date() == recent_ts.date()
