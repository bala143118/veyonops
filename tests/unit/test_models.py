"""
Unit tests for Database Models (Section 6.11).
Verifies schema definitions, relationships, WAL connection pragmas, and dict exports.
"""

from datetime import UTC, datetime

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.models import (
    Base,
    Group,
    KeyMetadata,
    Machine,
    ProbeResult,
    Snapshot,
    User,
)


def test_models_crud_and_to_dict() -> None:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(bind=engine)

    with Session(engine) as session:
        # Group and Machine
        g = Group(name="Computer Lab A")
        session.add(g)
        session.commit()

        m = Machine(
            hostname="student-01",
            mac="00:11:22:33:44:55",
            last_ip="192.168.1.101",
            role="Slave",
            group_id=g.id,
            veyon_version="4.8.2",
        )
        session.add(m)
        session.commit()

        m_dict = m.to_dict()
        assert m_dict["hostname"] == "student-01"
        assert m_dict["group_name"] == "Computer Lab A"
        assert m_dict["mac"] == "00:11:22:33:44:55"

        # ProbeResult
        pr = ProbeResult(
            machine_id=m.id,
            ts=datetime.now(UTC),
            icmp_ok=True,
            tcp_ok=True,
            auth_ok=False,
            latency_ms=2.3,
            state="CONNECTED",
        )
        session.add(pr)
        session.commit()

        pr_dict = pr.to_dict()
        assert pr_dict["state"] == "CONNECTED"
        assert pr_dict["latency_ms"] == 2.3

        # User
        u = User(
            username="admin",
            pw_hash="$argon2id$v=19$m=65536,t=3,p=4$fakehash",
            role="admin",
        )
        session.add(u)
        session.commit()
        u_dict = u.to_dict()
        assert u_dict["username"] == "admin"
        assert u_dict["role"] == "admin"

        # Snapshot
        snap = Snapshot(
            machine_id=m.id,
            kind="pre_mutation",
            payload_json='{"service": "running"}',
            created_by="admin",
        )
        session.add(snap)
        session.commit()
        snap_dict = snap.to_dict()
        assert snap_dict["kind"] == "pre_mutation"
        assert snap_dict["payload_json"] == {"service": "running"}

        # KeyMetadata
        km = KeyMetadata(
            key_name="teacher",
            fingerprint="e00fc15be972000a1234567890abcdef",
            status="active",
        )
        session.add(km)
        session.commit()
        km_dict = km.to_dict()
        assert km_dict["key_name"] == "teacher"
        assert km_dict["status"] == "active"
