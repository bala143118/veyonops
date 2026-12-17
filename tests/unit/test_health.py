"""
Unit tests for Health Check System & Registry (Section 6.3).
Verifies auto-discovery of all 10 checks, execution, and failure reporting.
"""

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.backends.fake import FakeBackend
from app.core.audit import AuditEngine
from app.core.health.registry import HealthRegistry
from app.models import Base


def test_health_registry_discovers_all_ten_checks() -> None:
    registry = HealthRegistry()
    assert len(registry.checks) >= 10

    check_ids = [c.id for c in registry.checks]
    expected_ids = [
        "CHK-01-OS-ARCH",
        "CHK-02-ADMIN-RIGHTS",
        "CHK-03-BINARIES",
        "CHK-04-CLI-COMMANDS",
        "CHK-05-SERVICE-STATUS",
        "CHK-06-PORT-LISTENING",
        "CHK-07-FIREWALL-SCOPED",
        "CHK-08-KEYPAIR-ISOLATION",
        "CHK-09-SAS-POLICY",
        "CHK-10-DB-AUDIT-INTEGRITY",
    ]
    for eid in expected_ids:
        assert eid in check_ids


def test_health_run_all_success_on_healthy_fake_backend() -> None:
    db_engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(bind=db_engine)

    backend = FakeBackend()
    registry = HealthRegistry()

    with Session(db_engine) as session:
        # Create initial audit log so chain check has genesis
        AuditEngine.record_event(session, "system", "init", "health")

        report = registry.run_all(backend, session=session)
        assert report["overall_status"] == "pass"
        assert report["failed"] == 0
        assert report["passed"] >= 8


def test_health_detects_service_failure_and_suggests_remediation() -> None:
    backend = FakeBackend()
    backend.ensure_service("VeyonService", state="stopped")

    registry = HealthRegistry()
    # Find check 05
    chk5 = next(c for c in registry.checks if c.id == "CHK-05-SERVICE-STATUS")
    res = chk5.run(backend)

    assert res.status == "fail"
    assert "STOPPED" in res.detail
    assert res.remediation_action == "ensure_service"


def test_health_detects_unscoped_firewall_rule() -> None:
    backend = FakeBackend()
    # Manually configure unscoped rule in fake backend
    backend.firewall_rules["Veyon-Server-11100"]["subnet"] = "Any"

    registry = HealthRegistry()
    chk7 = next(c for c in registry.checks if c.id == "CHK-07-FIREWALL-SCOPED")
    res = chk7.run(backend)

    assert res.status == "fail"
    assert "SECURITY VIOLATION" in res.detail


def test_health_detects_tampered_audit_chain() -> None:
    db_engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(bind=db_engine)

    backend = FakeBackend()
    registry = HealthRegistry()
    chk10 = next(c for c in registry.checks if c.id == "CHK-10-DB-AUDIT-INTEGRITY")

    with Session(db_engine) as session:
        # Create an event then tamper with it
        entry = AuditEngine.record_event(session, "admin", "login", "auth")
        entry.actor = "malicious_actor"
        session.commit()

        res = chk10.run(backend, session=session)
        assert res.status == "fail"
        assert "AUDIT CHAIN INTEGRITY BREACH" in res.detail
