"""
Unit tests for Tamper-Evident Audit Log Engine (Section 6.4).
Verifies SHA256 cryptographic chaining, canonical JSON, and tamper detection.
"""

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.audit import AuditEngine, canonical_json
from app.models import Base


def test_canonical_json_sorting_and_compact() -> None:
    # Keys must be ordered lexicographically and have no extra spaces
    d1 = {"z": 1, "a": 2, "m": [3, 2, 1]}
    res = canonical_json(d1)
    assert res == '{"a":2,"m":[3,2,1],"z":1}'


def test_sensitive_parameters_scrubbing() -> None:
    raw_params = {
        "username": "alice",
        "password": "SuperSecretPassword123!",
        "token": "tok_xyz_998877",
        "nested": {"private_key": "-----BEGIN RSA PRIVATE KEY-----\nMIIE..."},
        "safe_data": 42,
    }
    sanitized = AuditEngine.sanitize_params(raw_params)
    assert sanitized["username"] == "alice"
    assert sanitized["password"] == "[REDACTED]"
    assert sanitized["token"] == "[REDACTED]"
    assert sanitized["nested"]["private_key"] == "[REDACTED]"
    assert sanitized["safe_data"] == 42


def test_audit_chain_creation_and_verification() -> None:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(bind=engine)

    with Session(engine) as session:
        # Initially empty chain
        is_valid, msg, count = AuditEngine.verify_chain(session)
        assert is_valid is True
        assert count == 0

        # Append three audit events
        e1 = AuditEngine.record_event(session, "admin", "login", "auth", {"ip": "127.0.0.1"})
        assert e1.prev_hash == "0" * 64

        e2 = AuditEngine.record_event(session, "admin", "ensure_service", "VeyonService", {"state": "running"})
        assert e2.prev_hash == e1.entry_hash

        e3 = AuditEngine.record_event(session, "admin", "create_keys", "teacher", {"status": "ok"})
        assert e3.prev_hash == e2.entry_hash

        # Verify intact chain
        is_valid, msg, count = AuditEngine.verify_chain(session)
        assert is_valid is True
        assert count == 3
        assert "verified successfully" in msg


def test_audit_chain_tamper_detection_on_row_mutation() -> None:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(bind=engine)

    with Session(engine) as session:
        AuditEngine.record_event(session, "admin", "login", "auth")
        e2 = AuditEngine.record_event(session, "teacher", "probe", "pc-01")
        AuditEngine.record_event(session, "admin", "export_config", "backup.json")

        # Malicious modification: tamper with actor in record 2
        e2.actor = "hacker"
        session.commit()

        # Verification must catch the tamper
        is_valid, err_msg, idx = AuditEngine.verify_chain(session)
        assert is_valid is False
        assert "Tamper detected at record ID" in err_msg


def test_audit_chain_tamper_detection_on_row_deletion() -> None:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(bind=engine)

    with Session(engine) as session:
        AuditEngine.record_event(session, "admin", "action_1", "target_1")
        e2 = AuditEngine.record_event(session, "admin", "action_2", "target_2")
        AuditEngine.record_event(session, "admin", "action_3", "target_3")

        # Malicious deletion: delete record 2 from the middle of the chain
        session.delete(e2)
        session.commit()

        # Verification must detect the broken prev_hash link
        is_valid, err_msg, idx = AuditEngine.verify_chain(session)
        assert is_valid is False
        assert "Chain break at record ID" in err_msg
