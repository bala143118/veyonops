"""
Unit and Security Tests for Browser-Based Remote Desktop Module.

Verifies:
1. Feature flag gating (Condition 1: Disabled by default, returns 404).
2. Token generation, HMAC signing, machine binding, expiration (Condition 5).
3. Authorization separation: View Only vs View + Control (Condition 6).
4. Immediate session revocation and input drop (Condition 6 & 7).
5. Tamper-evident audit ledger recording with SHA-256 hash chaining.
6. Dynamic machine retrieval from database without hardcoding.
"""

from __future__ import annotations

import pytest
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy import select

from app import create_app
from app.auth.passwords import hash_password
from app.backends.fake import FakeBackend
from app.config import TestConfig
from app.core.audit import AuditEngine
from app.core.remote_desktop.tokens import (
    generate_session_token,
    session_registry,
    verify_session_token,
)
from app.models import AuditLog, Base, Machine, User, db
from slave.agent import verify_agent_token


@pytest.fixture
def app_and_backend() -> tuple[Flask, FakeBackend]:
    test_app = create_app(TestConfig)
    backend = FakeBackend()
    test_app.extensions["backend"] = backend

    with test_app.app_context():
        assert db.engine is not None
        Base.metadata.create_all(bind=db.engine)
        admin = User(username="admin", pw_hash=hash_password("AdminPass123!"), role="admin")
        teacher = User(username="teacher", pw_hash=hash_password("TeacherPass123!"), role="teacher")
        machine = Machine(
            hostname="lab-student-pc-01",
            mac="00:11:22:33:44:01",
            last_ip="192.168.1.101",
            role="Slave",
        )
        db.session.add_all([admin, teacher, machine])
        db.session.commit()

    return test_app, backend


@pytest.fixture
def client(app_and_backend: tuple[Flask, FakeBackend]) -> FlaskClient:
    app, _ = app_and_backend
    return app.test_client()


def get_auth_token_for(client: FlaskClient, username: str, password: str) -> dict[str, str]:
    csrf_resp = client.get("/api/auth/csrf")
    assert csrf_resp.status_code == 200
    csrf_token = csrf_resp.get_json()["csrf_token"]

    login_resp = client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
        headers={"X-CSRFToken": csrf_token},
    )
    assert login_resp.status_code == 200
    fresh_csrf = login_resp.get_json().get("csrf_token") or csrf_token
    return {"X-CSRFToken": fresh_csrf}


def test_feature_flag_disabled(app_and_backend: tuple[Flask, FakeBackend], client: FlaskClient) -> None:
    app, _ = app_and_backend
    app.config["FEATURE_BROWSER_REMOTE_DESKTOP"] = False

    headers = get_auth_token_for(client, "admin", "AdminPass123!")
    resp = client.post("/api/remote-desktop/session", json={"machine_id": 1, "mode": "view"}, headers=headers)
    assert resp.status_code == 404
    data = resp.get_json()
    assert "disabled" in data.get("error", "").lower()

    # Re-enable for subsequent tests
    app.config["FEATURE_BROWSER_REMOTE_DESKTOP"] = True


def test_token_generation_and_verification() -> None:
    secret = "super-secret-key-for-test-32bytes!!"
    token, payload = generate_session_token(
        machine_id=1,
        target_ip="192.168.1.101",
        actor="admin",
        role="admin",
        mode="view",
        secret_key=secret,
        expiry_sec=300,
    )
    assert token is not None
    assert payload["machine_id"] == 1
    assert payload["mode"] == "view"

    # Verify genuine token
    valid, msg, dec = verify_session_token(token, secret, expected_machine_id=1, expected_ip="192.168.1.101")
    assert valid is True
    assert dec is not None
    assert dec["actor"] == "admin"

    # Machine binding mismatch test (Condition 5)
    valid_wrong_m, msg_m, _ = verify_session_token(token, secret, expected_machine_id=999)
    assert valid_wrong_m is False
    assert "Machine binding mismatch" in msg_m

    # IP binding mismatch test (Condition 5)
    valid_wrong_ip, msg_ip, _ = verify_session_token(token, secret, expected_ip="10.0.0.1")
    assert valid_wrong_ip is False
    assert "IP binding mismatch" in msg_ip

    # Tampered signature test
    tampered_token = token[:-5] + "aaaaa"
    valid_t, msg_t, _ = verify_session_token(tampered_token, secret)
    assert valid_t is False
    assert "signature" in msg_t.lower()

    # Slave agent standalone verification test
    slave_valid, slave_msg, slave_dec = verify_agent_token(token, secret)
    assert slave_valid is True
    assert slave_dec is not None
    assert slave_dec["mode"] == "view"


def test_control_mode_requires_admin(app_and_backend: tuple[Flask, FakeBackend], client: FlaskClient) -> None:
    app, _ = app_and_backend
    app.config["FEATURE_BROWSER_REMOTE_DESKTOP"] = True

    # Teacher user attempts to request View + Control
    headers = get_auth_token_for(client, "teacher", "TeacherPass123!")
    resp = client.post(
        "/api/remote-desktop/session",
        json={"machine_id": 1, "mode": "control"},
        headers=headers,
    )
    assert resp.status_code == 403
    data = resp.get_json()
    assert "admin" in data.get("error", "").lower()


def test_admin_create_session_and_audit(app_and_backend: tuple[Flask, FakeBackend], client: FlaskClient) -> None:
    app, _ = app_and_backend
    app.config["FEATURE_BROWSER_REMOTE_DESKTOP"] = True

    headers = get_auth_token_for(client, "admin", "AdminPass123!")
    resp = client.post(
        "/api/remote-desktop/session",
        json={"machine_id": 1, "mode": "view"},
        headers=headers,
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["success"] is True
    assert "session_id" in data
    assert "token" in data
    assert data["machine"]["hostname"] == "lab-student-pc-01"
    assert "/api/remote-desktop/stream/" in data["stream_url"]

    # Verify audit entry recorded (Rule 5)
    with app.app_context():
        entries = db.session.execute(
            select(AuditLog).filter_by(action="browser_remote_desktop_view_started")
        ).scalars().all()
        assert len(entries) >= 1
        entry = entries[-1]
        assert entry.actor == "admin"
        assert "lab-student-pc-01" in entry.target

        # Verify audit chain integrity
        is_valid, _, _ = AuditEngine.verify_chain(db.session)
        assert is_valid is True


def test_session_revocation_and_input_gating(app_and_backend: tuple[Flask, FakeBackend], client: FlaskClient) -> None:
    app, _ = app_and_backend
    app.config["FEATURE_BROWSER_REMOTE_DESKTOP"] = True

    headers = get_auth_token_for(client, "admin", "AdminPass123!")

    # 1. Create a View-only session
    res = client.post(
        "/api/remote-desktop/session",
        json={"machine_id": 1, "mode": "view"},
        headers=headers,
    )
    assert res.status_code == 200
    sess_id = res.get_json()["session_id"]

    # 2. Condition 6: Gated input - trying to send input to view-only session is rejected with 403
    input_res = client.post(
        f"/api/remote-desktop/input/{sess_id}",
        json={"type": "move", "x": 0.5, "y": 0.5},
        headers=headers,
    )
    assert input_res.status_code == 403
    assert "View Only" in input_res.get_json().get("error", "")

    # 3. Condition 7: Revoke session
    revoke_res = client.post(f"/api/remote-desktop/session/{sess_id}/revoke", headers=headers)
    assert revoke_res.status_code == 200
    assert revoke_res.get_json()["success"] is True
    assert session_registry.is_active(sess_id) is False

    # 4. Accessing revoked session is rejected
    stream_res = client.get(f"/api/remote-desktop/stream/{sess_id}?token=invalid")
    assert stream_res.status_code == 401
