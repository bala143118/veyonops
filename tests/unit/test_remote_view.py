"""
Unit tests for Dynamic Veyon Remote View Service & API Endpoint.

Verifies:
1. Unauthenticated requests are rejected (401).
2. Non-admin (teacher) requests are rejected (403 Forbidden).
3. Non-existent machine IDs safely return 404 Not Found.
4. Admin launches remote view successfully on valid machine (200 OK).
5. Tamper-evident audit trail entry is created on launch.
6. Malicious / invalid host strings are blocked (no command injection).
7. FakeBackend simulates launch without errors.
"""

import pytest
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy import select

from app import create_app
from app.auth.passwords import hash_password
from app.backends.fake import FakeBackend
from app.config import TestConfig
from app.core.audit import AuditEngine
from app.core.remote_view import RemoteViewService
from app.models import AuditLog, Base, Machine, User, db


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
            hostname="student-lab-01",
            mac="00:11:22:33:44:55",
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


def test_remote_view_unauthenticated(client: FlaskClient) -> None:
    csrf_resp = client.get("/api/auth/csrf")
    csrf_token = csrf_resp.get_json()["csrf_token"]

    resp = client.post("/api/fleet/1/remote-view", headers={"X-CSRFToken": csrf_token})
    assert resp.status_code == 401


def test_remote_view_forbidden_for_teacher(client: FlaskClient) -> None:
    headers = get_auth_token_for(client, "teacher", "TeacherPass123!")

    resp = client.post("/api/fleet/1/remote-view", headers=headers)
    assert resp.status_code == 403
    data = resp.get_json()
    assert "Forbidden" in data.get("error", "")
    assert data.get("code") == 403


def test_remote_view_not_found(client: FlaskClient) -> None:
    headers = get_auth_token_for(client, "admin", "AdminPass123!")

    resp = client.post("/api/fleet/9999/remote-view", headers=headers)
    assert resp.status_code == 404
    data = resp.get_json()
    assert "Machine not found" in data.get("error", "")


def test_remote_view_success_admin(app_and_backend: tuple[Flask, FakeBackend], client: FlaskClient) -> None:
    app, backend = app_and_backend
    headers = get_auth_token_for(client, "admin", "AdminPass123!")

    resp = client.post("/api/fleet/1/remote-view", headers=headers)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["success"] is True
    assert "192.168.1.101" in data["message"]

    # Verify audit entry recorded
    with app.app_context():
        entries = db.session.execute(
            select(AuditLog).filter_by(action="remote_view_launched")
        ).scalars().all()
        assert len(entries) >= 1
        entry = entries[-1]
        assert entry.actor == "admin"
        assert "192.168.1.101" in entry.target
        assert '"machine_id":1' in entry.params_json or '"machine_id": 1' in entry.params_json

        # Verify audit chain integrity
        is_valid, msg, count = AuditEngine.verify_chain(db.session)
        assert is_valid is True


def test_remote_view_command_injection_rejected(app_and_backend: tuple[Flask, FakeBackend]) -> None:
    app, backend = app_and_backend
    with app.app_context():
        # Test directly against RemoteViewService with invalid host
        bad_machine = Machine(
            hostname="evil-host",
            mac="00:11:22:33:44:99",
            last_ip="192.168.1.1; calc.exe",
            role="Slave",
        )
        db.session.add(bad_machine)
        db.session.commit()
        bad_id = bad_machine.id

        service = RemoteViewService(backend=backend)
        res = service.launch_for_machine(bad_id, "admin")
        assert res["success"] is False
        assert res["code"] == 400
        assert "forbidden command injection characters" in res["error"]
