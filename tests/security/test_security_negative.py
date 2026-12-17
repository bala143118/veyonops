"""
Security Negative Test Suite
Verifies resistance against injection, CSRF bypass, DNS rebinding, privilege escalation, and brute-force.
"""

import pytest
from flask import Flask
from flask.testing import FlaskClient

from app import create_app
from app.auth.passwords import hash_password
from app.config import TestConfig
from app.models import Base, User, db


@pytest.fixture
def app() -> Flask:
    test_app = create_app(TestConfig)
    with test_app.app_context():
        Base.metadata.create_all(bind=db.engine)
        # Create test users: admin and teacher
        admin_user = User(username="admin", pw_hash=hash_password("AdminPass123!"), role="admin")
        teacher_user = User(username="teacher", pw_hash=hash_password("TeacherPass123!"), role="teacher")
        db.session.add_all([admin_user, teacher_user])
        db.session.commit()
    return test_app


@pytest.fixture
def client(app: Flask) -> FlaskClient:
    return app.test_client()


def get_authenticated_session(client: FlaskClient, app: Flask, username: str = "admin") -> tuple[dict[str, str], str]:
    """Helper to log in and obtain session cookies and CSRF token."""
    csrf_resp = client.get("/api/auth/csrf")
    assert csrf_resp.status_code == 200
    csrf_token = csrf_resp.get_json()["csrf_token"]

    pw = "AdminPass123!" if username == "admin" else "TeacherPass123!"
    resp = client.post(
        "/api/auth/login",
        json={"username": username, "password": pw},
        headers={"X-CSRFToken": csrf_token},
    )
    assert resp.status_code == 200
    fresh_csrf = resp.get_json().get("csrf_token") or csrf_token

    headers = {"X-CSRFToken": fresh_csrf}
    return headers, fresh_csrf


def test_command_injection_rejected_with_400(client: FlaskClient, app: Flask) -> None:
    headers, _ = get_authenticated_session(client, app, "admin")

    injections = [
        "; calc.exe",
        "$(whoami)",
        "`id`",
        "&& dir",
        "host\nmalicious",
        "host | calc",
    ]

    for inj in injections:
        resp = client.post(
            "/api/fleet",
            json={"hostname": inj, "mac": "00:11:22:33:44:55", "last_ip": "10.0.0.1"},
            headers=headers,
        )
        assert resp.status_code == 400
        assert "Validation failed" in resp.get_json()["error"]


def test_csrf_missing_rejected_with_403(client: FlaskClient) -> None:
    # State changing POST without CSRF token
    resp = client.post("/api/auth/login", json={"username": "admin", "password": "any"})
    assert resp.status_code == 403
    assert "CSRF" in resp.get_json()["error"]


def test_anti_dns_rebinding_bad_host_header_rejected(client: FlaskClient) -> None:
    # Evil host header
    resp = client.get("/api/auth/csrf", headers={"Host": "evil.attacker.com"})
    assert resp.status_code == 400

    # Legitimate localhost header succeeds
    resp_ok = client.get("/api/auth/csrf", headers={"Host": "127.0.0.1:5000"})
    assert resp_ok.status_code == 200


def test_unauthenticated_api_access_returns_401(client: FlaskClient) -> None:
    endpoints = [
        "/api/fleet",
        "/api/health",
        "/api/keys",
        "/api/audit",
        "/api/snapshots",
        "/api/readiness",
    ]
    for ep in endpoints:
        resp = client.get(ep)
        assert resp.status_code == 401
        assert resp.get_json()["code"] == 401


def test_teacher_role_forbidden_on_admin_endpoints(client: FlaskClient, app: Flask) -> None:
    headers, _ = get_authenticated_session(client, app, "teacher")

    # 1. Create machine (admin only)
    resp1 = client.post(
        "/api/fleet",
        json={"hostname": "st-01", "mac": "00:11:22:33:44:01", "last_ip": "10.0.0.10"},
        headers=headers,
    )
    assert resp1.status_code == 403

    # 2. Key rotate (admin only)
    resp2 = client.post("/api/keys/rotate", json={"key_name": "teacher"}, headers=headers)
    assert resp2.status_code == 403

    # 3. Create snapshot (admin only)
    resp3 = client.post("/api/snapshots", json={"kind": "manual"}, headers=headers)
    assert resp3.status_code == 403


def test_failed_login_lockout_after_five_attempts(client: FlaskClient, app: Flask) -> None:
    csrf_resp = client.get("/api/auth/csrf")
    assert csrf_resp.status_code == 200
    csrf_tok = csrf_resp.get_json()["csrf_token"]
    headers = {"X-CSRFToken": csrf_tok}

    # Execute 5 incorrect login attempts
    for i in range(5):
        resp = client.post(
            "/api/auth/login",
            json={"username": "admin", "password": f"wrong-pass-{i}"},
            headers=headers,
        )
        assert resp.status_code == 401

    # 6th attempt must be locked out with 403
    resp_locked = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "AdminPass123!"},  # Even right password is locked out
        headers=headers,
    )
    assert resp_locked.status_code == 403
    assert "temporarily locked" in resp_locked.get_json()["error"]
