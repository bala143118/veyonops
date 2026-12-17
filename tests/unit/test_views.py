"""
Unit tests for Web UI Dashboard Views (Phase 6).
Verifies:
1. Unauthenticated redirects to /login.
2. Login form submission and session establishment.
3. Persistent SIMULATION MODE banner presence when FakeBackend is active.
4. Rendering of Fleet, Machine Detail, Health, Keys, Audit, Snapshots, Readiness, and Settings.
5. Invariant statement visibility and author attribution ("Balamurugan S").
"""

import pytest
from flask import Flask
from flask.testing import FlaskClient

from app import create_app
from app.auth.passwords import hash_password
from app.backends.fake import FakeBackend
from app.config import TestConfig
from app.models import Base, Machine, User, db


@pytest.fixture
def app_and_backend() -> tuple[Flask, FakeBackend]:
    test_app = create_app(TestConfig)
    backend = FakeBackend()
    test_app.extensions["backend"] = backend

    with test_app.app_context():
        Base.metadata.create_all(bind=db.engine)
        admin = User(username="admin", pw_hash=hash_password("AdminPass123!"), role="admin")
        machine = Machine(hostname="lab-pc-01", mac="00:11:22:33:44:01", last_ip="192.168.1.101", role="Slave")
        db.session.add_all([admin, machine])
        db.session.commit()

    return test_app, backend


@pytest.fixture
def client(app_and_backend: tuple[Flask, FakeBackend]) -> FlaskClient:
    app, _ = app_and_backend
    return app.test_client()


def login_ui(client: FlaskClient) -> str:
    # 1. Fetch login page to get CSRF token
    resp = client.get("/login")
    assert resp.status_code == 200

    # 2. Extract CSRF token from HTML or /api/auth/csrf
    csrf_resp = client.get("/api/auth/csrf")
    csrf_token = csrf_resp.get_json()["csrf_token"]

    login_post = client.post(
        "/login",
        data={"username": "admin", "password": "AdminPass123!", "csrf_token": csrf_token},
        follow_redirects=True,
    )
    assert login_post.status_code == 200
    return csrf_token


def test_unauthenticated_redirects_to_login(client: FlaskClient) -> None:
    resp = client.get("/fleet", follow_redirects=False)
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]


def test_login_and_persistent_simulation_banner(client: FlaskClient) -> None:
    _csrf = login_ui(client)
    fleet_resp = client.get("/fleet")
    assert fleet_resp.status_code == 200
    html = fleet_resp.get_data(as_text=True)

    # Verify SIMULATION MODE banner (Rule 1)
    assert "SIMULATION MODE ACTIVE" in html
    # Verify machine is listed
    assert "lab-pc-01" in html
    assert "192.168.1.101" in html


def test_views_render_successfully(client: FlaskClient, app_and_backend: tuple[Flask, FakeBackend]) -> None:
    app, _ = app_and_backend
    login_ui(client)

    with app.app_context():
        m = db.session.query(Machine).first()
        assert m is not None
        m_id = m.id

    # 1. Machine detail
    r_detail = client.get(f"/machine/{m_id}")
    assert r_detail.status_code == 200
    assert "lab-pc-01" in r_detail.get_data(as_text=True)

    # 2. Health checks
    r_health = client.get("/health")
    assert r_health.status_code == 200
    assert "SYSTEM_HEALTH_INSPECTION_REGISTRY" in r_health.get_data(as_text=True)

    # 3. Keys & Invariant
    r_keys = client.get("/keys")
    assert r_keys.status_code == 200
    html_keys = r_keys.get_data(as_text=True)
    assert "CORE_SECURITY_INVARIANT" in html_keys
    assert "teacher" in html_keys

    # 4. Audit ledger
    r_audit = client.get("/audit")
    assert r_audit.status_code == 200
    assert "CRYPTOGRAPHIC_AUDIT_LEDGER" in r_audit.get_data(as_text=True)

    # 5. Snapshots
    r_snaps = client.get("/snapshots")
    assert r_snaps.status_code == 200
    assert "SYSTEM_SNAPSHOTS_&_ROLLBACK" in r_snaps.get_data(as_text=True)

    # 6. Readiness report
    r_ready = client.get("/readiness")
    assert r_ready.status_code == 200
    assert "PCs READY" in r_ready.get_data(as_text=True)

    # 7. Settings & Author Attribution
    r_settings = client.get("/settings")
    assert r_settings.status_code == 200
    html_settings = r_settings.get_data(as_text=True)
    assert "Balamurugan S" in html_settings


def test_logout_redirects_to_login(client: FlaskClient) -> None:
    csrf_token = login_ui(client)
    resp = client.post("/logout", data={"csrf_token": csrf_token}, follow_redirects=False)
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]
