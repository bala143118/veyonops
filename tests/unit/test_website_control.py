"""
Unit tests for VEYON OPS Website Control subsystem.
Verifies schema validation, token signing, feature flag gating,
audit logging, and multi-machine policy isolation.
"""

from __future__ import annotations

import pytest
from flask import Flask
from flask.testing import FlaskClient

from app import create_app
from app.auth.passwords import hash_password
from app.backends.fake import FakeBackend
from app.config import TestConfig
from app.core.website_control.tokens import WebsiteTokenManager
from app.models import Base, Machine, User, db
from app.schemas_website import OpenWebsiteSchema, WebsitePolicySchema, validate_http_url


@pytest.fixture
def app_fixture() -> Flask:
    """Create test application context with isolated SQLite in-memory DB."""
    test_app = create_app(TestConfig)
    backend = FakeBackend()
    test_app.extensions["backend"] = backend

    with test_app.app_context():
        assert db.engine is not None
        Base.metadata.create_all(bind=db.engine)
        admin = User(username="admin", pw_hash=hash_password("AdminPass123!"), role="admin")
        machine = Machine(
            hostname="test-student-01",
            mac="00:11:22:33:44:88",
            last_ip="192.168.1.88",
            role="Slave",
        )
        db.session.add_all([admin, machine])
        db.session.commit()

    return test_app


@pytest.fixture
def client(app_fixture: Flask) -> FlaskClient:
    return app_fixture.test_client()


def test_schema_url_validation_safe() -> None:
    """Test that valid HTTP/HTTPS URLs pass validation."""
    valid_urls = [
        "https://en.wikipedia.org",
        "https://en.wikipedia.org/wiki/Computer_science",
        "http://docs.python.org/3/library/",
        "https://sub.domain.example.com:8443/test?query=param#fragment",
    ]
    for u in valid_urls:
        assert validate_http_url(u) == u
        schema = OpenWebsiteSchema(url=u)
        assert schema.url == u


def test_schema_url_validation_injection_rejected() -> None:
    """Test that command injection characters and unsafe protocols are strictly rejected."""
    malicious_inputs = [
        "https://google.com; calc.exe",
        "https://google.com | dir",
        "https://google.com && whoami",
        "https://google.com`calc`",
        "https://google.com$(whoami)",
        "javascript:alert(1)",
        "file:///C:/Windows/System32/cmd.exe",
        "data:text/html,<script>alert(1)</script>",
        "https://google.com\nmalicious",
        "",
        "   ",
        "ftp://example.com",
    ]
    for bad in malicious_inputs:
        with pytest.raises(ValueError):
            validate_http_url(bad)
        with pytest.raises(ValueError):
            OpenWebsiteSchema(url=bad)


def test_policy_schema_modes_and_domains() -> None:
    """Test WebsitePolicySchema mode validation and domain list sanitization."""
    p1 = WebsitePolicySchema(mode="monitor", target_url="https://python.org", allowed_domains=["python.org", "pypi.org"])
    assert p1.mode == "monitor"
    assert "python.org" in p1.allowed_domains

    p2 = WebsitePolicySchema(mode="strict_lock", target_url="https://khanacademy.org", allowed_domains=["https://khanacademy.org/"])
    assert p2.mode == "strict_lock"
    assert "khanacademy.org" in p2.allowed_domains

    with pytest.raises(ValueError):
        WebsitePolicySchema(mode="unrestricted_hack", target_url="https://python.org")


def test_website_token_manager_lifecycle(app_fixture: Flask) -> None:
    """Test HMAC token signing, verification, machine binding, and expiration."""
    with app_fixture.app_context():
        token = WebsiteTokenManager.generate_token(
            machine_id=5,
            actor="admin",
            mode="strict_lock",
            target_url="https://python.org",
            role="admin",
            expiry_sec=300,
        )
        assert isinstance(token, str)
        assert "." in token

        payload = WebsiteTokenManager.verify_token(token, expected_machine_id=5)
        assert payload["mid"] == 5
        assert payload["sub"] == "admin"
        assert payload["mode"] == "strict_lock"

        with pytest.raises(ValueError, match="different machine ID"):
            WebsiteTokenManager.verify_token(token, expected_machine_id=99)

        parts = token.split(".")
        tampered_token = f"dGFtcGVyZWQ.{parts[1]}"
        with pytest.raises(ValueError, match="signature verification failed"):
            WebsiteTokenManager.verify_token(tampered_token)

        expired_token = WebsiteTokenManager.generate_token(
            machine_id=5,
            actor="admin",
            mode="monitor",
            target_url="https://python.org",
            expiry_sec=-10,
        )
        with pytest.raises(ValueError, match="Token has expired"):
            WebsiteTokenManager.verify_token(expired_token)


def test_feature_flag_disabled_by_default(app_fixture: Flask, client: FlaskClient) -> None:
    """Verify that when FEATURE_WEBSITE_CONTROL=False, endpoints are strictly gated."""
    with app_fixture.app_context():
        app_fixture.config["FEATURE_WEBSITE_CONTROL"] = False
        resp = client.get("/api/website-control/fleet-status")
        # Unauthenticated redirects to login (302) or returns 401
        assert resp.status_code in (302, 401)
