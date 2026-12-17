"""
Security Leakage Test Suite
Enforces Rule 4 and the Core Security Invariant:
"Never log, return, store in DB, or commit key material. Store only fingerprints and metadata.
Add a .gitignore entry and a test that scans the repo and API responses for BEGIN ... PRIVATE KEY patterns."
"""

import re
from pathlib import Path

import pytest
from flask import Flask
from flask.testing import FlaskClient

from app import create_app
from app.auth.passwords import hash_password
from app.config import TestConfig
from app.models import AuditLog, Base, Machine, Snapshot, User, db

PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN\s+([A-Z0-9_\-\s]+)?PRIVATE\s+KEY-----",
    re.IGNORECASE,
)


@pytest.fixture
def app() -> Flask:
    test_app = create_app(TestConfig)
    with test_app.app_context():
        Base.metadata.create_all(bind=db.engine)
        admin_user = User(username="admin", pw_hash=hash_password("AdminPass123!"), role="admin")
        db.session.add(admin_user)
        db.session.commit()
    return test_app


@pytest.fixture
def client(app: Flask) -> FlaskClient:
    return app.test_client()


def get_authenticated_session(client: FlaskClient, app: Flask) -> tuple[dict[str, str], str]:
    csrf_resp = client.get("/api/auth/csrf")
    assert csrf_resp.status_code == 200
    csrf_token = csrf_resp.get_json()["csrf_token"]

    resp = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "AdminPass123!"},
        headers={"X-CSRFToken": csrf_token},
    )
    assert resp.status_code == 200
    fresh_csrf = resp.get_json().get("csrf_token") or csrf_token
    return {"X-CSRFToken": fresh_csrf}, fresh_csrf


def test_no_private_keys_committed_in_repo() -> None:
    """Scan all repo files to ensure no private key material is committed."""
    repo_root = Path(__file__).resolve().parent.parent.parent
    ignored_dirs = {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "upstream",
        "legacy_draft",
        "tests",  # Test files intentionally verify negative rejection of key patterns
    }

    scanned_files = 0
    violations: list[str] = []

    # First: Ensure no actual private key file extensions exist anywhere in repo
    forbidden_exts = {".key", ".pem", ".pfx", ".p12", ".pkcs8"}
    for path in repo_root.rglob("*"):
        if path.is_file():
            if any(part in {".git", ".venv", "venv", "upstream", "legacy_draft"} for part in path.parts):
                continue
            if path.suffix.lower() in forbidden_exts:
                violations.append(f"Forbidden key file found: {path}")

    # Second: Content scan across source, scripts, docs, and configurations
    for path in repo_root.rglob("*"):
        if path.is_file():
            if any(part in ignored_dirs for part in path.parts):
                continue
            if path.suffix.lower() in {".png", ".jpg", ".ico", ".woff", ".woff2", ".ttf", ".db", ".sqlite"}:
                continue

            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
                scanned_files += 1
                match = PRIVATE_KEY_PATTERN.search(content)
                if match:
                    violations.append(f"{path}: {match.group(0)}")
            except Exception as e:
                pytest.fail(f"Could not read file {path}: {e}")

    assert scanned_files > 15, f"Expected to scan at least 15 source files, only scanned {scanned_files}"
    assert len(violations) == 0, f"Private key material detected: {violations}"


def test_api_endpoints_do_not_leak_private_keys(client: FlaskClient, app: Flask) -> None:
    """Interrogate all API endpoints and verify that responses never contain private keys."""
    headers, _ = get_authenticated_session(client, app)

    # 1. Test key listing
    resp_keys = client.get("/api/keys", headers=headers)
    assert resp_keys.status_code == 200
    assert not PRIVATE_KEY_PATTERN.search(resp_keys.get_data(as_text=True))

    # 2. Test public key export
    resp_export = client.get("/api/keys/public?name=teacher", headers=headers)
    assert resp_export.status_code == 200
    export_text = resp_export.get_data(as_text=True)
    assert not PRIVATE_KEY_PATTERN.search(export_text)
    assert "PUBLIC KEY" in export_text

    # 3. Test key rotation
    resp_rotate = client.post("/api/keys/rotate", json={"key_name": "teacher"}, headers=headers)
    assert resp_rotate.status_code == 200
    assert not PRIVATE_KEY_PATTERN.search(resp_rotate.get_data(as_text=True))

    # 4. Test snapshots list and create
    resp_snap = client.post("/api/snapshots", json={"kind": "manual"}, headers=headers)
    assert resp_snap.status_code in (200, 201)
    assert not PRIVATE_KEY_PATTERN.search(resp_snap.get_data(as_text=True))

    resp_snaps = client.get("/api/snapshots", headers=headers)
    assert resp_snaps.status_code == 200
    assert not PRIVATE_KEY_PATTERN.search(resp_snaps.get_data(as_text=True))

    # 5. Test audit entries
    resp_audit = client.get("/api/audit", headers=headers)
    assert resp_audit.status_code == 200
    assert not PRIVATE_KEY_PATTERN.search(resp_audit.get_data(as_text=True))


def test_database_contains_no_private_keys(app: Flask) -> None:
    """Verify that SQLite tables have zero stored private keys."""
    with app.app_context():
        # Check audit log payloads
        audits = db.session.query(AuditLog).all()
        for a in audits:
            if a.params_json:
                assert not PRIVATE_KEY_PATTERN.search(str(a.params_json))

        # Check snapshots payloads
        snapshots = db.session.query(Snapshot).all()
        for s in snapshots:
            if s.payload_json:
                assert not PRIVATE_KEY_PATTERN.search(str(s.payload_json))

        # Check machines metadata
        machines = db.session.query(Machine).all()
        for m in machines:
            assert not PRIVATE_KEY_PATTERN.search(m.hostname)
