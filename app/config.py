"""
VEYON OPS - Application Configuration
Security-hardened settings for local privileged/unprivileged split.
"""

import os
import secrets


class Config:
    """Base application configuration."""

    # Security: Invariant flags and simulation control
    SIMULATION_MODE: bool = os.environ.get("VEYON_SIMULATION", "0") in ("1", "true", "True")

    # Anti-DNS Rebinding Host Whitelist (Section 5)
    ALLOWED_HOSTS: list[str] = [
        "127.0.0.1",
        "localhost",
        "::1",
        "127.0.0.1:5000",
        "localhost:5000",
        "[::1]:5000",
    ]

    # Secret key for CSRF and signed sessions
    SECRET_KEY: str = os.environ.get("SECRET_KEY", secrets.token_hex(32))

    # Session cookie security (Section 7)
    SESSION_COOKIE_HTTPONLY: bool = True
    SESSION_COOKIE_SAMESITE: str = "Strict"
    SESSION_COOKIE_SECURE: bool = os.environ.get("FORCE_HTTPS", "0") in ("1", "true")

    # Database: SQLite in WAL mode
    BASE_DIR: str = os.path.abspath(os.path.dirname(os.path.dirname(__file__)))
    SQLALCHEMY_DATABASE_URI: str = os.environ.get(
        "DATABASE_URL", f"sqlite:///{os.path.join(BASE_DIR, 'veyon_ops.db')}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS: bool = False

    # Privileged Helper Pipe and Token
    HELPER_PIPE_NAME: str = r"\\.\pipe\veyon_ops_helper"
    HELPER_TOKEN_FILE: str = os.path.join(BASE_DIR, "helper_token.txt")
    HELPER_TIMEOUT_SEC: float = 10.0

    # Fleet defaults
    DEFAULT_SUBNET: str = os.environ.get("DEFAULT_SUBNET", "192.168.1.0/24")
    DEFAULT_PROBE_INTERVAL_SEC: int = int(os.environ.get("PROBE_INTERVAL", "60"))
    SUPPORTED_VEYON_VERSIONS: list[str] = ["4.7", "4.8", "4.9"]

    # Lockout policies (Section 7)
    MAX_FAILED_LOGINS: int = 5
    LOCKOUT_DURATION_MINUTES: int = 15

    # Rate Limiting
    RATELIMIT_DEFAULT: str = "120 per minute"
    RATELIMIT_STORAGE_URI: str = "memory://"

    # Dynamic Browser-Based Remote Desktop Feature Flag (Condition 1: Default to False)
    FEATURE_BROWSER_REMOTE_DESKTOP: bool = (
        os.environ.get("FEATURE_BROWSER_REMOTE_DESKTOP", "false").lower() in ("true", "1")
    )
    SLAVE_AGENT_PORT: int = int(os.environ.get("SLAVE_AGENT_PORT", "11105"))
    REMOTE_DESKTOP_TOKEN_EXPIRY_SEC: int = int(os.environ.get("REMOTE_DESKTOP_TOKEN_EXPIRY_SEC", "300"))

    # Dynamic Website Control Feature Flag (Mandatory Condition 1: Default to False)
    FEATURE_WEBSITE_CONTROL: bool = (
        os.environ.get("FEATURE_WEBSITE_CONTROL", "false").lower() in ("true", "1")
    )


class TestConfig(Config):
    """Configuration used for automated testing."""
    TESTING: bool = True
    SIMULATION_MODE: bool = True
    SQLALCHEMY_DATABASE_URI: str = "sqlite:///:memory:"
    WTF_CSRF_ENABLED: bool = True  # We want CSRF active in tests to verify protection
    RATELIMIT_ENABLED: bool = False  # Avoid IP rate throttling masking business logic in tests
    SECRET_KEY: str = "test-secret-key-32-chars-long-12345"
    FEATURE_BROWSER_REMOTE_DESKTOP: bool = True
    FEATURE_WEBSITE_CONTROL: bool = True
