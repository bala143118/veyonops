"""
VEYON OPS - Website Control Pydantic Validation Schemas.
Enforces strict RFC 3986 URI validation, command-injection prevention,
and whitelist validation for website policies and browser telemetry.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

from pydantic import BaseModel, Field, field_validator

ALLOWED_SCHEMES = {"http", "https"}
DISALLOWED_SCHEMES = {"file", "javascript", "data", "vbscript", "about"}
FORBIDDEN_CHARACTERS = re.compile(r"[\x00-\x1f\x7f\r\n;`$|&><\"']")


def validate_http_url(url: str) -> str:
    """Validate that the URL is a safe, well-formed HTTP/HTTPS URL."""
    clean = url.strip()
    if not clean:
        raise ValueError("URL cannot be empty.")

    if FORBIDDEN_CHARACTERS.search(clean):
        raise ValueError("URL contains forbidden control characters or command separators.")

    try:
        parsed = urlparse(clean)
    except Exception as exc:
        raise ValueError(f"Malformed URL: {exc}") from exc

    if not parsed.scheme or parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise ValueError("URL must begin with http:// or https://")

    if not parsed.netloc:
        raise ValueError("URL must include a valid host / domain name.")

    # Prevent loopback manipulation of internal ports via Website Control
    host = parsed.hostname or ""
    if host.lower() in ("127.0.0.1", "localhost", "::1"):
        if parsed.port and parsed.port in (5000, 11100, 11105):
            raise ValueError("Targeting internal management ports on localhost is prohibited.")

    return clean


class OpenWebsiteSchema(BaseModel):
    """Payload for opening a website on a student PC."""

    url: str = Field(..., max_length=2048, description="Target HTTP/HTTPS URL to open.")

    @field_validator("url")
    @classmethod
    def check_url(cls, v: str) -> str:
        return validate_http_url(v)


class WebsitePolicySchema(BaseModel):
    """Payload for applying website control policy to a computer."""

    mode: str = Field(..., description="Interaction mode: 'monitor' or 'strict_lock'.")
    target_url: str = Field(..., max_length=2048, description="Primary allowed or active URL.")
    allowed_domains: list[str] = Field(default_factory=list, description="List of allowed domain names.")

    @field_validator("mode")
    @classmethod
    def check_mode(cls, v: str) -> str:
        clean = v.strip().lower()
        if clean not in ("monitor", "strict_lock"):
            raise ValueError("Mode must be either 'monitor' or 'strict_lock'.")
        return clean

    @field_validator("target_url")
    @classmethod
    def check_target_url(cls, v: str) -> str:
        return validate_http_url(v)

    @field_validator("allowed_domains")
    @classmethod
    def check_allowed_domains(cls, v: list[str]) -> list[str]:
        cleaned: list[str] = []
        for d in v:
            clean = d.strip().lower()
            if not clean:
                continue
            if FORBIDDEN_CHARACTERS.search(clean):
                raise ValueError("Domain contains invalid characters.")
            # Remove protocol prefix if user pasted full URL
            if clean.startswith("http://"):
                clean = clean[7:]
            elif clean.startswith("https://"):
                clean = clean[8:]
            clean = clean.split("/")[0].split(":")[0]
            if clean and clean not in cleaned:
                cleaned.append(clean)
        return cleaned


class WebsiteTelemetrySchema(BaseModel):
    """Telemetry event reported from student browser agent or extension."""

    url: str = Field(..., max_length=2048, description="Active tab URL.")
    title: str | None = Field(default=None, max_length=512, description="Active tab title.")
    browser: str | None = Field(default=None, max_length=64, description="Browser name (e.g. Edge, Chrome).")
    event_type: str = Field(default="NAVIGATE", description="NAVIGATE or BLOCKED_VIOLATION.")

    @field_validator("url")
    @classmethod
    def check_url(cls, v: str) -> str:
        return v.strip()[:2048]

    @field_validator("event_type")
    @classmethod
    def check_event_type(cls, v: str) -> str:
        clean = v.strip().upper()
        if clean not in ("NAVIGATE", "BLOCKED_VIOLATION", "POLICY_APPLIED"):
            return "NAVIGATE"
        return clean
