"""
VEYON OPS - Pydantic v2 Validation Schemas
Enforces Rule 3: Validate all input (RFC 1123 hostnames, IPv4/IPv6, MAC, group, role).
Rejects command injection and illegal characters with validation errors.
"""

import ipaddress
import re
from typing import Any

from pydantic import BaseModel, Field, field_validator

# RFC 1123 compliant hostname regex (labels 1-63 chars, alphanumeric with hyphens, not starting/ending with hyphen)
RFC_1123_HOSTNAME_REGEX = re.compile(
    r"^([a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])"
    r"(\.([a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9\-]{0,61}[a-zA-Z0-9]))*$"
)

# MAC address pattern (XX:XX:XX:XX:XX:XX or XX-XX-XX-XX-XX-XX)
MAC_REGEX = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")

# Injection characters blacklist for general text fields
COMMAND_INJECTION_PATTERN = re.compile(r"[;&|`$<>\r\n]")


class LoginSchema(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=6, max_length=128)

    @field_validator("username")
    @classmethod
    def validate_username(cls, v: str) -> str:
        v = v.strip()
        if COMMAND_INJECTION_PATTERN.search(v):
            raise ValueError("Username contains forbidden characters")
        if not re.match(r"^[a-zA-Z0-9_\-\.]+$", v):
            raise ValueError("Username must be alphanumeric or contain _ - .")
        return v


class MachineCreateSchema(BaseModel):
    hostname: str = Field(min_length=1, max_length=253)
    mac: str = Field(min_length=17, max_length=17)
    last_ip: str = Field(min_length=2, max_length=45)
    role: str = Field(default="Slave")
    group_id: int | None = None
    veyon_version: str | None = None

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, v: str) -> str:
        v = v.strip()
        if COMMAND_INJECTION_PATTERN.search(v):
            raise ValueError("Hostname contains illegal command injection characters")
        if len(v) > 253 or not RFC_1123_HOSTNAME_REGEX.match(v):
            raise ValueError("Hostname is not compliant with RFC 1123")
        return v

    @field_validator("mac")
    @classmethod
    def validate_mac(cls, v: str) -> str:
        v = v.strip().upper()
        if not MAC_REGEX.match(v):
            raise ValueError("Invalid MAC address format (expected XX:XX:XX:XX:XX:XX)")
        # Normalize to colon delimiter
        return v.replace("-", ":")

    @field_validator("last_ip")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        v = v.strip()
        if COMMAND_INJECTION_PATTERN.search(v):
            raise ValueError("IP address contains illegal characters")
        try:
            ip = ipaddress.ip_address(v)
            return str(ip)
        except ValueError:
            raise ValueError("Invalid IPv4 or IPv6 address") from None

    @field_validator("role")
    @classmethod
    def validate_role(cls, v: str) -> str:
        v = v.strip().capitalize()
        if v not in ("Master", "Slave"):
            raise ValueError("Role must be 'Master' or 'Slave'")
        return v


class MachineUpdateSchema(BaseModel):
    hostname: str | None = None
    last_ip: str | None = None
    group_id: int | None = None
    role: str | None = None

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v = v.strip()
        if COMMAND_INJECTION_PATTERN.search(v):
            raise ValueError("Hostname contains illegal command injection characters")
        if not RFC_1123_HOSTNAME_REGEX.match(v):
            raise ValueError("Hostname is not compliant with RFC 1123")
        return v

    @field_validator("last_ip")
    @classmethod
    def validate_ip(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v = v.strip()
        try:
            return str(ipaddress.ip_address(v))
        except ValueError:
            raise ValueError("Invalid IPv4 or IPv6 address") from None

    @field_validator("role")
    @classmethod
    def validate_role(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v = v.strip().capitalize()
        if v not in ("Master", "Slave"):
            raise ValueError("Role must be 'Master' or 'Slave'")
        return v


class GroupCreateSchema(BaseModel):
    name: str = Field(min_length=1, max_length=128)

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        v = v.strip()
        if COMMAND_INJECTION_PATTERN.search(v):
            raise ValueError("Group name contains illegal characters")
        if not re.match(r"^[a-zA-Z0-9\s\-_]+$", v):
            raise ValueError("Group name must be alphanumeric with spaces, dashes, or underscores")
        return v


class RemediateSchema(BaseModel):
    action: str = Field(min_length=1, max_length=64)
    params: dict[str, Any] | None = None

    @field_validator("action")
    @classmethod
    def validate_action(cls, v: str) -> str:
        v = v.strip()
        allowed_actions = {
            "ensure_service",
            "restart_service",
            "ensure_firewall",
            "ensure_sas",
            "purge_private_keys",
        }
        if v not in allowed_actions:
            raise ValueError(f"Action '{v}' is not in approved remediation whitelist")
        return v


class KeyRotateSchema(BaseModel):
    key_name: str = Field(default="teacher", min_length=1, max_length=32)

    @field_validator("key_name")
    @classmethod
    def validate_key_name(cls, v: str) -> str:
        v = v.strip()
        if not v.isalpha():
            raise ValueError("Key name must contain only letters (a-z, A-Z)")
        return v


def format_validation_errors(err: Any) -> list[dict[str, Any]]:
    """Convert Pydantic ValidationError to a strictly JSON-serializable list."""
    formatted = []
    if hasattr(err, "errors"):
        for e in err.errors():
            formatted.append({
                "type": e.get("type"),
                "loc": [str(x) for x in e.get("loc", ())],
                "msg": e.get("msg"),
                "input": str(e.get("input")) if e.get("input") is not None else None,
            })
    return formatted
