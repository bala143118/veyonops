"""
VEYON OPS - Privileged Helper Protocol
Defines request and response schemas, typed action parameters, and the action whitelist.
Enforces Rule 2 (No shell=True) and Rule 3 (Input validation).
"""

import uuid
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

# Exact 12 whitelisted actions permitted by Section 5 & 6
WHITELISTED_ACTIONS = frozenset([
    "ensure_service",
    "restart_service",
    "ensure_firewall",
    "ensure_sas",
    "create_keys",
    "export_public_key",
    "import_public_key",
    "purge_private_keys",
    "rotate_keys",
    "push_to_slave",
    "export_config",
    "restore_config",
])


class EnsureServiceParams(BaseModel):
    service_name: str = Field(default="VeyonService", min_length=1, max_length=64)
    startup_type: Literal["auto", "automatic", "manual", "disabled"] = "auto"


class RestartServiceParams(BaseModel):
    service_name: str = Field(default="VeyonService", min_length=1, max_length=64)


class EnsureFirewallParams(BaseModel):
    rule_name: str = Field(default="Veyon-Server-11100", min_length=1, max_length=128)
    port: int = Field(default=11100, ge=1, le=65535)
    subnet: str = Field(min_length=7, max_length=45)
    protocol: Literal["TCP", "UDP"] = "TCP"


class EnsureSASParams(BaseModel):
    value: Literal[0, 1, 2, 3] = 1


class CreateKeysParams(BaseModel):
    key_name: str = Field(default="teacher", min_length=1, max_length=32)

    @field_validator("key_name")
    @classmethod
    def validate_key_name(cls, v: str) -> str:
        v = v.strip()
        if not v.isalpha():
            raise ValueError("Key name must contain only letters (a-z, A-Z)")
        return v


class ExportPublicKeyParams(BaseModel):
    key_name: str = Field(default="teacher", min_length=1, max_length=32)
    dest_path: str = Field(min_length=1, max_length=512)


class ImportPublicKeyParams(BaseModel):
    key_name: str = Field(default="teacher", min_length=1, max_length=32)
    src_path: str = Field(min_length=1, max_length=512)


class PurgePrivateKeysParams(BaseModel):
    key_name: str | None = Field(default=None, max_length=32)


class RotateKeysParams(BaseModel):
    key_name: str = Field(default="teacher", min_length=1, max_length=32)

    @field_validator("key_name")
    @classmethod
    def validate_key_name(cls, v: str) -> str:
        v = v.strip()
        if not v.isalpha():
            raise ValueError("Key name must contain only letters (a-z, A-Z)")
        return v


class PushToSlaveParams(BaseModel):
    target_host: str = Field(min_length=1, max_length=255)
    public_key_path: str = Field(min_length=1, max_length=512)
    role: Literal["Slave"] = "Slave"


class ExportConfigParams(BaseModel):
    dest_path: str = Field(min_length=1, max_length=512)


class RestoreConfigParams(BaseModel):
    src_path: str = Field(min_length=1, max_length=512)


ACTION_PARAM_SCHEMAS: dict[str, type[BaseModel]] = {
    "ensure_service": EnsureServiceParams,
    "restart_service": RestartServiceParams,
    "ensure_firewall": EnsureFirewallParams,
    "ensure_sas": EnsureSASParams,
    "create_keys": CreateKeysParams,
    "export_public_key": ExportPublicKeyParams,
    "import_public_key": ImportPublicKeyParams,
    "purge_private_keys": PurgePrivateKeysParams,
    "rotate_keys": RotateKeysParams,
    "push_to_slave": PushToSlaveParams,
    "export_config": ExportConfigParams,
    "restore_config": RestoreConfigParams,
}


class HelperRequest(BaseModel):
    """Client request sent over named pipe / IPC to the privileged helper."""
    token: str = Field(min_length=16, max_length=128)
    action: str = Field(min_length=1, max_length=64)
    params: dict[str, Any] = Field(default_factory=dict)
    request_id: str = Field(default_factory=lambda: str(uuid.uuid4()))

    @field_validator("action")
    @classmethod
    def validate_action(cls, v: str) -> str:
        v = v.strip()
        if v not in WHITELISTED_ACTIONS:
            raise ValueError(f"Action '{v}' is not in approved helper whitelist")
        return v


class HelperResponse(BaseModel):
    """Response returned from the privileged helper."""
    success: bool
    action: str
    result: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
    request_id: str
