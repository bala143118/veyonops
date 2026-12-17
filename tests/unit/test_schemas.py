"""
Unit tests for Pydantic v2 schemas and validators with Hypothesis property testing.
Verifies Rule 3 (Input validation) and rejects all command injection attempts.
"""

from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from app.schemas import (
    KeyRotateSchema,
    LoginSchema,
    MachineCreateSchema,
    RemediateSchema,
)


@given(st.from_regex(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,10}[a-zA-Z0-9])?$", fullmatch=True))
def test_valid_rfc_hostnames(hostname: str) -> None:
    schema = MachineCreateSchema(
        hostname=hostname,
        mac="00:11:22:33:44:55",
        last_ip="192.168.1.100",
        role="Slave",
    )
    assert schema.hostname == hostname


@pytest.mark.parametrize("bad_hostname", [
    "; calc.exe",
    "host$(whoami)",
    "host`id`",
    "host && dir",
    "host\nmalicious",
    "-badstart",
    "badend-",
    "space host",
    "host|calc",
])
def test_command_injection_hostnames_rejected(bad_hostname: str) -> None:
    with pytest.raises(ValidationError):
        MachineCreateSchema(
            hostname=bad_hostname,
            mac="00:11:22:33:44:55",
            last_ip="192.168.1.100",
        )


@given(st.ip_addresses())
def test_valid_ip_addresses(ip_obj: Any) -> None:
    schema = MachineCreateSchema(
        hostname="test-host",
        mac="00:11:22:33:44:55",
        last_ip=str(ip_obj),
        role="Slave",
    )
    assert schema.last_ip == str(ip_obj)


@pytest.mark.parametrize("bad_ip", [
    "999.999.999.999",
    "192.168.1.1; calc.exe",
    "127.0.0.1 && dir",
    "not-an-ip",
    "192.168.1.1/24",
])
def test_invalid_ips_rejected(bad_ip: str) -> None:
    with pytest.raises(ValidationError):
        MachineCreateSchema(
            hostname="valid-host",
            mac="00:11:22:33:44:55",
            last_ip=bad_ip,
        )


@pytest.mark.parametrize("valid_mac,expected", [
    ("00:11:22:33:44:55", "00:11:22:33:44:55"),
    ("AA-BB-CC-DD-EE-FF", "AA:BB:CC:DD:EE:FF"),
    ("00-11-22-33-44-55", "00:11:22:33:44:55"),
])
def test_valid_mac_addresses(valid_mac: str, expected: str) -> None:
    schema = MachineCreateSchema(
        hostname="test-host",
        mac=valid_mac,
        last_ip="10.0.0.1",
        role="Slave",
    )
    assert schema.mac == expected


@pytest.mark.parametrize("bad_mac", [
    "00:11:22:33:44",
    "00:11:22:33:44:55:66",
    "00:11:22:33:44:GG",
    "00:11:22;calc.exe",
])
def test_invalid_macs_rejected(bad_mac: str) -> None:
    with pytest.raises(ValidationError):
        MachineCreateSchema(
            hostname="test-host",
            mac=bad_mac,
            last_ip="10.0.0.1",
        )


@pytest.mark.parametrize("injection", [
    "admin; calc.exe",
    "user$(whoami)",
    "user`id`",
    "user\nadmin",
])
def test_login_username_injection_rejected(injection: str) -> None:
    with pytest.raises(ValidationError):
        LoginSchema(username=injection, password="password123")


@pytest.mark.parametrize("bad_action", [
    "format c:",
    "rmdir /s /q",
    "calc.exe",
    "delete_all",
    "arbitrary_command",
])
def test_remediate_schema_action_whitelist_enforced(bad_action: str) -> None:
    with pytest.raises(ValidationError):
        RemediateSchema(action=bad_action)


def test_key_rotate_name_validation() -> None:
    with pytest.raises(ValidationError):
        KeyRotateSchema(key_name="teacher123")

    with pytest.raises(ValidationError):
        KeyRotateSchema(key_name="key;calc")

    valid = KeyRotateSchema(key_name="exam")
    assert valid.key_name == "exam"
