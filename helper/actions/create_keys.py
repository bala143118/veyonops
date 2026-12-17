"""Action: create_keys - Generate new Veyon authentication keypair."""

from typing import Any

from app.backends.base import BaseBackend


def execute(params: dict[str, Any], backend: BaseBackend) -> dict[str, Any]:
    key_name = params.get("key_name", "teacher")
    return backend.create_keypair(key_name=key_name)
