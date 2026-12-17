"""Action: export_public_key - Export public key only to specified destination."""

from typing import Any

from app.backends.base import BaseBackend


def execute(params: dict[str, Any], backend: BaseBackend) -> dict[str, Any]:
    key_name = params.get("key_name", "teacher")
    dest_path = params.get("dest_path", "")
    return backend.export_public_key(key_name=key_name, dest_path=dest_path)
