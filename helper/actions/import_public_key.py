"""Action: import_public_key - Import public key from specified path."""

from typing import Any

from app.backends.base import BaseBackend


def execute(params: dict[str, Any], backend: BaseBackend) -> dict[str, Any]:
    key_name = params.get("key_name", "teacher")
    src_path = params.get("src_path", "")
    return backend.import_public_key(key_name=key_name, src_path=src_path)
