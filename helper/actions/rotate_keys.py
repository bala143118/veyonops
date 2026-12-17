"""Action: rotate_keys - Create new keypair and record updated fingerprints."""

from typing import Any

from app.backends.base import BaseBackend


def execute(params: dict[str, Any], backend: BaseBackend) -> dict[str, Any]:
    key_name = params.get("key_name", "teacher")
    res = backend.create_keypair(key_name=key_name)
    return {"success": res.get("success", False), "action": "rotate_keys", "key_name": key_name, "details": res}
