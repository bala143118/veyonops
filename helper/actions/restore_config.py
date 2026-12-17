"""Action: restore_config - Restore Veyon JSON configuration from specified file."""

from typing import Any

from app.backends.base import BaseBackend


def execute(params: dict[str, Any], backend: BaseBackend) -> dict[str, Any]:
    src_path = params.get("src_path", "")
    return backend.restore_config(src_path=src_path)
