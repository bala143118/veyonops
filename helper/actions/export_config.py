"""Action: export_config - Export Veyon JSON configuration to specified file."""

from typing import Any

from app.backends.base import BaseBackend


def execute(params: dict[str, Any], backend: BaseBackend) -> dict[str, Any]:
    dest_path = params.get("dest_path", "")
    return backend.export_config(dest_path=dest_path)
