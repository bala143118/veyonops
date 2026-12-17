"""Action: restart_service - Restart Veyon Windows Service safely."""

from typing import Any

from app.backends.base import BaseBackend


def execute(params: dict[str, Any], backend: BaseBackend) -> dict[str, Any]:
    service_name = params.get("service_name", "VeyonService")
    return backend.restart_service(service_name=service_name)
