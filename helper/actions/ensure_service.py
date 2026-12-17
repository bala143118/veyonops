"""Action: ensure_service - Ensure Veyon Windows Service is installed, configured, and running."""

from typing import Any

from app.backends.base import BaseBackend


def execute(params: dict[str, Any], backend: BaseBackend) -> dict[str, Any]:
    service_name = params.get("service_name", "VeyonService")
    startup_type = params.get("startup_type") or params.get("startup", "automatic")
    if startup_type == "auto":
        startup_type = "automatic"
    return backend.ensure_service(service_name=service_name, startup=startup_type)
