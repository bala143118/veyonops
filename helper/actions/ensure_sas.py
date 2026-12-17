"""Action: ensure_sas - Ensure Windows Software SAS Generation registry policy."""

from typing import Any

from app.backends.base import BaseBackend


def execute(params: dict[str, Any], backend: BaseBackend) -> dict[str, Any]:
    value = int(params.get("value", 1))
    return backend.ensure_sas_policy(value=value)
