"""Action: push_to_slave - Push public key to slave host via WinRM and enforce invariant."""

from typing import Any

from app.backends.base import BaseBackend


def execute(params: dict[str, Any], backend: BaseBackend) -> dict[str, Any]:
    target_host = params.get("target_host", "")
    public_key_path = params.get("public_key_path", "")
    pem_content = ""
    if public_key_path:
        try:
            with open(public_key_path, encoding="utf-8") as f:
                pem_content = f.read()
        except OSError:
            pem_content = public_key_path
    credentials = params.get("credentials")
    return backend.push_to_host(host=target_host, public_key_pem=pem_content, credentials=credentials)
