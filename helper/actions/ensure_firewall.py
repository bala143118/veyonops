"""Action: ensure_firewall - Configure Windows Firewall rule scoped strictly to a subnet."""

from typing import Any

from app.backends.base import BaseBackend


def execute(params: dict[str, Any], backend: BaseBackend) -> dict[str, Any]:
    rule_name = params.get("rule_name", "Veyon-Server-11100")
    port = params.get("port", 11100)
    subnet = params.get("subnet", "192.168.1.0/24")
    protocol = params.get("protocol", "TCP")
    return backend.ensure_firewall_rule(rule_name=rule_name, port=port, subnet=subnet, protocol=protocol)
