"""
VEYON OPS - Fake Backend (Deterministic Simulation Adapter)
Used for tests and SIMULATION MODE.
Strictly isolated from real host operations; displays SIMULATION MODE in UI.
"""

import hashlib
import time
from typing import Any

from .base import BaseBackend


class FakeBackend(BaseBackend):
    """In-memory deterministic test double simulating Windows Veyon environment."""

    def __init__(self) -> None:
        self._is_simulation = True
        self.services: dict[str, dict[str, Any]] = {
            "VeyonService": {
                "name": "VeyonService",
                "status": "running",
                "exists": True,
                "startup_type": "automatic",
            }
        }
        self.firewall_rules: dict[str, dict[str, Any]] = {
            "Veyon-Server-11100": {
                "name": "Veyon-Server-11100",
                "port": 11100,
                "protocol": "TCP",
                "subnet": "192.168.1.0/24",
                "action": "allow",
                "enabled": True,
            }
        }
        self.sas_policy: int = 1
        # key_name -> { 'public': fingerprint, 'private': fingerprint }
        self.keys: dict[str, dict[str, str]] = {
            "teacher": {
                "public": hashlib.sha256(b"FAKE_PUBLIC_KEY_TEACHER").hexdigest(),
                "private": hashlib.sha256(b"FAKE_PRIVATE_KEY_TEACHER").hexdigest(),
            }
        }
        # Simulated host states: host -> { 'icmp': bool, 'tcp': bool, 'latency': float, 'keys': list }
        self.simulated_hosts: dict[str, dict[str, Any]] = {
            "127.0.0.1": {"icmp": True, "tcp": True, "latency": 1.2, "has_private_key": False},
            "localhost": {"icmp": True, "tcp": True, "latency": 1.0, "has_private_key": False},
        }
        self.configs: dict[str, str] = {
            "current": '{"Authentication/Method": 1, "Network/VeyonServerPort": 11100}'
        }
        self.push_history: list[dict[str, Any]] = []

    @property
    def is_simulation(self) -> bool:
        return True

    def set_host_state(
        self,
        host: str,
        icmp: bool = True,
        tcp: bool = True,
        latency: float = 2.5,
        has_private_key: bool = False,
    ) -> None:
        """Helper for test scenarios to control simulated host reachability."""
        self.simulated_hosts[host] = {
            "icmp": icmp,
            "tcp": tcp,
            "latency": latency,
            "has_private_key": has_private_key,
        }

    def get_service_status(self, service_name: str = "VeyonService") -> dict[str, Any]:
        svc = self.services.get(
            service_name,
            {"name": service_name, "status": "not_installed", "exists": False, "startup_type": "none"},
        )
        return dict(svc)

    def ensure_service(
        self,
        service_name: str = "VeyonService",
        state: str = "running",
        startup: str = "automatic",
    ) -> dict[str, Any]:
        changed = False
        svc = self.services.get(service_name)
        if not svc:
            svc = {
                "name": service_name,
                "status": state,
                "exists": True,
                "startup_type": startup,
            }
            self.services[service_name] = svc
            changed = True
        else:
            if svc["status"] != state:
                svc["status"] = state
                changed = True
            if svc["startup_type"] != startup:
                svc["startup_type"] = startup
                changed = True
        return {"success": True, "changed": changed, "service": dict(svc)}

    def restart_service(self, service_name: str = "VeyonService") -> dict[str, Any]:
        if service_name not in self.services:
            return {"success": False, "error": f"Service {service_name} not found"}
        self.services[service_name]["status"] = "running"
        return {"success": True, "service": dict(self.services[service_name])}

    def ensure_firewall_rule(
        self,
        rule_name: str = "Veyon-Server-11100",
        port: int = 11100,
        protocol: str = "TCP",
        subnet: str = "127.0.0.1/32",
        action: str = "allow",
    ) -> dict[str, Any]:
        if subnet.lower() in ("any", "*", "0.0.0.0/0", "internet"):
            raise ValueError("Firewall rule must be scoped to a subnet, never 'Any'.")
        rule = self.firewall_rules.get(rule_name)
        changed = False
        if not rule:
            rule = {
                "name": rule_name,
                "port": port,
                "protocol": protocol,
                "subnet": subnet,
                "action": action,
                "enabled": True,
            }
            self.firewall_rules[rule_name] = rule
            changed = True
        else:
            if rule["subnet"] != subnet or rule["port"] != port:
                rule["subnet"] = subnet
                rule["port"] = port
                changed = True
        return {"success": True, "changed": changed, "rule": dict(rule)}

    def ensure_sas_policy(self, value: int = 1) -> dict[str, Any]:
        changed = self.sas_policy != value
        self.sas_policy = value
        return {"success": True, "changed": changed, "sas_policy": self.sas_policy}

    def create_keypair(self, key_name: str) -> dict[str, Any]:
        if not key_name.isalpha():
            raise ValueError("Key name must only contain letters")
        pub_fp = hashlib.sha256(f"FAKE_PUB_{key_name}_{time.time()}".encode()).hexdigest()
        priv_fp = hashlib.sha256(f"FAKE_PRIV_{key_name}_{time.time()}".encode()).hexdigest()
        self.keys[key_name] = {"public": pub_fp, "private": priv_fp}
        return {"success": True, "key_name": key_name, "public_fingerprint": pub_fp}

    def export_public_key(self, key_name: str, dest_path: str) -> dict[str, Any]:
        if key_name not in self.keys or "public" not in self.keys[key_name]:
            raise ValueError(f"Public key '{key_name}' does not exist")
        # In fake mode, write dummy public PEM if dest_path provided
        if dest_path:
            with open(dest_path, "w", encoding="utf-8") as f:
                f.write(
                    f"-----BEGIN PUBLIC KEY-----\n"
                    f"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA{key_name.upper()}FAKEPUBKEYDATA\n"
                    f"-----END PUBLIC KEY-----\n"
                )
        return {
            "success": True,
            "key_name": key_name,
            "dest_path": dest_path,
            "fingerprint": self.keys[key_name]["public"],
        }

    def import_public_key(self, key_name: str, src_path: str) -> dict[str, Any]:
        fp = hashlib.sha256(f"IMPORTED_PUB_{key_name}_{src_path}".encode()).hexdigest()
        if key_name not in self.keys:
            self.keys[key_name] = {}
        self.keys[key_name]["public"] = fp
        return {"success": True, "key_name": key_name, "fingerprint": fp}

    def list_keys(self) -> list[dict[str, Any]]:
        results = []
        for name, key_types in self.keys.items():
            for ktype, fp in key_types.items():
                results.append(
                    {
                        "name": name,
                        "type": ktype,
                        "fingerprint": fp,
                        "access_group": "BUILTIN\\Administrators",
                    }
                )
        return results

    def find_private_keys(self, scan_path: str | None = None) -> list[dict[str, Any]]:
        found = []
        for name, key_types in self.keys.items():
            if "private" in key_types:
                found.append(
                    {
                        "name": name,
                        "type": "private",
                        "fingerprint": key_types["private"],
                        "location": f"simulated:\\keys\\private\\{name}",
                    }
                )
        return found

    def purge_private_keys(self, key_name: str | None = None) -> dict[str, Any]:
        purged = []
        if key_name:
            if key_name in self.keys and "private" in self.keys[key_name]:
                del self.keys[key_name]["private"]
                purged.append(key_name)
        else:
            for name in list(self.keys.keys()):
                if "private" in self.keys[name]:
                    del self.keys[name]["private"]
                    purged.append(name)
        return {"success": True, "purged_keys": purged}

    def probe_icmp(self, host: str, timeout_ms: int = 1000) -> tuple[bool, float]:
        host_info = self.simulated_hosts.get(host)
        if host_info:
            return (bool(host_info["icmp"]), float(host_info.get("latency", 1.5)))
        return (False, 0.0)

    def probe_tcp(self, host: str, port: int = 11100, timeout_ms: int = 1000) -> tuple[bool, float]:
        host_info = self.simulated_hosts.get(host)
        if host_info and port == 11100:
            return (bool(host_info["tcp"]), float(host_info.get("latency", 1.8)))
        return (False, 0.0)

    def push_to_host(
        self,
        host: str,
        public_key_pem: str,
        credentials: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        # Strictly verify no private key is present in push payload
        if "PRIVATE KEY" in public_key_pem:
            raise SecurityError("CRITICAL VIOLATION: Refusing to push private key material!")
        self.push_history.append({"host": host, "timestamp": time.time()})
        return {
            "success": True,
            "host": host,
            "slave_ensured": True,
            "invariant_verified": True,
            "private_keys_found": 0,
        }

    def export_config(self, dest_path: str) -> dict[str, Any]:
        return {"success": True, "dest_path": dest_path, "payload": self.configs.get("current", "{}")}

    def restore_config(self, src_path: str) -> dict[str, Any]:
        return {"success": True, "src_path": src_path}

    def launch_remote_view(self, host: str, mode: str = "view") -> dict[str, Any]:
        return {
            "success": True,
            "host": host,
            "mode": mode,
            "message": f"Simulated Remote View ({mode}) launched for {host}",
        }


class SecurityError(Exception):
    """Raised when a security invariant or authorization check is breached."""
