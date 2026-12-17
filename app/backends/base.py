"""
VEYON OPS - Base Backend Adapter Interface
Defines the abstract interface for all platform and environment interactions.
"""

from abc import ABC, abstractmethod
from typing import Any


class BaseBackend(ABC):
    """Abstract base backend interface for Veyon operations."""

    @property
    @abstractmethod
    def is_simulation(self) -> bool:
        """Indicates whether this backend is running in simulation mode."""
        ...

    @abstractmethod
    def get_service_status(self, service_name: str = "VeyonService") -> dict[str, Any]:
        """Query status of the given Windows service.
        Returns: {name: str, status: 'running'|'stopped'|'not_installed', exists: bool, startup_type: str}
        """
        ...

    @abstractmethod
    def ensure_service(
        self,
        service_name: str = "VeyonService",
        state: str = "running",
        startup: str = "automatic",
    ) -> dict[str, Any]:
        """Ensure the service is in the specified state and startup configuration."""
        ...

    @abstractmethod
    def restart_service(self, service_name: str = "VeyonService") -> dict[str, Any]:
        """Restart the specified service."""
        ...

    @abstractmethod
    def ensure_firewall_rule(
        self,
        rule_name: str = "Veyon-Server-11100",
        port: int = 11100,
        protocol: str = "TCP",
        subnet: str = "127.0.0.1/32",
        action: str = "allow",
    ) -> dict[str, Any]:
        """Ensure inbound firewall rule is present and scoped to the subnet (never 'Any')."""
        ...

    @abstractmethod
    def ensure_sas_policy(self, value: int = 1) -> dict[str, Any]:
        """Ensure SoftwareSASGeneration registry value is set under
        HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System.
        1 = Services, 2 = Ease of Access, 3 = Services and Ease of Access.
        """
        ...

    @abstractmethod
    def create_keypair(self, key_name: str) -> dict[str, Any]:
        """Create new asymmetric authentication key pair for Veyon."""
        ...

    @abstractmethod
    def export_public_key(self, key_name: str, dest_path: str) -> dict[str, Any]:
        """Export public key to dest_path."""
        ...

    @abstractmethod
    def import_public_key(self, key_name: str, src_path: str) -> dict[str, Any]:
        """Import public key from src_path."""
        ...

    @abstractmethod
    def list_keys(self) -> list[dict[str, Any]]:
        """List metadata and fingerprints of all keys in Veyon key directory.
        Never returns private key material.
        """
        ...

    @abstractmethod
    def find_private_keys(self, scan_path: str | None = None) -> list[dict[str, Any]]:
        """Scan system key directories for any private keys (for invariant verification).
        Returns list of metadata descriptions, never private key material.
        """
        ...

    @abstractmethod
    def purge_private_keys(self, key_name: str | None = None) -> dict[str, Any]:
        """Delete private keys (essential for slave nodes to maintain invariant)."""
        ...

    @abstractmethod
    def probe_icmp(self, host: str, timeout_ms: int = 1000) -> tuple[bool, float]:
        """Send ICMP ping without shell=True. Returns (success, latency_ms)."""
        ...

    @abstractmethod
    def probe_tcp(self, host: str, port: int = 11100, timeout_ms: int = 1000) -> tuple[bool, float]:
        """Probe TCP port connectivity. Returns (success, latency_ms)."""
        ...

    @abstractmethod
    def push_to_host(
        self,
        host: str,
        public_key_pem: str,
        credentials: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Push public key and run slave provisioning via WinRM / remoting."""
        ...

    @abstractmethod
    def export_config(self, dest_path: str) -> dict[str, Any]:
        """Export system Veyon configuration to file."""
        ...

    @abstractmethod
    def restore_config(self, src_path: str) -> dict[str, Any]:
        """Restore system Veyon configuration from file."""
        ...

    @abstractmethod
    def launch_remote_view(self, host: str, mode: str = "view") -> dict[str, Any]:
        """Launch dynamic Veyon remote view/control session against target host."""
        ...
