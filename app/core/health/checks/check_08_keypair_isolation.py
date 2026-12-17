"""Check 08: Key Pair Isolation & Core Security Invariant."""

import os

from app.backends.base import BaseBackend
from app.core.health.base import BaseCheck, DbSession, HealthResult


class CheckKeypairIsolation(BaseCheck):
    id = "CHK-08-KEYPAIR-ISOLATION"
    description = "Verify Core Security Invariant: Private key exists on Master only; Slaves hold public key only"
    severity = "critical"
    remediation_action = "purge_private_keys"

    def run(self, backend: BaseBackend, session: DbSession | None = None) -> HealthResult:
        # Determine local role from environment or default to Master for dashboard host
        local_role = os.environ.get("VEYON_NODE_ROLE", "Master")
        private_keys = backend.find_private_keys()
        all_keys = backend.list_keys()
        public_keys = [k for k in all_keys if k.get("type") == "public"]

        if local_role == "Slave":
            if private_keys:
                key_names = [k.get("name", "unknown") for k in private_keys]
                return HealthResult(
                    status="fail",
                    detail=f"CRITICAL SECURITY INVARIANT BREACH: Private key found on Slave node! Keys: {', '.join(key_names)}. Must be purged immediately.",
                    remediation_action=self.remediation_action,
                )
            if not public_keys:
                return HealthResult(
                    status="warn",
                    detail="Slave node has no public keys imported. Cannot be controlled by Master.",
                    remediation_action="import_public_key",
                )
            return HealthResult(
                status="pass",
                detail=f"Security Invariant verified on Slave: {len(public_keys)} public key(s), 0 private keys.",
            )

        # Master Role verification
        if not private_keys or not public_keys:
            return HealthResult(
                status="fail",
                detail=f"Master node is missing keypair (Private: {len(private_keys)}, Public: {len(public_keys)}).",
                remediation_action="create_keys",
            )

        return HealthResult(
            status="pass",
            detail=f"Master keypair verified (Private: {len(private_keys)}, Public: {len(public_keys)}).",
        )
