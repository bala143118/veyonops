"""Check 02: Administrator Privileges Check."""

import ctypes
import os

from app.backends.base import BaseBackend
from app.core.health.base import BaseCheck, DbSession, HealthResult


class CheckAdminRights(BaseCheck):
    id = "CHK-02-ADMIN-RIGHTS"
    description = "Verify process has elevated administrative credentials"
    severity = "critical"
    remediation_action = None

    def run(self, backend: BaseBackend, session: DbSession | None = None) -> HealthResult:
        if backend.is_simulation:
            return HealthResult(
                status="pass",
                detail="Simulated process running under BUILTIN\\Administrators.",
            )

        is_admin = False
        try:
            is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            is_admin = getattr(os, "getuid", lambda: -1)() == 0

        if is_admin:
            return HealthResult(
                status="pass",
                detail="Elevated administrative credentials verified.",
            )

        return HealthResult(
            status="fail",
            detail="Process is running without Administrator privileges. Elevated session required for provisioning and remediation.",
        )
