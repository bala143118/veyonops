"""Check 01: Operating System and Architecture Compatibility."""

import platform

from app.backends.base import BaseBackend
from app.core.health.base import BaseCheck, DbSession, HealthResult


class CheckOSArch(BaseCheck):
    id = "CHK-01-OS-ARCH"
    description = "Verify operating system and 64-bit architecture compatibility"
    severity = "critical"
    remediation_action = None

    def run(self, backend: BaseBackend, session: DbSession | None = None) -> HealthResult:
        if backend.is_simulation:
            return HealthResult(
                status="pass",
                detail="Simulated Windows 11 Enterprise (x64) environment.",
            )

        os_name = platform.system()
        arch = platform.machine().lower()

        if os_name != "Windows":
            return HealthResult(
                status="warn",
                detail=f"Running on non-Windows OS: {os_name} ({arch}). Windows 10/11 x64 is the target runtime.",
            )

        if "64" not in arch and "arm64" not in arch:
            return HealthResult(
                status="fail",
                detail=f"Unsupported 32-bit architecture detected: {arch}. 64-bit OS required.",
            )

        release = platform.release()
        return HealthResult(
            status="pass",
            detail=f"Compatible OS verified: Microsoft Windows {release} ({arch}).",
        )
