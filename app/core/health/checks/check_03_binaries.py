"""Check 03: Veyon Binaries and Executable Integrity."""

import os
import shutil

from app.backends.base import BaseBackend
from app.core.health.base import BaseCheck, DbSession, HealthResult


class CheckBinaries(BaseCheck):
    id = "CHK-03-BINARIES"
    description = "Verify Veyon executable binaries exist in standard installation paths"
    severity = "critical"
    remediation_action = None

    def run(self, backend: BaseBackend, session: DbSession | None = None) -> HealthResult:
        if backend.is_simulation:
            return HealthResult(
                status="pass",
                detail="Simulated Veyon binaries present at C:\\Program Files\\Veyon\\veyon-cli.exe.",
            )

        cli_paths = [
            r"C:\Program Files\Veyon\veyon-cli.exe",
            r"C:\Program Files (x86)\Veyon\veyon-cli.exe",
        ]
        which_path = shutil.which("veyon-cli")
        if which_path:
            cli_paths.insert(0, which_path)

        found_path = next((p for p in cli_paths if os.path.isfile(p)), None)

        if found_path:
            return HealthResult(
                status="pass",
                detail=f"Veyon CLI located at: {found_path}",
            )

        return HealthResult(
            status="fail",
            detail="Veyon CLI executable not found in Program Files or system PATH.",
        )
