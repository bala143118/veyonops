"""Check 04: Supported CLI Commands Verification."""

import subprocess  # nosec B404

from app.backends.base import BaseBackend
from app.core.health.base import BaseCheck, DbSession, HealthResult


class CheckCliCommands(BaseCheck):
    id = "CHK-04-CLI-COMMANDS"
    description = "Verify required veyon-cli submodules are operational"
    severity = "critical"
    remediation_action = None

    def run(self, backend: BaseBackend, session: DbSession | None = None) -> HealthResult:
        if backend.is_simulation:
            return HealthResult(
                status="pass",
                detail="Simulated CLI commands verified: authkeys, service, config.",
            )

        cli_path = getattr(backend, "cli_path", r"C:\Program Files\Veyon\veyon-cli.exe")
        try:
            res = subprocess.run(  # nosec B603
                [cli_path, "help"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
            out = res.stdout.lower()
            required = ["authkeys", "service", "config"]
            missing = [m for m in required if m not in out]

            if not missing:
                return HealthResult(
                    status="pass",
                    detail="All essential CLI modules operational: authkeys, service, config.",
                )

            return HealthResult(
                status="fail",
                detail=f"Missing CLI submodules: {', '.join(missing)}.",
            )
        except Exception as err:
            return HealthResult(
                status="fail",
                detail=f"Failed querying veyon-cli help: {err}",
            )
