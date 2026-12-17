"""Check 05: Veyon Windows Service Status and Startup Type."""


from app.backends.base import BaseBackend
from app.core.health.base import BaseCheck, DbSession, HealthResult


class CheckServiceStatus(BaseCheck):
    id = "CHK-05-SERVICE-STATUS"
    description = "Verify VeyonService is running and configured for Automatic startup"
    severity = "critical"
    remediation_action = "ensure_service"

    def run(self, backend: BaseBackend, session: DbSession | None = None) -> HealthResult:
        status = backend.get_service_status("VeyonService")
        if not status.get("exists", False):
            return HealthResult(
                status="fail",
                detail="VeyonService is not installed on this system.",
                remediation_action=self.remediation_action,
            )

        svc_status = status.get("status", "unknown").lower()
        startup = status.get("startup_type", "unknown").lower()

        if svc_status == "running" and startup in ("automatic", "auto"):
            return HealthResult(
                status="pass",
                detail="VeyonService is running with Automatic startup.",
            )

        if svc_status != "running":
            return HealthResult(
                status="fail",
                detail=f"VeyonService is currently {svc_status.upper()} (expected: RUNNING).",
                remediation_action=self.remediation_action,
            )

        return HealthResult(
            status="warn",
            detail=f"VeyonService is running but configured as {startup.upper()} (expected: AUTOMATIC).",
            remediation_action=self.remediation_action,
        )
