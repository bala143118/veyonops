"""Check 06: Veyon Server TCP Port 11100 Local Connectivity."""


from app.backends.base import BaseBackend
from app.core.health.base import BaseCheck, DbSession, HealthResult


class CheckPortListening(BaseCheck):
    id = "CHK-06-PORT-LISTENING"
    description = "Verify TCP port 11100 is actively listening for incoming connections"
    severity = "critical"
    remediation_action = "restart_service"

    def run(self, backend: BaseBackend, session: DbSession | None = None) -> HealthResult:
        success, lat = backend.probe_tcp("127.0.0.1", port=11100, timeout_ms=1000)
        if success:
            return HealthResult(
                status="pass",
                detail=f"TCP 11100 responding locally (latency: {lat}ms).",
            )

        return HealthResult(
            status="fail",
            detail="TCP port 11100 is not accepting connections. VeyonService may be frozen or unstarted.",
            remediation_action=self.remediation_action,
        )
