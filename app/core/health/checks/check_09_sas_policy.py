"""Check 09: Windows Software SAS Generation Policy."""


from app.backends.base import BaseBackend
from app.core.health.base import BaseCheck, DbSession, HealthResult

try:
    import winreg
except ImportError:
    winreg = None  # type: ignore[assignment]


class CheckSASPolicy(BaseCheck):
    id = "CHK-09-SAS-POLICY"
    description = "Verify SoftwareSASGeneration policy is enabled for Veyon remote unlock simulation"
    severity = "warning"
    remediation_action = "ensure_sas"

    def run(self, backend: BaseBackend, session: DbSession | None = None) -> HealthResult:
        if backend.is_simulation:
            val = getattr(backend, "sas_policy", 1)
            if val in (1, 3):
                return HealthResult(
                    status="pass",
                    detail=f"SoftwareSASGeneration set to {val} (Services simulation enabled).",
                )
            return HealthResult(
                status="fail",
                detail=f"SoftwareSASGeneration is {val} (expected 1 or 3). Remote Ctrl+Alt+Del will fail.",
                remediation_action=self.remediation_action,
            )

        if winreg is None:
            return HealthResult(
                status="warn",
                detail="winreg not available; skipping SAS policy verification on non-Windows host.",
            )

        path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
        try:
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ)
            val, _ = winreg.QueryValueEx(key, "SoftwareSASGeneration")
            winreg.CloseKey(key)

            if val in (1, 3):
                return HealthResult(
                    status="pass",
                    detail=f"SoftwareSASGeneration is properly configured ({val}).",
                )

            return HealthResult(
                status="warn",
                detail=f"SoftwareSASGeneration is {val} (recommend 1: Services). Remote unlock may fail.",
                remediation_action=self.remediation_action,
            )
        except FileNotFoundError:
            return HealthResult(
                status="warn",
                detail="SoftwareSASGeneration registry value is missing. Must be set to 1.",
                remediation_action=self.remediation_action,
            )
        except Exception as err:
            return HealthResult(
                status="fail",
                detail=f"Failed checking SoftwareSASGeneration policy: {err}",
                remediation_action=self.remediation_action,
            )
