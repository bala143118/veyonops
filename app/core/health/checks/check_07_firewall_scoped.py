"""Check 07: Windows Firewall Rule Presence and Subnet Scope."""

import subprocess  # nosec B404

from app.backends.base import BaseBackend
from app.core.health.base import BaseCheck, DbSession, HealthResult


class CheckFirewallScoped(BaseCheck):
    id = "CHK-07-FIREWALL-SCOPED"
    description = "Verify port 11100 firewall rule is enabled and strictly scoped to a subnet"
    severity = "critical"
    remediation_action = "ensure_firewall"

    def run(self, backend: BaseBackend, session: DbSession | None = None) -> HealthResult:
        if backend.is_simulation:
            # Fake backend check
            rules = getattr(backend, "firewall_rules", {})
            rule = rules.get("Veyon-Server-11100")
            if rule and rule.get("enabled"):
                sub = str(rule.get("subnet", "")).lower()
                if sub in ("any", "*", "0.0.0.0/0", "internet"):
                    return HealthResult(
                        status="fail",
                        detail=f"SECURITY VIOLATION: Firewall rule is unscoped ('{sub}'). Must be scoped to lab subnet.",
                        remediation_action=self.remediation_action,
                    )
                return HealthResult(
                    status="pass",
                    detail=f"Inbound firewall rule enabled and scoped to {rule.get('subnet')}.",
                )
            return HealthResult(
                status="fail",
                detail="Inbound firewall rule for port 11100 not found or disabled.",
                remediation_action=self.remediation_action,
            )

        # Real Windows check via netsh
        try:
            res = subprocess.run(  # nosec B603, B607
                ["netsh.exe", "advfirewall", "firewall", "show", "rule", "name=Veyon-Server-11100"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
            out = res.stdout
            if res.returncode != 0 or "No rules match" in out:
                return HealthResult(
                    status="fail",
                    detail="Firewall rule 'Veyon-Server-11100' is missing.",
                    remediation_action=self.remediation_action,
                )

            enabled_lines = [line.split(":")[-1].strip().lower() for line in out.splitlines() if line.strip().startswith("Enabled:")]
            if enabled_lines and "yes" not in enabled_lines:
                return HealthResult(
                    status="warn",
                    detail="Firewall rule 'Veyon-Server-11100' exists but is disabled.",
                    remediation_action=self.remediation_action,
                )

            # Check RemoteIP
            if r"RemoteIP:\s+Any" in out or "RemoteIP:                              Any" in out:
                return HealthResult(
                    status="fail",
                    detail="SECURITY VIOLATION: Firewall rule is scoped to 'Any'. Must be restricted to subnet.",
                    remediation_action=self.remediation_action,
                )

            return HealthResult(
                status="pass",
                detail="Firewall rule present, enabled, and restricted to subnet.",
            )
        except Exception as err:
            return HealthResult(
                status="fail",
                detail=f"Failed checking firewall rule: {err}",
                remediation_action=self.remediation_action,
            )
