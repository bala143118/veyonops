"""
VEYON OPS - Health Check Registry
Auto-discovers and coordinates all health checks in app/core/health/checks/.
Adding an 11th check requires creating exactly one new file in checks/.
"""

import importlib
import inspect
import os
import pkgutil
from typing import Any

from sqlalchemy.orm import Session, scoped_session

import app.core.health.checks as checks
from app.backends.base import BaseBackend
from app.core.health.base import BaseCheck, HealthResult


class HealthRegistry:
    """Discovers, registers, and runs fleet and system health inspections."""

    def __init__(self) -> None:
        self.checks: list[BaseCheck] = []
        self.discover_checks()

    def discover_checks(self) -> None:
        """Dynamically discover all BaseCheck implementations in checks package."""
        self.checks.clear()
        package = checks
        package_path = os.path.dirname(package.__file__)

        for _, module_name, is_pkg in pkgutil.iter_modules([package_path]):
            if not is_pkg and module_name.startswith("check_"):
                full_mod_name = f"app.core.health.checks.{module_name}"
                mod = importlib.import_module(full_mod_name)
                for _, obj in inspect.getmembers(mod, inspect.isclass):
                    if issubclass(obj, BaseCheck) and obj is not BaseCheck:
                        self.checks.append(obj())

        # Sort checks predictably by ID
        self.checks.sort(key=lambda c: c.id)

    def run_all(
        self, backend: BaseBackend, session: Session | scoped_session[Any] | None = None
    ) -> dict[str, Any]:
        """Run all registered checks and return comprehensive report."""
        results: list[dict[str, Any]] = []
        passed_count = 0
        warn_count = 0
        fail_count = 0

        for check in self.checks:
            try:
                res: HealthResult = check.run(backend, session=session)
            except Exception as err:
                res = HealthResult(
                    status="fail",
                    detail=f"Unhandled exception during check: {err}",
                    remediation_action=check.remediation_action,
                )

            if res.status == "pass":
                passed_count += 1
            elif res.status == "warn":
                warn_count += 1
            else:
                fail_count += 1

            results.append({
                "id": check.id,
                "description": check.description,
                "severity": check.severity,
                "remediation_action": check.remediation_action,
                "result": res.to_dict(),
            })

        overall_status = "pass"
        if fail_count > 0:
            overall_status = "fail"
        elif warn_count > 0:
            overall_status = "warn"

        return {
            "overall_status": overall_status,
            "total_checks": len(self.checks),
            "passed": passed_count,
            "warnings": warn_count,
            "failed": fail_count,
            "checks": results,
        }
