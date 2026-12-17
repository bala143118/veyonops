"""Check 10: Database Connection and Cryptographic Audit Chain Integrity."""


from sqlalchemy import text

from app.backends.base import BaseBackend
from app.core.audit import AuditEngine
from app.core.health.base import BaseCheck, DbSession, HealthResult


class CheckDbAuditIntegrity(BaseCheck):
    id = "CHK-10-DB-AUDIT-INTEGRITY"
    description = "Verify SQLite WAL database responsiveness and tamper-evident audit hash chain"
    severity = "critical"
    remediation_action = None

    def run(self, backend: BaseBackend, session: DbSession | None = None) -> HealthResult:
        if session is None:
            return HealthResult(
                status="warn",
                detail="Database session was not provided to health check.",
            )

        # 1. Test database query and WAL mode
        try:
            res = session.execute(text("PRAGMA journal_mode;")).scalar()
            wal_status = str(res).lower()
        except Exception as err:
            return HealthResult(
                status="fail",
                detail=f"Database query failed: {err}",
            )

        # 2. Verify audit chain cryptographic integrity
        try:
            chain_valid, message, count = AuditEngine.verify_chain(session)
            if not chain_valid:
                return HealthResult(
                    status="fail",
                    detail=f"AUDIT CHAIN INTEGRITY BREACH: {message}",
                )

            return HealthResult(
                status="pass",
                detail=f"Database operational (journal_mode={wal_status}); audit chain verified ({count} entries).",
            )
        except Exception as err:
            return HealthResult(
                status="fail",
                detail=f"Audit chain verification error: {err}",
            )
