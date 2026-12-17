"""
VEYON OPS - Health Check System Base Classes
Provides standardized Result object and abstract BaseCheck interface.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session, scoped_session

from app.backends.base import BaseBackend

DbSession = Session | scoped_session[Any]


@dataclass
class HealthResult:
    """Standardized outcome of a single health inspection."""
    status: str  # 'pass', 'warn', 'fail'
    detail: str
    remediation_action: str | None = None
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))

    def to_dict(self) -> dict[str, str | None]:
        return {
            "status": self.status,
            "detail": self.detail,
            "remediation_action": self.remediation_action,
            "timestamp": self.timestamp.isoformat(),
        }


class BaseCheck(ABC):
    """Abstract health inspection rule."""

    id: str
    description: str
    severity: str  # 'critical', 'warning', 'info'
    remediation_action: str | None = None

    @abstractmethod
    def run(self, backend: BaseBackend, session: DbSession | None = None) -> HealthResult:
        """Execute check and return structured HealthResult."""
        ...
