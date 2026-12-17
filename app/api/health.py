"""
VEYON OPS - Health API Endpoints
Runs extensible 10-check registry and returns operational readiness status.
"""

from typing import Any

from flask import Blueprint, jsonify

from app.auth.rbac import login_required
from app.backends import get_backend
from app.core.health.registry import HealthRegistry
from app.models import db

health_api = Blueprint("health_api", __name__, url_prefix="/api/health")


@health_api.route("", methods=["GET"])
@login_required
def get_system_health() -> Any:
    """Execute complete health inspection suite (10 checks)."""
    backend = get_backend()
    registry = HealthRegistry()
    report = registry.run_all(backend, session=db.session)
    return jsonify(report)
