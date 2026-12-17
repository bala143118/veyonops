"""
VEYON OPS - Audit Log API Endpoints
Provides paginated query access and one-click cryptographic chain verification.
"""

from typing import Any

from flask import Blueprint, jsonify, request
from sqlalchemy import select

from app.auth.rbac import login_required
from app.core.audit import AuditEngine
from app.models import AuditLog, db

audit_api = Blueprint("audit_api", __name__, url_prefix="/api/audit")


@audit_api.route("", methods=["GET"])
@login_required
def list_audit_logs() -> Any:
    """Retrieve audit log events with pagination."""
    limit = min(request.args.get("limit", default=50, type=int), 200)
    offset = request.args.get("offset", default=0, type=int)

    entries = (
        db.session.execute(
            select(AuditLog).order_by(AuditLog.id.desc()).offset(offset).limit(limit)
        )
        .scalars()
        .all()
    )

    total = db.session.query(AuditLog).count()

    return jsonify({
        "entries": [e.to_dict() for e in entries],
        "total": total,
        "offset": offset,
        "limit": limit,
    })


@audit_api.route("/verify", methods=["GET"])
@login_required
def verify_audit_integrity() -> Any:
    """Verify cryptographic SHA256 chain integrity across all records."""
    is_valid, msg, count = AuditEngine.verify_chain(db.session)
    return jsonify({
        "valid": is_valid,
        "message": msg,
        "records_verified": count,
    })
