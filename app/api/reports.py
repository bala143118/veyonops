"""
VEYON OPS - Readiness Reports API Endpoints
Classroom readiness calculation and PDF / HTML export.
"""

from typing import Any

from flask import Blueprint, Response, jsonify, request

from app.auth.rbac import login_required
from app.backends import get_backend
from app.core.readiness import ReadinessEngine
from app.models import db

reports_api = Blueprint("reports_api", __name__, url_prefix="/api/readiness")


@reports_api.route("", methods=["GET"])
@login_required
def get_readiness() -> Any:
    """Calculate fleet readiness breakdown ("N/M ready")."""
    group_id = request.args.get("group_id", type=int)
    backend = get_backend()

    engine = ReadinessEngine(backend=backend)
    data = engine.generate_report(db.session, group_id=group_id)
    return jsonify(data)


@reports_api.route("/pdf", methods=["GET"])
@login_required
def export_readiness_pdf() -> Any:
    """Export readiness report as PDF (or HTML fallback)."""
    group_id = request.args.get("group_id", type=int)
    backend = get_backend()

    engine = ReadinessEngine(backend=backend)
    report_data = engine.generate_report(db.session, group_id=group_id)

    payload, mime_type, filename = engine.render_pdf_or_html(report_data)

    return Response(
        payload,
        mimetype=mime_type,
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )
