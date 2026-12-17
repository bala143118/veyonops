"""
VEYON OPS - Website Control REST API Blueprint.
Provides endpoints for querying live browser telemetry, opening websites,
applying Strict Lock or Monitor Only policies, and releasing locks.
All endpoints are strictly gated behind FEATURE_WEBSITE_CONTROL.
"""

from __future__ import annotations

from typing import Any

from flask import Blueprint, current_app, jsonify, request
from pydantic import ValidationError

from app.auth.csrf import csrf
from app.auth.rbac import get_current_user, login_required, roles_accepted
from app.core.website_control.broker import WebsiteControlBroker
from app.models import Machine, db
from app.schemas import format_validation_errors
from app.schemas_website import (
    OpenWebsiteSchema,
    WebsitePolicySchema,
    WebsiteTelemetrySchema,
)

website_control_api = Blueprint("website_control_api", __name__, url_prefix="/api/website-control")


def _check_feature_flag() -> Any | None:
    """Ensure the Website Control feature flag is enabled."""
    if not current_app.config.get("FEATURE_WEBSITE_CONTROL", False):
        return jsonify({
            "error": "Website Control feature is currently disabled by administrator configuration.",
            "code": 403,
        }), 403
    return None


@website_control_api.route("/fleet-status", methods=["GET"])
@login_required
def get_fleet_website_status() -> Any:
    """Retrieve real-time website status for all registered student computers."""
    denied = _check_feature_flag()
    if denied:
        return denied

    machines = (
        db.session.query(Machine)
        .filter(Machine.role.ilike("slave"))
        .order_by(Machine.hostname.asc())
        .all()
    )

    statuses: list[dict[str, Any]] = []
    for m in machines:
        try:
            stat = WebsiteControlBroker.get_machine_policy(db.session, m.id)
            statuses.append(stat)
        except Exception:
            statuses.append({
                "machine_id": m.id,
                "hostname": m.hostname,
                "ip": m.last_ip,
                "role": m.role,
                "agent_reachable": False,
                "state": "OFFLINE",
                "mode": "MONITOR",
                "target_url": None,
                "current_url": None,
            })

    return jsonify({"success": True, "fleet": statuses, "total": len(statuses)})


@website_control_api.route("/status/<int:machine_id>", methods=["GET"])
@login_required
def get_machine_status(machine_id: int) -> Any:
    """Retrieve live policy, active tab URL, and reachability for a single machine."""
    denied = _check_feature_flag()
    if denied:
        return denied

    try:
        data = WebsiteControlBroker.get_machine_policy(db.session, machine_id)
        return jsonify({"success": True, "policy": data})
    except ValueError as err:
        return jsonify({"error": str(err), "code": 404}), 404
    except Exception as err:
        return jsonify({"error": str(err), "code": 500}), 500


@website_control_api.route("/open/<int:machine_id>", methods=["POST"])
@login_required
def open_website_on_machine(machine_id: int) -> Any:
    """Open or navigate the authorized URL on the selected student PC."""
    denied = _check_feature_flag()
    if denied:
        return denied

    data = request.get_json(silent=True) or {}
    try:
        req = OpenWebsiteSchema(**data)
    except ValidationError as err:
        return jsonify({"error": "Validation failed", "code": 400, "details": format_validation_errors(err)}), 400

    user = get_current_user()
    actor_name = user.username if user else "admin"
    actor_role = user.role if user else "admin"

    try:
        res = WebsiteControlBroker.open_website(
            session=db.session,
            machine_id=machine_id,
            target_url=req.url,
            actor=actor_name,
            role=actor_role,
        )
        return jsonify(res)
    except ValueError as err:
        return jsonify({"error": str(err), "code": 404}), 404
    except ConnectionError as err:
        return jsonify({"error": str(err), "code": 502}), 502
    except Exception as err:
        return jsonify({"error": str(err), "code": 500}), 500


@website_control_api.route("/policy/<int:machine_id>", methods=["POST"])
@login_required
def apply_policy_to_machine(machine_id: int) -> Any:
    """Apply Monitor Only or Strict Lock policy to a student computer."""
    denied = _check_feature_flag()
    if denied:
        return denied

    data = request.get_json(silent=True) or {}
    try:
        req = WebsitePolicySchema(**data)
    except ValidationError as err:
        return jsonify({"error": "Validation failed", "code": 400, "details": format_validation_errors(err)}), 400

    user = get_current_user()
    actor_name = user.username if user else "admin"
    actor_role = user.role if user else "admin"

    if req.mode == "strict_lock" and actor_role != "admin":
        return jsonify({"error": "Strict Lock mode requires administrator privileges.", "code": 403}), 403

    try:
        res = WebsiteControlBroker.apply_policy(
            session=db.session,
            machine_id=machine_id,
            mode=req.mode,
            target_url=req.target_url,
            allowed_domains=req.allowed_domains,
            actor=actor_name,
            role=actor_role,
        )
        return jsonify(res)
    except ValueError as err:
        return jsonify({"error": str(err), "code": 404}), 404
    except ConnectionError as err:
        return jsonify({"error": str(err), "code": 502}), 502
    except Exception as err:
        return jsonify({"error": str(err), "code": 500}), 500


@website_control_api.route("/unlock/<int:machine_id>", methods=["POST"])
@login_required
@roles_accepted("admin")
def unlock_student_machine(machine_id: int) -> Any:
    """Release strict lock and restore standard navigation on a student PC."""
    denied = _check_feature_flag()
    if denied:
        return denied

    user = get_current_user()
    actor_name = user.username if user else "admin"
    actor_role = user.role if user else "admin"

    try:
        res = WebsiteControlBroker.unlock_machine(
            session=db.session,
            machine_id=machine_id,
            actor=actor_name,
            role=actor_role,
        )
        return jsonify(res)
    except ValueError as err:
        return jsonify({"error": str(err), "code": 404}), 404
    except ConnectionError as err:
        return jsonify({"error": str(err), "code": 502}), 502
    except Exception as err:
        return jsonify({"error": str(err), "code": 500}), 500


@website_control_api.route("/telemetry/<int:machine_id>", methods=["POST"])
@csrf.exempt
def receive_telemetry(machine_id: int) -> Any:
    """Receive real-time navigation telemetry event from student agent."""
    data = request.get_json(silent=True) or {}
    try:
        req = WebsiteTelemetrySchema(**data)
    except ValidationError as err:
        return jsonify({"error": "Validation failed", "code": 400, "details": format_validation_errors(err)}), 400

    machine = db.session.get(Machine, machine_id)
    if not machine:
        return jsonify({"error": "Machine not found", "code": 404}), 404

    # Save to navigation log
    from datetime import UTC, datetime

    from app.models import WebsiteNavigationLog, WebsitePolicy

    log_entry = WebsiteNavigationLog(
        machine_id=machine.id,
        url=req.url,
        title=req.title,
        browser=req.browser,
        event_type=req.event_type,
        timestamp=datetime.now(UTC),
    )
    db.session.add(log_entry)

    # Update active policy record
    policy = db.session.query(WebsitePolicy).filter_by(machine_id=machine.id).first()
    if policy:
        policy.current_url = req.url
        policy.current_title = req.title
        policy.browser_name = req.browser
        policy.last_reported_at = datetime.now(UTC)

    db.session.commit()
    return jsonify({"success": True})
