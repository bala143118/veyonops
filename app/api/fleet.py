"""
VEYON OPS - Fleet Management & Probe API
Fleet inventory, machine CRUD, group management, live probing, and remediation.
"""

from typing import Any

from flask import Blueprint, current_app, jsonify, request
from pydantic import ValidationError
from sqlalchemy import select

from app.auth.rbac import get_current_user, login_required, roles_accepted
from app.backends import get_backend
from app.core.audit import AuditEngine
from app.core.probe import ProbeEngine
from app.limiter import limiter
from app.models import Machine, ProbeResult, db
from app.schemas import (
    MachineCreateSchema,
    MachineUpdateSchema,
    RemediateSchema,
    format_validation_errors,
)

fleet_api = Blueprint("fleet_api", __name__, url_prefix="/api/fleet")


@fleet_api.route("", methods=["GET"])
@login_required
def list_fleet() -> Any:
    """Retrieve all fleet machines with latest probe state."""
    group_id = request.args.get("group_id", type=int)
    query = select(Machine)
    if group_id is not None:
        query = query.where(Machine.group_id == group_id)

    machines = db.session.execute(query).scalars().all()

    fleet_data = []
    for m in machines:
        m_dict = m.to_dict()
        latest_probe = (
            db.session.query(ProbeResult)
            .filter_by(machine_id=m.id)
            .order_by(ProbeResult.ts.desc())
            .first()
        )
        m_dict["latest_probe"] = latest_probe.to_dict() if latest_probe else None
        fleet_data.append(m_dict)

    return jsonify({"machines": fleet_data, "total": len(fleet_data)})


@fleet_api.route("", methods=["POST"])
@login_required
@roles_accepted("admin")
def create_machine() -> Any:
    """Register a new computer in the fleet inventory."""
    data = request.get_json(silent=True) or {}
    try:
        req = MachineCreateSchema(**data)
    except ValidationError as err:
        return jsonify({"error": "Validation failed", "code": 400, "details": format_validation_errors(err)}), 400

    # Ensure MAC address is unique
    existing = db.session.query(Machine).filter_by(mac=req.mac).first()
    if existing:
        return (
            jsonify({"error": f"Machine with MAC address {req.mac} already exists", "code": 409}),
            409,
        )

    user = get_current_user()
    actor_name = user.username if user else "admin"

    machine = Machine(
        hostname=req.hostname,
        mac=req.mac,
        last_ip=req.last_ip,
        role=req.role,
        group_id=req.group_id,
        veyon_version=req.veyon_version,
    )
    db.session.add(machine)
    db.session.commit()

    AuditEngine.record_event(
        db.session,
        actor=actor_name,
        action="create_machine",
        target=machine.hostname,
        params={"mac": machine.mac, "ip": machine.last_ip, "role": machine.role},
        result="success",
    )

    return jsonify({"success": True, "machine": machine.to_dict()}), 201


@fleet_api.route("/<int:machine_id>", methods=["GET"])
@login_required
def get_machine(machine_id: int) -> Any:
    """Retrieve machine details and recent probe history."""
    machine = db.session.get(Machine, machine_id)
    if not machine:
        return jsonify({"error": "Machine not found", "code": 404}), 404

    history = (
        db.session.query(ProbeResult)
        .filter_by(machine_id=machine.id)
        .order_by(ProbeResult.ts.desc())
        .limit(50)
        .all()
    )

    data = machine.to_dict()
    data["probe_history"] = [p.to_dict() for p in history]
    return jsonify({"machine": data})


@fleet_api.route("/<int:machine_id>", methods=["PUT"])
@login_required
@roles_accepted("admin")
def update_machine(machine_id: int) -> Any:
    """Update machine network attributes or group membership."""
    machine = db.session.get(Machine, machine_id)
    if not machine:
        return jsonify({"error": "Machine not found", "code": 404}), 404

    data = request.get_json(silent=True) or {}
    try:
        req = MachineUpdateSchema(**data)
    except ValidationError as err:
        return jsonify({"error": "Validation failed", "code": 400, "details": format_validation_errors(err)}), 400

    if req.hostname is not None:
        machine.hostname = req.hostname
    if req.last_ip is not None:
        machine.last_ip = req.last_ip
    if req.group_id is not None:
        machine.group_id = req.group_id
    if req.role is not None:
        machine.role = req.role

    db.session.commit()

    user = get_current_user()
    AuditEngine.record_event(
        db.session,
        actor=user.username if user else "admin",
        action="update_machine",
        target=machine.hostname,
        params=data,
        result="success",
    )

    return jsonify({"success": True, "machine": machine.to_dict()})


@fleet_api.route("/<int:machine_id>", methods=["DELETE"])
@login_required
@roles_accepted("admin")
def delete_machine(machine_id: int) -> Any:
    """Remove a computer from the fleet inventory."""
    machine = db.session.get(Machine, machine_id)
    if not machine:
        return jsonify({"error": "Machine not found", "code": 404}), 404

    user = get_current_user()
    host = machine.hostname
    db.session.delete(machine)
    db.session.commit()

    AuditEngine.record_event(
        db.session,
        actor=user.username if user else "admin",
        action="delete_machine",
        target=host,
        result="success",
    )

    return jsonify({"success": True, "message": f"Machine '{host}' deleted."})


@fleet_api.route("/<int:machine_id>/probe", methods=["POST"])
@login_required
@limiter.limit("30 per minute")
def probe_single_machine(machine_id: int) -> Any:
    """Execute live ICMP and TCP port 11100 probe against a specific machine."""
    machine = db.session.get(Machine, machine_id)
    if not machine:
        return jsonify({"error": "Machine not found", "code": 404}), 404

    backend = get_backend()
    probe_engine = ProbeEngine(backend=backend)
    record = probe_engine.probe_machine(db.session, machine)

    return jsonify({"success": True, "probe": record.to_dict()})


@fleet_api.route("/probe-all", methods=["POST"])
@login_required
@limiter.limit("10 per minute")
def probe_all_machines() -> Any:
    """Execute concurrent probes across all computers in fleet."""
    group_id = request.args.get("group_id", type=int)
    backend = get_backend()
    probe_engine = ProbeEngine(backend=backend)

    results = probe_engine.probe_fleet(db.session, group_id=group_id)
    return jsonify({"success": True, "results": results, "total_probed": len(results)})


@fleet_api.route("/<int:machine_id>/remediate", methods=["POST"])
@login_required
@roles_accepted("admin")
def remediate_machine(machine_id: int) -> Any:
    """Execute remediation action on machine (restart service, ensure firewall, purge private keys)."""
    machine = db.session.get(Machine, machine_id)
    if not machine:
        return jsonify({"error": "Machine not found", "code": 404}), 404

    data = request.get_json(silent=True) or {}
    try:
        req = RemediateSchema(**data)
    except ValidationError as err:
        return jsonify({"error": "Validation failed", "code": 400, "details": format_validation_errors(err)}), 400

    backend = get_backend()
    user = get_current_user()
    actor_name = user.username if user else "admin"

    # Pre-mutation snapshot (Rule 7)
    from app.core.snapshot import SnapshotManager
    snap_mgr = SnapshotManager(backend=backend)
    snap_mgr.create_snapshot(
        db.session,
        kind="pre_mutation",
        machine_id=machine.id,
        created_by=actor_name,
    )

    action = req.action
    res: dict[str, Any] = {}

    if action == "restart_service":
        res = backend.restart_service("VeyonService")
    elif action == "ensure_service":
        res = backend.ensure_service("VeyonService", state="running", startup="automatic")
    elif action == "ensure_firewall":
        res = backend.ensure_firewall_rule(subnet=current_app.config.get("DEFAULT_SUBNET", "192.168.1.0/24"))
    elif action == "ensure_sas":
        res = backend.ensure_sas_policy(value=1)
    elif action == "purge_private_keys":
        res = backend.purge_private_keys()

    AuditEngine.record_event(
        db.session,
        actor=actor_name,
        action=f"remediate_{action}",
        target=machine.hostname,
        params=req.params,
        result="success" if res.get("success", False) else "failure",
    )

    return jsonify({"success": res.get("success", True), "action": action, "result": res})


@fleet_api.route("/<int:machine_id>/remote-view", methods=["POST"])
@login_required
@roles_accepted("admin")
@limiter.limit("20 per minute")
def remote_view_machine(machine_id: int) -> Any:
    """Launch dynamic Veyon remote view session against a specific machine."""
    machine = db.session.get(Machine, machine_id)
    if not machine:
        return jsonify({"error": "Machine not found", "code": 404}), 404

    user = get_current_user()
    actor_name = user.username if user else "admin"
    payload = request.get_json(silent=True) or {}
    mode = payload.get("mode", "view")

    from app.core.remote_view import RemoteViewService
    service = RemoteViewService(backend=get_backend())
    res = service.launch_for_machine(machine_id=machine.id, actor=actor_name, mode=mode)
    code = res.get("code", 200)
    return jsonify(res), code
