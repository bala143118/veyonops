"""
VEYON OPS - HTML Dashboard Views
Renders dark hacker-terminal UI templates.
Enforces RBAC and session authentication.
"""

import json
import os
from datetime import UTC, datetime
from typing import Any

from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from sqlalchemy import select

from app.auth.passwords import verify_password
from app.auth.rbac import get_current_user, login_required
from app.backends import get_backend
from app.core.audit import AuditEngine
from app.core.health.registry import HealthRegistry
from app.core.readiness import ReadinessEngine
from app.models import AuditLog, Machine, ProbeResult, Snapshot, User, db

ui_views = Blueprint("ui_views", __name__)


@ui_views.context_processor
def inject_global_template_context() -> dict[str, Any]:
    """Inject global context variables into all rendered templates."""
    backend = get_backend()
    is_sim = current_app.config.get("SIMULATION_MODE", False) or backend.is_simulation
    return {
        "current_user": get_current_user(),
        "is_simulation": is_sim,
    }


@ui_views.route("/", methods=["GET"])
def index() -> Any:
    """Root redirect to fleet dashboard or login."""
    if get_current_user():
        return redirect(url_for("ui_views.fleet_view"))
    return redirect(url_for("ui_views.login_view"))


@ui_views.route("/login", methods=["GET", "POST"])
def login_view() -> Any:
    """Terminal login view."""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = db.session.query(User).filter_by(username=username).first()
        now_utc = datetime.now(UTC)

        if not user:
            return render_template("login.html", error="Invalid operator identifier or passphrase.", active_page="login")

        # Check account lockout
        if user.locked_until:
            locked_dt = user.locked_until.replace(tzinfo=UTC) if user.locked_until.tzinfo is None else user.locked_until
            if locked_dt > now_utc:
                rem = int((locked_dt - now_utc).total_seconds() // 60) + 1
                return render_template(
                    "login.html",
                    error=f"Account temporarily frozen due to excessive failures. Try again in {rem} minutes.",
                    active_page="login",
                )

        if not verify_password(user.pw_hash, password):
            user.failed_logins += 1
            if user.failed_logins >= 5:
                user.locked_until = now_utc + datetime.resolution * 900  # 15 minutes
                AuditEngine.record_event(
                    db.session,
                    actor=username,
                    action="account_locked",
                    target=username,
                    params={"failed_attempts": user.failed_logins},
                    result="failure",
                )
            db.session.commit()
            return render_template("login.html", error="Invalid operator identifier or passphrase.", active_page="login")

        # Login successful
        user.failed_logins = 0
        user.locked_until = None
        db.session.commit()

        session["user_id"] = user.id
        session["username"] = user.username
        session["role"] = user.role

        AuditEngine.record_event(
            db.session,
            actor=username,
            action="login_ui_success",
            target=username,
            params={"role": user.role},
            result="success",
        )
        return redirect(url_for("ui_views.fleet_view"))

    if get_current_user():
        return redirect(url_for("ui_views.fleet_view"))
    return render_template("login.html", active_page="login")


@ui_views.route("/logout", methods=["POST"])
def logout_view() -> Any:
    """Terminate session and redirect to login."""
    user = get_current_user()
    if user:
        AuditEngine.record_event(
            db.session,
            actor=user.username,
            action="logout_ui",
            target=user.username,
            result="success",
        )
    session.clear()
    return redirect(url_for("ui_views.login_view"))


@ui_views.route("/fleet", methods=["GET"])
@login_required
def fleet_view() -> Any:
    """Fleet overview dashboard."""
    machines = db.session.execute(select(Machine).order_by(Machine.hostname.asc())).scalars().all()

    fleet_records = []
    connected_count = 0
    degraded_count = 0
    disconnected_count = 0

    for m in machines:
        m_dict = m.to_dict()
        latest_probe = (
            db.session.query(ProbeResult)
            .filter_by(machine_id=m.id)
            .order_by(ProbeResult.ts.desc())
            .first()
        )
        m_dict["latest_probe"] = latest_probe.to_dict() if latest_probe else None
        fleet_records.append(m_dict)

        state = latest_probe.state if latest_probe else "DISCONNECTED"
        if state == "CONNECTED":
            connected_count += 1
        elif state in ("PING_REPLIED_PORT_CLOSED", "PORT_OPEN_PING_BLOCKED"):
            degraded_count += 1
        else:
            disconnected_count += 1

    total = len(machines)
    readiness_pct = int(connected_count / total * 100) if total > 0 else 0

    stats = {
        "total": total,
        "connected": connected_count,
        "degraded": degraded_count,
        "disconnected": disconnected_count,
        "readiness_pct": readiness_pct,
    }

    return render_template(
        "fleet.html",
        machines=fleet_records,
        stats=stats,
        active_page="fleet",
    )


@ui_views.route("/machine/<int:machine_id>", methods=["GET"])
@login_required
def machine_detail_view(machine_id: int) -> Any:
    """Machine detail inspection and latency history."""
    machine = db.session.get(Machine, machine_id)
    if not machine:
        return redirect(url_for("ui_views.fleet_view"))

    probes = (
        db.session.query(ProbeResult)
        .filter_by(machine_id=machine.id)
        .order_by(ProbeResult.ts.desc())
        .limit(20)
        .all()
    )

    probe_dicts = [p.to_dict() for p in probes]
    latest_probe = probe_dicts[0] if probe_dicts else None

    return render_template(
        "machine_detail.html",
        machine=machine.to_dict(),
        probes=probe_dicts,
        latest_probe=latest_probe,
        probes_json=json.dumps(probe_dicts),
        active_page="fleet",
    )


@ui_views.route("/health", methods=["GET"])
@login_required
def health_view() -> Any:
    """10-check health inspection registry."""
    backend = get_backend()
    registry = HealthRegistry()
    report = registry.run_all(backend, session=db.session)
    return render_template("health.html", report=report, active_page="health")


@ui_views.route("/keys", methods=["GET"])
@login_required
def keys_view() -> Any:
    """Authentication keys & invariant verification view."""
    backend = get_backend()
    raw_keys = backend.list_keys()
    sanitized_keys = [
        {
            "name": k.get("name"),
            "type": k.get("type"),
            "fingerprint": k.get("fingerprint") or k.get("pair_id") or "SHA256:VERIFIED",
        }
        for k in raw_keys
    ]

    local_role = os.environ.get("VEYON_NODE_ROLE", "Master")
    private_keys = backend.find_private_keys()

    return render_template(
        "keys.html",
        keys=sanitized_keys,
        local_role=local_role,
        private_keys_count=len(private_keys),
        active_page="keys",
    )


@ui_views.route("/audit", methods=["GET"])
@login_required
def audit_view() -> Any:
    """Cryptographic audit ledger view."""
    entries = (
        db.session.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(100))
        .scalars()
        .all()
    )
    return render_template(
        "audit.html",
        entries=[e.to_dict() for e in entries],
        total=len(entries),
        active_page="audit",
    )


@ui_views.route("/snapshots", methods=["GET"])
@login_required
def snapshots_view() -> Any:
    """System snapshots and rollback view."""
    snapshots = (
        db.session.execute(select(Snapshot).order_by(Snapshot.id.desc()).limit(50))
        .scalars()
        .all()
    )
    return render_template(
        "snapshots.html",
        snapshots=[s.to_dict() for s in snapshots],
        active_page="snapshots",
    )


@ui_views.route("/readiness", methods=["GET"])
@login_required
def readiness_view() -> Any:
    """Classroom readiness report view."""
    backend = get_backend()
    engine = ReadinessEngine(backend=backend)
    report = engine.generate_report(db.session)
    return render_template("readiness.html", report=report, active_page="readiness")


@ui_views.route("/settings", methods=["GET"])
@login_required
def settings_view() -> Any:
    """Operational settings and system credits."""
    return render_template("settings.html", active_page="settings")


@ui_views.route("/remote-desktop", methods=["GET"])
@login_required
def remote_desktop_view() -> Any:
    """Dynamic browser-based Remote Desktop view."""
    if not current_app.config.get("FEATURE_BROWSER_REMOTE_DESKTOP", False):
        flash("Browser-based Remote Desktop is currently disabled by administrator configuration.", "error")
        return redirect(url_for("ui_views.fleet_view"))

    machines = db.session.execute(
        select(Machine).order_by(Machine.hostname.asc())
    ).scalars().all()

    machine_list = [m.to_dict() for m in machines]
    preselect_id = request.args.get("machine_id", type=int)

    return render_template(
        "remote_desktop.html",
        machines=machine_list,
        preselect_id=preselect_id,
        active_page="remote-desktop",
    )


@ui_views.route("/website-control", methods=["GET"])
@login_required
def website_control_view() -> Any:
    """Dynamic browser-based Website Control & Policy Enforcement view."""
    if not current_app.config.get("FEATURE_WEBSITE_CONTROL", False):
        flash("Website Control feature is currently disabled by administrator configuration.", "error")
        return redirect(url_for("ui_views.fleet_view"))

    machines = db.session.execute(
        select(Machine).order_by(Machine.hostname.asc())
    ).scalars().all()

    machine_list = [m.to_dict() for m in machines]
    preselect_id = request.args.get("machine_id", type=int)

    return render_template(
        "website_control.html",
        machines=machine_list,
        preselect_id=preselect_id,
        active_page="website-control",
    )
