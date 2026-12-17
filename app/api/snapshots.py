"""
VEYON OPS - Snapshots & Rollback API Endpoints
Capture pre-mutation configurations and execute verified state rollback.
"""

from typing import Any

from flask import Blueprint, jsonify, request
from sqlalchemy import select

from app.auth.rbac import get_current_user, login_required, roles_accepted
from app.backends import get_backend
from app.core.snapshot import SnapshotManager
from app.models import Snapshot, db

snapshots_api = Blueprint("snapshots_api", __name__, url_prefix="/api/snapshots")


@snapshots_api.route("", methods=["GET"])
@login_required
def list_snapshots() -> Any:
    """List historical snapshots."""
    snaps = (
        db.session.execute(select(Snapshot).order_by(Snapshot.id.desc()).limit(50))
        .scalars()
        .all()
    )
    return jsonify({"snapshots": [s.to_dict() for s in snaps], "total": len(snaps)})


@snapshots_api.route("", methods=["POST"])
@login_required
@roles_accepted("admin")
def create_manual_snapshot() -> Any:
    """Create on-demand snapshot of local configuration and state."""
    data = request.get_json(silent=True) or {}
    kind = data.get("kind", "manual")
    backend = get_backend()

    user = get_current_user()
    snap_mgr = SnapshotManager(backend=backend)
    snap = snap_mgr.create_snapshot(
        db.session,
        kind=kind,
        created_by=user.username if user else "admin",
    )

    return jsonify({"success": True, "snapshot": snap.to_dict()}), 201


@snapshots_api.route("/<int:snapshot_id>/restore", methods=["POST"])
@login_required
@roles_accepted("admin")
def restore_snapshot_endpoint(snapshot_id: int) -> Any:
    """Restore system state from snapshot (Rollback)."""
    backend = get_backend()
    user = get_current_user()
    snap_mgr = SnapshotManager(backend=backend)

    try:
        res = snap_mgr.restore_snapshot(
            db.session,
            snapshot_id=snapshot_id,
            restored_by=user.username if user else "admin",
        )
        return jsonify({"success": True, "restoration": res})
    except ValueError as err:
        return jsonify({"error": str(err), "code": 404}), 404
    except Exception as err:
        return jsonify({"error": f"Restoration failed: {err}", "code": 500}), 500
