"""
VEYON OPS - System Status & Settings API
Provides backend mode discovery, simulation flags, and global configurations.
"""

from typing import Any

from flask import Blueprint, current_app, jsonify

from app.auth.rbac import login_required

system_api = Blueprint("system_api", __name__, url_prefix="/api/system")


@system_api.route("/status", methods=["GET"])
@login_required
def get_system_status() -> Any:
    """Return system runtime metadata, version, and simulation status."""
    backend = current_app.extensions.get("backend")
    is_simulation = getattr(backend, "is_simulation", False)

    return jsonify({
        "version": "1.0.0",
        "author": "Balamurugan S",
        "simulation_mode": is_simulation,
        "supported_veyon_versions": current_app.config.get("SUPPORTED_VEYON_VERSIONS", ["4.7", "4.8", "4.9"]),
        "default_subnet": current_app.config.get("DEFAULT_SUBNET", "192.168.1.0/24"),
        "probe_interval_seconds": current_app.config.get("DEFAULT_PROBE_INTERVAL_SEC", 60),
    })
