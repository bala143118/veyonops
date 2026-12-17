"""
VEYON OPS - Browser-Based Remote Desktop API Blueprint.

Provides endpoints for session creation, stream proxying, input forwarding, and revocation.
All gated behind the FEATURE_BROWSER_REMOTE_DESKTOP feature flag.
"""

from __future__ import annotations

import socket
from collections.abc import Generator
from typing import Any

import requests
from flask import (
    Blueprint,
    Response,
    current_app,
    jsonify,
    request,
    stream_with_context,
)

from app.auth.rbac import get_current_user, login_required
from app.core.remote_desktop.broker import RemoteDesktopBroker
from app.core.remote_desktop.tokens import session_registry, verify_session_token
from app.limiter import limiter

remote_desktop_api = Blueprint("remote_desktop_api", __name__, url_prefix="/api/remote-desktop")


@remote_desktop_api.before_request
def check_feature_flag() -> Any:
    """Enforce Condition 1: feature flag must be enabled."""
    if not current_app.config.get("FEATURE_BROWSER_REMOTE_DESKTOP", False):
        return jsonify({
            "error": "Browser-based Remote Desktop feature is currently disabled by administrator configuration.",
            "code": 404,
        }), 404


@remote_desktop_api.route("/session", methods=["POST"])
@login_required
@limiter.limit("30 per minute")
def create_remote_session() -> Any:
    """Create a new short-lived, machine-bound remote desktop session."""
    data = request.get_json(silent=True) or {}
    machine_id = data.get("machine_id")
    if not machine_id:
        return jsonify({"error": "machine_id is required", "code": 400}), 400

    mode = data.get("mode", "view")
    user = get_current_user()
    actor_name = user.username if user else "admin"
    actor_role = user.role if user else "admin"

    res = RemoteDesktopBroker.create_session(
        machine_id=int(machine_id),
        actor=actor_name,
        role=actor_role,
        mode=mode,
    )
    return jsonify(res), res.get("code", 200)


@remote_desktop_api.route("/session/<session_id>/revoke", methods=["POST"])
@login_required
def revoke_remote_session(session_id: str) -> Any:
    """Revoke and stop an active remote desktop session immediately (Condition 7)."""
    user = get_current_user()
    actor_name = user.username if user else "admin"
    res = RemoteDesktopBroker.revoke_session(session_id, actor=actor_name)
    return jsonify(res), res.get("code", 200)


@remote_desktop_api.route("/stream/<session_id>", methods=["GET"])
def stream_desktop(session_id: str) -> Any:
    """Stream remote desktop MJPEG frames from the slave agent to the browser."""
    token = request.args.get("token", "")
    secret_key = current_app.config.get("SECRET_KEY", "fallback-secret")

    valid, msg, payload = verify_session_token(token, secret_key)
    if not valid or not payload or payload.get("session_id") != session_id:
        return jsonify({"error": f"Unauthorized stream access: {msg}", "code": 401}), 401

    target_ip = payload.get("target_ip")
    slave_port = current_app.config.get("SLAVE_AGENT_PORT", 11105)
    slave_url = f"http://{target_ip}:{slave_port}/stream?token={token}"

    # Pre-flight check: ensure target slave agent is actually listening before returning 200 stream
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(1.0)
            if sock.connect_ex((target_ip, int(slave_port))) != 0:
                return jsonify({
                    "error": f"Slave Desktop Agent is offline or unreachable on {target_ip}:{slave_port}. Ensure the VEYON OPS Slave Agent is running on the student PC.",
                    "code": 502,
                    "agent_offline": True,
                    "target_ip": target_ip,
                    "slave_port": slave_port,
                }), 502
    except Exception as probe_err:
        return jsonify({
            "error": f"Failed to reach slave computer network port: {probe_err}",
            "code": 502,
            "agent_offline": True,
        }), 502

    def generate_proxy_stream() -> Generator[bytes, None, None]:
        try:
            with requests.get(slave_url, stream=True, timeout=8.0) as slave_resp:
                if slave_resp.status_code != 200:
                    yield b""
                    return

                for chunk in slave_resp.iter_content(chunk_size=4096):
                    # Check if session was revoked while streaming
                    if not session_registry.is_active(session_id):
                        break
                    yield chunk
        except Exception:
            yield b""

    return Response(
        stream_with_context(generate_proxy_stream()),
        mimetype="multipart/x-mixed-replace; boundary=--frame",
        headers={
            "Cache-Control": "no-cache, no-store, must-revalidate",
            "Pragma": "no-cache",
            "Expires": "0",
        },
    )


@remote_desktop_api.route("/input/<session_id>", methods=["POST"])
@login_required
def forward_input(session_id: str) -> Any:
    """Forward validated keyboard/mouse input to target slave agent (Condition 6: Gated)."""
    session = session_registry.get_session(session_id)
    if not session or not session_registry.is_active(session_id):
        return jsonify({"error": "Session is inactive or has been revoked.", "code": 401}), 401

    # Condition 6: Gated authorization
    if session.get("mode") != "control":
        return jsonify({"error": "Input rejected: Session is in View Only mode.", "code": 403}), 403

    user = get_current_user()
    if not user or user.role != "admin":
        return jsonify({"error": "Forbidden: Control inputs require 'admin' role privileges.", "code": 403}), 403

    token = session.get("token")
    target_ip = session.get("target_ip")
    slave_port = current_app.config.get("SLAVE_AGENT_PORT", 11105)
    slave_input_url = f"http://{target_ip}:{slave_port}/input?token={token}"

    payload = request.get_json(silent=True) or {}
    try:
        resp = requests.post(slave_input_url, json=payload, timeout=2.0)
        return jsonify(resp.json()), resp.status_code
    except Exception as err:
        return jsonify({"error": f"Failed to forward input to slave agent: {err}", "code": 502}), 502
