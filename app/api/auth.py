"""
VEYON OPS - Authentication API Endpoints
Login, logout, session management, failed attempt lockout, and audit logging.
"""

from datetime import UTC, datetime, timedelta
from typing import Any

from flask import Blueprint, jsonify, request, session
from flask_wtf.csrf import generate_csrf
from pydantic import ValidationError

from app.auth.passwords import verify_password
from app.auth.rbac import get_current_user, login_required
from app.core.audit import AuditEngine
from app.limiter import limiter
from app.models import User, db
from app.schemas import LoginSchema, format_validation_errors

auth_api = Blueprint("auth_api", __name__, url_prefix="/api/auth")


@auth_api.route("/csrf", methods=["GET"])
def get_csrf_token() -> Any:
    """Return CSRF token for single-page application requests."""
    token = generate_csrf()
    return jsonify({"csrf_token": token})


@auth_api.route("/login", methods=["POST"])
@limiter.limit("5 per minute")
def login() -> Any:
    """Authenticate operator and establish secure session."""
    data = request.get_json(silent=True) or {}
    try:
        req = LoginSchema(**data)
    except ValidationError as err:
        return jsonify({"error": "Validation failed", "code": 400, "details": format_validation_errors(err)}), 400

    now_utc = datetime.now(UTC)
    user = db.session.query(User).filter_by(username=req.username).first()

    if not user:
        AuditEngine.record_event(
            db.session,
            actor="anonymous",
            action="login_failure",
            target=req.username,
            params={"reason": "User not found", "ip": request.remote_addr},
            result="failure",
        )
        return jsonify({"error": "Invalid username or password", "code": 401}), 401

    # Check lockout
    if user.locked_until:
        locked_dt = user.locked_until.replace(tzinfo=UTC) if user.locked_until.tzinfo is None else user.locked_until
        if locked_dt > now_utc:
            remaining = int((locked_dt - now_utc).total_seconds())
            AuditEngine.record_event(
                db.session,
                actor=user.username,
                action="login_locked",
                target=user.username,
                params={"remaining_seconds": remaining, "ip": request.remote_addr},
                result="rejected",
            )
            return (
                jsonify({
                    "error": f"Account temporarily locked due to failed attempts. Try again in {remaining} seconds.",
                    "code": 403,
                    "remaining_seconds": remaining,
                }),
                403,
            )
        else:
            # Lockout expired, reset
            user.locked_until = None
            user.failed_logins = 0

    # Verify password
    if not verify_password(user.pw_hash, req.password):
        user.failed_logins += 1
        if user.failed_logins >= 5:
            user.locked_until = now_utc + timedelta(minutes=15)
            AuditEngine.record_event(
                db.session,
                actor=user.username,
                action="account_locked",
                target=user.username,
                params={"failed_count": user.failed_logins, "ip": request.remote_addr},
                result="failure",
            )
        else:
            AuditEngine.record_event(
                db.session,
                actor=user.username,
                action="login_failure",
                target=user.username,
                params={"attempt": user.failed_logins, "ip": request.remote_addr},
                result="failure",
            )
        db.session.commit()
        return jsonify({"error": "Invalid username or password", "code": 401}), 401

    # Login successful
    user.failed_logins = 0
    user.locked_until = None
    db.session.commit()

    # Regenerate session ID and store user info
    session.clear()
    session["user_id"] = user.id
    session["username"] = user.username
    session["role"] = user.role
    fresh_csrf = generate_csrf()

    AuditEngine.record_event(
        db.session,
        actor=user.username,
        action="login_success",
        target=user.username,
        params={"role": user.role, "ip": request.remote_addr},
        result="success",
    )

    return jsonify({"success": True, "user": user.to_dict(), "csrf_token": fresh_csrf})


@auth_api.route("/logout", methods=["POST"])
@login_required
def logout() -> Any:
    """Clear session and log sign-out."""
    user = get_current_user()
    actor_name = user.username if user else "anonymous"

    session.clear()

    AuditEngine.record_event(
        db.session,
        actor=actor_name,
        action="logout",
        target=actor_name,
        result="success",
    )

    return jsonify({"success": True, "message": "Successfully signed out."})


@auth_api.route("/me", methods=["GET"])
@login_required
def get_current_profile() -> Any:
    """Return profile details of authenticated operator."""
    user = get_current_user()
    if not user:
        return jsonify({"error": "Not authenticated", "code": 401}), 401
    return jsonify({"user": user.to_dict()})
