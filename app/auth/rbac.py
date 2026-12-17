"""
VEYON OPS - Role-Based Access Control (RBAC)
Protects endpoints with authentication and permission authorization decorators.
"""

from collections.abc import Callable
from functools import wraps
from typing import Any

from flask import g, jsonify, redirect, request, session, url_for

from app.models import User, db


def get_current_user() -> User | None:
    """Retrieve logged-in user record from session."""
    user = getattr(g, "current_user", None)
    if isinstance(user, User):
        return user

    user_id = session.get("user_id")
    if not user_id:
        g.current_user = None
        return None

    db_user: User | None = db.session.get(User, user_id)
    g.current_user = db_user
    return db_user


def login_required(f: Callable[..., Any]) -> Callable[..., Any]:
    """Ensure an active authenticated session exists."""
    @wraps(f)
    def decorated_function(*args: Any, **kwargs: Any) -> Any:
        user = get_current_user()
        if user is None:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required", "code": 401}), 401
            return redirect(url_for("ui_views.login_view"))
        return f(*args, **kwargs)

    return decorated_function


def roles_accepted(*roles: str) -> Callable[..., Any]:
    """Ensure authenticated user holds at least one of the required roles."""
    def decorator(f: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(f)
        def decorated_function(*args: Any, **kwargs: Any) -> Any:
            user = get_current_user()
            if user is None:
                if request.path.startswith("/api/"):
                    return jsonify({"error": "Authentication required", "code": 401}), 401
                return redirect(url_for("ui_views.login_view"))

            if user.role not in roles:
                if request.path.startswith("/api/"):
                    return (
                        jsonify({
                            "error": "Forbidden: insufficient permissions for this operation",
                            "code": 403,
                            "required_roles": list(roles),
                            "current_role": user.role,
                        }),
                        403,
                    )
                return "Forbidden: Insufficient privileges.", 403

            return f(*args, **kwargs)

        return decorated_function

    return decorator
