"""
VEYON OPS - Flask Application Factory & Core Package
"""

import os
import sys
from typing import Any

from flask import Flask, jsonify
from sqlalchemy import create_engine

from app.api import register_api_blueprints
from app.auth import init_csrf, init_host_check, init_security_headers
from app.backends.base import BaseBackend
from app.backends.fake import FakeBackend
from app.backends.windows import WindowsBackend
from app.config import Config
from app.limiter import limiter
from app.models import User, db


def _ensure_default_accounts() -> None:
    """Ensure initial admin and teacher accounts exist in database."""
    from app.auth.passwords import hash_password
    try:
        admin = db.session.query(User).filter_by(username="admin").first()
        if not admin:
            admin_pw = os.environ.get("INITIAL_ADMIN_PASSWORD", "Admin@VeyonOps2026!")
            admin = User(username="admin", pw_hash=hash_password(admin_pw), role="admin")
            db.session.add(admin)
            db.session.commit()

        teacher = db.session.query(User).filter_by(username="teacher").first()
        if not teacher:
            teacher_pw = os.environ.get("INITIAL_TEACHER_PASSWORD", "Teacher@VeyonOps2026!")
            teacher = User(username="teacher", pw_hash=hash_password(teacher_pw), role="teacher")
            db.session.add(teacher)
            db.session.commit()
    except Exception:
        db.session.rollback()


def create_app(config_class: type[Config] = Config) -> Flask:
    """Create and configure the VEYON OPS application instance."""
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    app = Flask(
        __name__,
        template_folder=os.path.join(base_dir, "web", "templates"),
        static_folder=os.path.join(base_dir, "web", "static"),
    )
    app.config.from_object(config_class)

    # 1. Initialize Database
    from sqlalchemy.pool import NullPool, StaticPool

    engine_kwargs: dict[str, Any] = {}
    uri = app.config.get("SQLALCHEMY_DATABASE_URI", "")
    if uri == "sqlite:///:memory:":
        engine_kwargs["poolclass"] = StaticPool
        engine_kwargs["connect_args"] = {"check_same_thread": False}
    elif "sqlite" in uri:
        # File-based SQLite: NullPool avoids pool exhaustion in threaded server
        engine_kwargs["poolclass"] = NullPool
        engine_kwargs["connect_args"] = {"check_same_thread": False}

    engine = create_engine(uri, **engine_kwargs)
    db.init_engine(engine)
    with app.app_context():
        db.create_all()
        if not app.config.get("TESTING", False):
            _ensure_default_accounts()

    @app.teardown_appcontext
    def shutdown_session(exception: Exception | None = None) -> None:
        """Ensure SQLAlchemy connections are returned to pool on request teardown."""
        try:
            db.session.remove()
        except Exception:
            pass

    # 2. Select Backend Adapter (Rule 1 & Rule 9)
    backend: BaseBackend
    if app.config.get("SIMULATION_MODE", False):
        backend = FakeBackend()
    elif sys.platform == "win32":
        backend = WindowsBackend()
    else:
        backend = FakeBackend()
    app.extensions["backend"] = backend

    # 3. Security initializations
    init_csrf(app)
    init_host_check(app)
    init_security_headers(app)
    limiter.init_app(app)

    # 4. Register REST API endpoints and HTML Views
    register_api_blueprints(app)
    from app.views import ui_views
    app.register_blueprint(ui_views)

    # 5. Consistent JSON Error Handlers (Section 6.10)
    @app.errorhandler(400)
    def bad_request(e: Any) -> Any:
        return jsonify({"error": "Bad Request", "code": 400, "details": str(e)}), 400

    @app.errorhandler(401)
    def unauthorized(e: Any) -> Any:
        return jsonify({"error": "Unauthorized", "code": 401, "details": str(e)}), 401

    @app.errorhandler(403)
    def forbidden(e: Any) -> Any:
        return jsonify({"error": "Forbidden", "code": 403, "details": str(e)}), 403

    @app.errorhandler(404)
    def not_found(e: Any) -> Any:
        return jsonify({"error": "Not Found", "code": 404, "details": str(e)}), 404

    @app.errorhandler(429)
    def rate_limited(e: Any) -> Any:
        return jsonify({"error": "Too Many Requests", "code": 429, "details": str(e)}), 429

    @app.errorhandler(500)
    def internal_error(e: Any) -> Any:
        return jsonify({"error": "Internal Server Error", "code": 500, "details": str(e)}), 500

    return app
