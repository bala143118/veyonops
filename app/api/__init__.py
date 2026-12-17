"""
VEYON OPS - API Blueprints Registration
"""

from flask import Flask

from .audit import audit_api
from .auth import auth_api
from .fleet import fleet_api
from .health import health_api
from .keys import keys_api
from .remote_desktop import remote_desktop_api
from .reports import reports_api
from .snapshots import snapshots_api
from .system import system_api
from .website_control import website_control_api


def register_api_blueprints(app: Flask) -> None:
    """Register all modular REST API blueprints."""
    app.register_blueprint(auth_api)
    app.register_blueprint(fleet_api)
    app.register_blueprint(health_api)
    app.register_blueprint(keys_api)
    app.register_blueprint(audit_api)
    app.register_blueprint(snapshots_api)
    app.register_blueprint(reports_api)
    app.register_blueprint(system_api)
    app.register_blueprint(remote_desktop_api)
    app.register_blueprint(website_control_api)
