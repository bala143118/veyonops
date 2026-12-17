from flask import current_app

from .base import BaseBackend
from .fake import FakeBackend
from .windows import WindowsBackend


def get_backend() -> BaseBackend:
    """Retrieve the registered BaseBackend instance from current_app."""
    backend = current_app.extensions.get("backend")
    if not isinstance(backend, BaseBackend):
        raise RuntimeError("Backend adapter not initialized")
    return backend


__all__ = ["BaseBackend", "FakeBackend", "WindowsBackend", "get_backend"]
