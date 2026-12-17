"""
VEYON OPS - Privileged Helper Process Server
Exposes an IPC endpoint (Named Pipe on Windows, Loopback Socket for tests/dev).
Enforces:
1. Token-based authentication (high-entropy secret with SYSTEM/Administrator ACL).
2. Strict whitelist of approved actions only.
3. Typed Pydantic parameter validation for every action.
4. Delegation to backend adapter with zero direct shell access.
"""

import contextlib
import importlib
import json
import os
import secrets
import sys
import threading

from pydantic import ValidationError

from app.backends.base import BaseBackend
from app.backends.fake import FakeBackend
from app.backends.windows import WindowsBackend
from helper.protocol import (
    ACTION_PARAM_SCHEMAS,
    WHITELISTED_ACTIONS,
    HelperRequest,
    HelperResponse,
)

DEFAULT_TOKEN_FILE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "helper_token.txt"
)
DEFAULT_PIPE_NAME = r"\\.\pipe\veyon_ops_helper"


def set_strict_token_acl(file_path: str) -> None:
    """Apply strict OS-level permissions restricting token access to Administrators/SYSTEM."""
    if sys.platform == "win32":
        try:
            import win32con  # type: ignore[import-untyped]
            import win32security  # type: ignore[import-untyped]

            # Get SYSTEM and Administrators SIDs
            system_sid = win32security.CreateWellKnownSid(win32security.WinBuiltinSystemSid)
            admin_sid = win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid)

            # Create empty DACL
            dacl = win32security.ACL()
            dacl.AddAccessAllowedAce(win32security.ACL_REVISION, win32con.GENERIC_ALL, system_sid)
            dacl.AddAccessAllowedAce(win32security.ACL_REVISION, win32con.GENERIC_ALL, admin_sid)

            # Apply Security Descriptor to token file
            sd = win32security.SECURITY_DESCRIPTOR()
            sd.SetSecurityDescriptorDacl(1, dacl, 0)
            win32security.SetFileSecurity(
                file_path, win32security.DACL_SECURITY_INFORMATION, sd
            )
        except Exception:
            # Fallback if pywin32 ACL fails or in dev mode
            with contextlib.suppress(OSError):
                os.chmod(file_path, 0o600)
    else:
        with contextlib.suppress(OSError):
            os.chmod(file_path, 0o600)


class HelperServer:
    """Privileged Helper IPC Server."""

    def __init__(
        self,
        backend: BaseBackend | None = None,
        token_file: str | None = None,
        pipe_name: str | None = None,
    ) -> None:
        self.token_file = token_file or DEFAULT_TOKEN_FILE
        self.pipe_name = pipe_name or DEFAULT_PIPE_NAME
        self.token = self._load_or_generate_token()

        if backend:
            self.backend = backend
        elif os.environ.get("VEYON_SIMULATION", "0") in ("1", "true") or sys.platform != "win32":
            self.backend = FakeBackend()
        else:
            self.backend = WindowsBackend()

        self._running = False
        self._server_thread: threading.Thread | None = None

    def _load_or_generate_token(self) -> str:
        """Load persistent token or generate new high-entropy secret."""
        if os.path.isfile(self.token_file):
            with contextlib.suppress(OSError):
                with open(self.token_file, encoding="utf-8") as f:
                    tok = f.read().strip()
                if len(tok) >= 32:
                    return tok

        # Generate new 32-byte (64-char hex) token
        new_token = secrets.token_hex(32)
        os.makedirs(os.path.dirname(os.path.abspath(self.token_file)), exist_ok=True)
        with open(self.token_file, "w", encoding="utf-8") as f:
            f.write(new_token)

        set_strict_token_acl(self.token_file)
        return new_token

    def handle_request_str(self, request_json: str) -> str:
        """Process incoming JSON string, validate, execute, and return serialized response."""
        try:
            raw = json.loads(request_json)
        except Exception as err:
            resp = HelperResponse(
                success=False,
                action="unknown",
                error=f"Invalid JSON format: {err}",
                request_id="none",
            )
            return resp.model_dump_json()

        try:
            req = HelperRequest(**raw)
        except ValidationError as err:
            req_id = raw.get("request_id", "unknown") if isinstance(raw, dict) else "unknown"
            act = raw.get("action", "unknown") if isinstance(raw, dict) else "unknown"
            resp = HelperResponse(
                success=False,
                action=str(act),
                error=f"Request validation failed: {err}",
                request_id=str(req_id),
            )
            return resp.model_dump_json()

        # 1. Authenticate token using constant-time comparison
        if not secrets.compare_digest(req.token, self.token):
            resp = HelperResponse(
                success=False,
                action=req.action,
                error="Unauthorized: Invalid helper token.",
                request_id=req.request_id,
            )
            return resp.model_dump_json()

        # 2. Check whitelist (enforced also by schema, double defense)
        if req.action not in WHITELISTED_ACTIONS:
            resp = HelperResponse(
                success=False,
                action=req.action,
                error=f"Forbidden: Action '{req.action}' not in whitelist.",
                request_id=req.request_id,
            )
            return resp.model_dump_json()

        # 3. Validate typed action parameters
        param_schema = ACTION_PARAM_SCHEMAS.get(req.action)
        if param_schema:
            try:
                validated_params = param_schema(**req.params)
                params_dict = validated_params.model_dump()
            except ValidationError as err:
                resp = HelperResponse(
                    success=False,
                    action=req.action,
                    error=f"Parameter validation failed for action '{req.action}': {err}",
                    request_id=req.request_id,
                )
                return resp.model_dump_json()
        else:
            params_dict = req.params

        # 4. Dispatch to dedicated action module
        try:
            action_module = importlib.import_module(f"helper.actions.{req.action}")
            result = action_module.execute(params_dict, self.backend)
            resp = HelperResponse(
                success=result.get("success", True),
                action=req.action,
                result=result,
                request_id=req.request_id,
            )
            return resp.model_dump_json()
        except Exception as err:
            resp = HelperResponse(
                success=False,
                action=req.action,
                error=f"Action execution error: {err}",
                request_id=req.request_id,
            )
            return resp.model_dump_json()
