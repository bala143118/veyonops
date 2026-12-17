"""
VEYON OPS - Privileged Helper Client
Used by Flask API to request privileged actions via Named Pipe or test double server.
Flask API never performs mutations directly (Section 5).
"""

import json
import os
import sys
import uuid
from typing import Any

from helper.protocol import HelperRequest, HelperResponse


class HelperClientError(Exception):
    """Base error for helper communication."""


class HelperAuthError(HelperClientError):
    """Authentication failed between API and Helper."""


class HelperActionError(HelperClientError):
    """Helper rejected or failed an action."""


class HelperClient:
    """IPC Client for communicating with the privileged helper process."""

    def __init__(
        self,
        token: str | None = None,
        token_file: str | None = None,
        pipe_name: str | None = None,
        direct_server: Any = None,
    ) -> None:
        self.token_file = token_file or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "helper_token.txt"
        )
        self.pipe_name = pipe_name or r"\\.\pipe\veyon_ops_helper"
        self.direct_server = direct_server

        if token:
            self._token = token
        else:
            self._token = self._read_token()

    def _read_token(self) -> str:
        """Read token from secured token file."""
        if os.path.isfile(self.token_file):
            try:
                with open(self.token_file, encoding="utf-8") as f:
                    return f.read().strip()
            except OSError as err:
                raise HelperClientError(f"Cannot read helper token: {err}") from err
        # Fallback to dev/sim default if file missing
        return "development_dummy_token_at_least_32_characters_long"

    def execute_action(self, action: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Send an action request to the helper process and return the result dictionary."""
        req_id = str(uuid.uuid4())
        req = HelperRequest(
            token=self._token,
            action=action,
            params=params or {},
            request_id=req_id,
        )
        req_json = req.model_dump_json()

        # 1. Direct Server (In-process test / simulation)
        if self.direct_server is not None:
            resp_str = self.direct_server.handle_request_str(req_json)
            return self._parse_response(resp_str)

        # 2. Windows Named Pipe Transport
        if sys.platform == "win32":
            try:
                import win32file  # type: ignore[import-untyped]

                handle = win32file.CreateFile(
                    self.pipe_name,
                    win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                    0,
                    None,
                    win32file.OPEN_EXISTING,
                    0,
                    None,
                )
                try:
                    win32file.WriteFile(handle, (req_json + "\n").encode("utf-8"))
                    res, data = win32file.ReadFile(handle, 65536)
                    resp_str = data.decode("utf-8").strip()
                    return self._parse_response(resp_str)
                finally:
                    win32file.CloseHandle(handle)
            except Exception as err:
                raise HelperClientError(
                    f"Failed communicating with privileged helper on named pipe: {err}"
                ) from err

        raise HelperClientError("No transport available for helper IPC on this platform.")

    def _parse_response(self, response_json: str) -> dict[str, Any]:
        """Validate and unmarshal helper response."""
        try:
            raw = json.loads(response_json)
            resp = HelperResponse(**raw)
        except Exception as err:
            raise HelperClientError(f"Failed parsing helper response: {err}") from err

        if not resp.success:
            if resp.error and "Unauthorized" in resp.error:
                raise HelperAuthError(resp.error)
            raise HelperActionError(resp.error or "Action failed")

        return resp.result
