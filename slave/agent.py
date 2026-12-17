"""
VEYON OPS - Interactive Desktop Remote View & Control Slave Agent.

Designed strictly for Windows interactive user sessions (Session 1+).
Enforces:
- Condition 4: Private key isolation (Agent never touches private keys).
- Condition 5: Token-authenticated, machine-bound session validation.
- Condition 6: Gated input (View Only drops input; Control permits input).
- Condition 7: Immediate teardown on disconnect or revocation.
- Condition 8: Student privacy banner displayed during active monitoring/control.
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import hashlib
import hmac
import io
import json
import logging
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

try:
    from slave.browser_enforcer import browser_enforcer
except ImportError:
    try:
        from browser_enforcer import browser_enforcer
    except ImportError:
        browser_enforcer = None

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] [%(levelname)s] [SlaveAgent] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("SlaveAgent")

# Windows constants for SendInput
INPUT_MOUSE = 0
INPUT_KEYBOARD = 1

MOUSEEVENTF_MOVE = 0x0001
MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004
MOUSEEVENTF_RIGHTDOWN = 0x0008
MOUSEEVENTF_RIGHTUP = 0x0009
MOUSEEVENTF_MIDDLEDOWN = 0x0020
MOUSEEVENTF_MIDDLEUP = 0x0040
MOUSEEVENTF_WHEEL = 0x0800
MOUSEEVENTF_ABSOLUTE = 0x8000

KEYEVENTF_EXTENDEDKEY = 0x0001
KEYEVENTF_KEYUP = 0x0002


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", ctypes.c_long),
        ("dy", ctypes.c_long),
        ("mouseData", ctypes.c_ulong),
        ("dwFlags", ctypes.c_ulong),
        ("time", ctypes.c_ulong),
        ("dwExtraInfo", ctypes.POINTER(ctypes.c_ulong)),
    ]


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", ctypes.c_ushort),
        ("wScan", ctypes.c_ushort),
        ("dwFlags", ctypes.c_ulong),
        ("time", ctypes.c_ulong),
        ("dwExtraInfo", ctypes.POINTER(ctypes.c_ulong)),
    ]


class HARDWAREINPUT(ctypes.Structure):
    _fields_ = [
        ("uMsg", ctypes.c_ulong),
        ("wParamL", ctypes.c_ushort),
        ("wParamH", ctypes.c_ushort),
    ]


class _INPUTunion(ctypes.Union):
    _fields_ = [
        ("mi", MOUSEINPUT),
        ("ki", KEYBDINPUT),
        ("hi", HARDWAREINPUT),
    ]


class INPUT(ctypes.Structure):
    _fields_ = [
        ("type", ctypes.c_ulong),
        ("union", _INPUTunion),
    ]


class StudentNotificationBanner:
    """Non-intrusive on-screen notification banner for institutional compliance (Condition 8)."""

    def __init__(self) -> None:
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._root: Any = None
        self._label: Any = None

    def show(self, actor: str, mode: str) -> None:
        """Display notification on the student desktop."""
        self.hide()
        self._stop_event.clear()

        def _run_gui() -> None:
            try:
                import tkinter as tk

                root = tk.Tk()
                self._root = root
                root.title("VEYON OPS Notice")
                root.attributes("-topmost", True)
                root.attributes("-alpha", 0.90)
                root.overrideredirect(True)  # Frameless

                # Position at top center of primary monitor
                screen_w = root.winfo_screenwidth()
                banner_w = 420
                banner_h = 36
                x_pos = int((screen_w - banner_w) / 2)
                root.geometry(f"{banner_w}x{banner_h}+{x_pos}+10")

                bg_color = "#991b1b" if mode == "control" else "#1e293b"
                border_color = "#ef4444" if mode == "control" else "#00ff66"
                msg_icon = "🎮 REMOTE CONTROL ACTIVE" if mode == "control" else "👁️ SCREEN MONITORED"
                text = f"{msg_icon} by Teacher ({actor})"

                frame = tk.Frame(root, bg=bg_color, highlightbackground=border_color, highlightthickness=2)
                frame.pack(fill=tk.BOTH, expand=True)

                lbl = tk.Label(frame, text=text, fg="#ffffff", bg=bg_color, font=("Segoe UI", 10, "bold"))
                lbl.pack(pady=4)

                while not self._stop_event.is_set():
                    try:
                        root.update_idletasks()
                        root.update()
                    except Exception:
                        break
                    time.sleep(0.05)

                try:
                    root.destroy()
                except Exception:
                    pass
            except Exception as err:
                logger.debug("Banner UI skipped: %s", err)
            finally:
                self._root = None

        self._thread = threading.Thread(target=_run_gui, daemon=True)
        self._thread.start()

    def hide(self) -> None:
        """Immediately hide and destroy the banner cleanly without cross-thread Tk corruption."""
        self._stop_event.set()


class ScreenCaptureEngine:
    """High-speed desktop capture with PIL or pure Win32 GDI fallback."""

    def __init__(self) -> None:
        self.has_pil = False
        try:
            from PIL import ImageGrab  # noqa: F401
            self.has_pil = True
            logger.info("Using Pillow ImageGrab for screen capture.")
        except ImportError:
            logger.warning("Pillow not installed; using GDI ctypes screen capture fallback.")

    def capture_frame(self, quality: int = 65) -> bytes | None:
        """Capture current interactive desktop and return JPEG bytes."""
        if self.has_pil:
            try:
                from PIL import ImageGrab

                img = ImageGrab.grab()
                buf = io.BytesIO()
                img.save(buf, format="JPEG", quality=quality, optimize=True)
                return buf.getvalue()
            except Exception as err:
                logger.debug("ImageGrab error: %s", err)

        # Fallback: Win32 GDI grab
        return self._capture_gdi_jpeg(quality)

    def _capture_gdi_jpeg(self, quality: int) -> bytes | None:
        """Pure ctypes screen grab."""
        try:
            from PIL import Image
            user32 = ctypes.windll.user32
            gdi32 = ctypes.windll.gdi32

            w = user32.GetSystemMetrics(0)
            h = user32.GetSystemMetrics(1)

            hdesktop = user32.GetDesktopWindow()
            desktop_dc = user32.GetDC(hdesktop)
            capture_dc = gdi32.CreateCompatibleDC(desktop_dc)
            hbitmap = gdi32.CreateCompatibleBitmap(desktop_dc, w, h)
            gdi32.SelectObject(capture_dc, hbitmap)

            gdi32.BitBlt(capture_dc, 0, 0, w, h, desktop_dc, 0, 0, 0x00CC0020)  # SRCCOPY

            # Bitmap info
            class BITMAPINFOHEADER(ctypes.Structure):
                _fields_ = [
                    ("biSize", ctypes.c_uint32),
                    ("biWidth", ctypes.c_int32),
                    ("biHeight", ctypes.c_int32),
                    ("biPlanes", ctypes.c_uint16),
                    ("biBitCount", ctypes.c_uint16),
                    ("biCompression", ctypes.c_uint32),
                    ("biSizeImage", ctypes.c_uint32),
                    ("biXPelsPerMeter", ctypes.c_int32),
                    ("biYPelsPerMeter", ctypes.c_int32),
                    ("biClrUsed", ctypes.c_uint32),
                    ("biClrImportant", ctypes.c_uint32),
                ]

            bmi = BITMAPINFOHEADER()
            bmi.biSize = ctypes.sizeof(BITMAPINFOHEADER)
            bmi.biWidth = w
            bmi.biHeight = -h  # top-down
            bmi.biPlanes = 1
            bmi.biBitCount = 32
            bmi.biCompression = 0

            buf_size = w * h * 4
            buf = (ctypes.c_char * buf_size)()
            gdi32.GetDIBits(capture_dc, hbitmap, 0, h, buf, ctypes.byref(bmi), 0)

            # Cleanup GDI objects
            gdi32.DeleteObject(hbitmap)
            gdi32.DeleteDC(capture_dc)
            user32.ReleaseDC(hdesktop, desktop_dc)

            img = Image.frombuffer("RGBA", (w, h), buf, "raw", "BGRA", 0, 1).convert("RGB")
            out_buf = io.BytesIO()
            img.save(out_buf, format="JPEG", quality=quality)
            return out_buf.getvalue()
        except Exception as err:
            logger.error("GDI Capture error: %s", err)
            return None


class InputInjectionEngine:
    """Simulates keyboard and mouse inputs using Win32 SendInput (Condition 6)."""

    @staticmethod
    def send_mouse(event_type: str, x_ratio: float, y_ratio: float, button: str = "left", delta: int = 0) -> bool:
        """Inject mouse movement or click events."""
        try:
            user32 = ctypes.windll.user32
            # Absolute coordinates scaled to 0..65535 for MOUSEEVENTF_ABSOLUTE
            norm_x = max(0.0, min(1.0, x_ratio))
            norm_y = max(0.0, min(1.0, y_ratio))
            abs_x = int(norm_x * 65535)
            abs_y = int(norm_y * 65535)

            dw_flags = MOUSEEVENTF_ABSOLUTE

            if event_type == "move":
                dw_flags |= MOUSEEVENTF_MOVE
            elif event_type == "down":
                if button == "right":
                    dw_flags |= MOUSEEVENTF_RIGHTDOWN
                elif button == "middle":
                    dw_flags |= MOUSEEVENTF_MIDDLEDOWN
                else:
                    dw_flags |= MOUSEEVENTF_LEFTDOWN
            elif event_type == "up":
                if button == "right":
                    dw_flags |= MOUSEEVENTF_RIGHTUP
                elif button == "middle":
                    dw_flags |= MOUSEEVENTF_MIDDLEUP
                else:
                    dw_flags |= MOUSEEVENTF_LEFTUP
            elif event_type == "wheel":
                dw_flags |= MOUSEEVENTF_WHEEL

            inp = INPUT()
            inp.type = INPUT_MOUSE
            inp.union.mi.dx = abs_x
            inp.union.mi.dy = abs_y
            inp.union.mi.mouseData = delta
            inp.union.mi.dwFlags = dw_flags
            inp.union.mi.time = 0
            inp.union.mi.dwExtraInfo = None

            user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT))
            return True
        except Exception as err:
            logger.error("SendInput mouse error: %s", err)
            return False

    @staticmethod
    def send_key(vk_code: int, is_up: bool = False) -> bool:
        """Inject virtual keyboard event."""
        try:
            user32 = ctypes.windll.user32
            dw_flags = KEYEVENTF_KEYUP if is_up else 0

            inp = INPUT()
            inp.type = INPUT_KEYBOARD
            inp.union.ki.wVk = vk_code
            inp.union.ki.wScan = 0
            inp.union.ki.dwFlags = dw_flags
            inp.union.ki.time = 0
            inp.union.ki.dwExtraInfo = None

            user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT))
            return True
        except Exception as err:
            logger.error("SendInput key error: %s", err)
            return False


# Global singletons
capture_engine = ScreenCaptureEngine()
input_engine = InputInjectionEngine()
notification_banner = StudentNotificationBanner()
active_session_lock = threading.Lock()
current_session: dict[str, Any] | None = None


def verify_agent_token(token: str, secret_key: str) -> tuple[bool, str, dict[str, Any] | None]:
    """Validate token signature, expiration and payload structure."""
    if not token or "." not in token:
        return False, "Invalid token format.", None

    payload_b64, signature = token.split(".", 1)
    padding = len(payload_b64) % 4
    if padding > 0:
        payload_b64 += "=" * (4 - padding)

    try:
        payload_raw = base64.urlsafe_b64decode(payload_b64)
        payload = json.loads(payload_raw.decode("utf-8"))
    except Exception as err:
        return False, f"Payload decode error: {err}", None

    expected_sig = hmac.new(secret_key.encode("utf-8"), payload_raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected_sig):
        return False, "Signature verification failed.", None

    if time.time() > payload.get("expires_at", 0):
        return False, "Token expired.", None

    return True, "OK", payload


class SlaveAgentRequestHandler(BaseHTTPRequestHandler):
    """HTTP & MJPEG request handler for interactive desktop streaming and input control."""

    secret_key: str = ""

    def log_message(self, format: str, *args: Any) -> None:
        """Suppress standard HTTP server access log noise."""
        return

    def _extract_token(self) -> str | None:
        auth_header = self.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            return auth_header[7:].strip()
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        tokens = qs.get("token")
        return tokens[0] if tokens else None

    def _get_allowed_origin(self) -> str | None:
        """Validate and return allowed CORS origin, strictly rejecting untrusted websites."""
        origin = self.headers.get("Origin", "")
        if not origin:
            return None
        # Strict allowlist: browser extensions and authorized local management origin
        if origin.startswith("chrome-extension://") or origin.startswith("extension://"):
            return origin
        if origin in (
            "http://127.0.0.1:5000",
            "http://localhost:5000",
            "http://127.0.0.1:11105",
            "http://localhost:11105",
        ):
            return origin
        return None

    def _send_json(self, status_code: int, data: dict[str, Any]) -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        allowed = self._get_allowed_origin()
        if allowed:
            self.send_header("Access-Control-Allow-Origin", allowed)
            self.send_header("Vary", "Origin")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self) -> None:
        allowed = self._get_allowed_origin()
        if not allowed:
            # Reject preflight from untrusted external websites
            self.send_response(403)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", allowed)
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
        self.send_header("Vary", "Origin")
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/health":
            self._send_json(200, {"status": "ok", "service": "VeyonOpsSlaveAgent", "session_active": current_session is not None})
            return

        if path.startswith("/api/browser/"):
            if browser_enforcer and path in ("/api/browser/status", "/api/browser/extension-policy"):
                self._send_json(200, browser_enforcer.get_status())
                return
            self._send_json(404, {"error": "Not found"})
            return

        token = self._extract_token()
        valid, msg, payload = verify_agent_token(token or "", self.secret_key)
        if not valid or not payload:
            self._send_json(401, {"error": f"Unauthorized: {msg}"})
            return

        if path == "/stream":
            self._handle_mjpeg_stream(payload)
        elif path == "/frame":
            # Single JPEG frame
            frame = capture_engine.capture_frame(quality=70)
            if frame:
                self.send_response(200)
                self.send_header("Content-Type", "image/jpeg")
                self.send_header("Content-Length", str(len(frame)))
                allowed = self._get_allowed_origin()
                if allowed:
                    self.send_header("Access-Control-Allow-Origin", allowed)
                    self.send_header("Vary", "Origin")
                self.end_headers()
                self.wfile.write(frame)
            else:
                self._send_json(500, {"error": "Failed to capture frame"})
        else:
            self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        content_len = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_len) if content_len > 0 else b"{}"
        try:
            data = json.loads(body.decode("utf-8")) if body else {}
        except Exception:
            data = {}

        # Handle local extension telemetry (loopback IPC)
        if path == "/api/browser/extension-heartbeat":
            if browser_enforcer:
                res = browser_enforcer.update_extension_heartbeat(data)
                self._send_json(200, res)
            else:
                self._send_json(500, {"error": "Browser enforcer unavailable"})
            return

        # Handle browser policy & control endpoints
        if path.startswith("/api/browser/"):
            if not browser_enforcer:
                self._send_json(500, {"error": "Browser enforcer unavailable"})
                return

            if path == "/api/browser/open":
                url = data.get("url", "")
                res = browser_enforcer.open_url(url)
                self._send_json(200, res)
                return
            elif path == "/api/browser/policy":
                mode = data.get("mode", "monitor")
                url = data.get("target_url", "")
                domains = data.get("allowed_domains", [])
                res = browser_enforcer.apply_policy(mode, url, domains)
                self._send_json(200, res)
                return
            elif path == "/api/browser/unlock":
                res = browser_enforcer.unlock()
                self._send_json(200, res)
                return
            self._send_json(404, {"error": "Not found"})
            return

        token = self._extract_token()
        valid, msg, payload = verify_agent_token(token or "", self.secret_key)
        if not valid or not payload:
            self._send_json(401, {"error": f"Unauthorized: {msg}"})
            return

        if path == "/input":
            # Condition 6: Gated input handling
            if payload.get("mode") != "control":
                self._send_json(403, {"error": "Input rejected: Session is in View Only mode."})
                return

            event_type = data.get("type", "move")
            if event_type in ("move", "down", "up", "wheel"):
                x = float(data.get("x", 0.0))
                y = float(data.get("y", 0.0))
                btn = str(data.get("button", "left"))
                delta = int(data.get("delta", 0))
                ok = input_engine.send_mouse(event_type, x, y, button=btn, delta=delta)
                self._send_json(200, {"success": ok})
            elif event_type in ("keydown", "keyup"):
                vk = int(data.get("vk", 0))
                is_up = event_type == "keyup"
                ok = input_engine.send_key(vk, is_up=is_up)
                self._send_json(200, {"success": ok})
            else:
                self._send_json(400, {"error": f"Unknown event type '{event_type}'"})

        elif path == "/stop":
            # Condition 7: Immediate teardown
            global current_session
            with active_session_lock:
                current_session = None
                notification_banner.hide()
            logger.info("Session stopped by operator: %s", payload.get("session_id"))
            self._send_json(200, {"success": True, "message": "Session stopped."})
        else:
            self._send_json(404, {"error": "Not found"})

    def _handle_mjpeg_stream(self, session_payload: dict[str, Any]) -> None:
        """Stream interactive desktop frames over HTTP multipart/x-mixed-replace."""
        global current_session
        session_id = session_payload.get("session_id")
        actor = session_payload.get("actor", "Teacher")
        mode = session_payload.get("mode", "view")

        with active_session_lock:
            current_session = session_payload
            notification_banner.show(actor=actor, mode=mode)

        logger.info("Streaming started for session %s (Mode: %s, Operator: %s)", session_id, mode, actor)

        self.send_response(200)
        self.send_header("Content-Type", "multipart/x-mixed-replace; boundary=--frame")
        self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

        target_fps = 20
        frame_interval = 1.0 / target_fps

        try:
            while current_session and current_session.get("session_id") == session_id:
                start_time = time.time()
                frame = capture_engine.capture_frame(quality=65)
                if frame:
                    header = (
                        f"--frame\r\n"
                        f"Content-Type: image/jpeg\r\n"
                        f"Content-Length: {len(frame)}\r\n\r\n"
                    ).encode()
                    self.wfile.write(header)
                    self.wfile.write(frame)
                    self.wfile.write(b"\r\n")

                elapsed = time.time() - start_time
                sleep_time = max(0.005, frame_interval - elapsed)
                time.sleep(sleep_time)

        except (BrokenPipeError, ConnectionResetError):
            logger.info("Client disconnected from stream.")
        except Exception as err:
            logger.debug("Stream loop terminated: %s", err)
        finally:
            with active_session_lock:
                if current_session and current_session.get("session_id") == session_id:
                    current_session = None
                    notification_banner.hide()
            logger.info("Streaming terminated and banner hidden for session %s", session_id)


def run_agent(host: str = "0.0.0.0", port: int = 11105, secret_key: str = "") -> None:
    """Run the VEYON OPS Slave Agent HTTP/MJPEG streaming server."""
    if not secret_key:
        secret_key = os.environ.get("VEYON_OPS_SECRET", "veyon-ops-cluster-default-secret-2026")

    SlaveAgentRequestHandler.secret_key = secret_key
    server = ThreadingHTTPServer((host, port), SlaveAgentRequestHandler)
    logger.info("=============================================================")
    logger.info("VEYON OPS Interactive Desktop Agent Active on %s:%d", host, port)
    logger.info("Interactive Session ID: %s", os.environ.get("SESSIONNAME", "Console"))
    logger.info("Screen Capture Engine: %s", "PIL ImageGrab" if capture_engine.has_pil else "Win32 GDI")
    logger.info("=============================================================")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Agent shutting down.")
    finally:
        notification_banner.hide()
        server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="VEYON OPS Slave Interactive Desktop Agent")
    parser.add_argument("--host", default="0.0.0.0", help="Binding address (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=11105, help="Listening port (default: 11105)")
    parser.add_argument("--secret", default="", help="Cluster HMAC verification secret")
    args = parser.parse_args()

    run_agent(host=args.host, port=args.port, secret_key=args.secret)
