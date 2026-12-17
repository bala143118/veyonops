"""
VEYON OPS - Interactive Student Browser Enforcer & Watchdog.
Runs within the interactive Windows desktop session on the student PC.
Enforces:
- Windows Registry policies (URLBlocklist / URLAllowlist / InPrivateModeAvailability).
- Extension loopback IPC on http://127.0.0.1:11105.
- Active browser window title & URL detection.
- Unmanaged browser process watchdog during Strict Lock.
"""

from __future__ import annotations

import ctypes
import logging
import os
import subprocess
import threading
import time
import urllib.parse
import webbrowser
from typing import Any

logger = logging.getLogger("BrowserEnforcer")


class BrowserEnforcer:
    """Manages browser-level restriction policies, URL launching, and extension IPC."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.mode: str = "monitor"  # 'monitor' or 'strict_lock'
        self.target_url: str = ""
        self.allowed_domains: list[str] = []
        self.enforced: bool = False
        self.current_url: str = ""
        self.current_title: str = ""
        self.browser_name: str = ""
        self.last_extension_heartbeat: float = 0.0

        # Background watchdog thread for Strict Lock
        self._watchdog_active = False
        self._watchdog_thread: threading.Thread | None = None

    def get_status(self) -> dict[str, Any]:
        """Return real-time browser enforcement status."""
        with self._lock:
            active = (time.time() - self.last_extension_heartbeat) < 6.0
            # Condition 4: If Strict Lock is active but extension heartbeat is lost, enforcement is compromised
            is_enforced = self.enforced and active
            if self.mode == "strict_lock":
                enforcement_state = "LOCKED" if is_enforced else "ENFORCEMENT_FAILED"
            elif self.mode == "monitor":
                enforcement_state = "MONITORING"
            else:
                enforcement_state = "UNLOCKED"

            return {
                "online": True,
                "mode": self.mode,
                "target_url": self.target_url,
                "allowed_domains": self.allowed_domains,
                "enforced": is_enforced,
                "state": enforcement_state,
                "current_url": self.current_url,
                "current_title": self.current_title,
                "browser_name": self.browser_name or self._detect_active_browser_name(),
                "extension_active": active,
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }

    def open_url(self, url: str) -> dict[str, Any]:
        """Launch or navigate the default browser to target URL."""
        with self._lock:
            self.current_url = url
            try:
                # Open in system default browser (Edge / Chrome)
                webbrowser.open(url)
                return {"success": True, "action": "opened", "url": url}
            except Exception as exc:
                logger.error("Failed opening URL: %s", exc)
                return {"success": False, "error": str(exc)}

    def apply_policy(self, mode: str, target_url: str, allowed_domains: list[str]) -> dict[str, Any]:
        """Apply Monitor Only or Strict Lock mode."""
        clean_mode = mode.lower()
        with self._lock:
            self.mode = clean_mode
            self.target_url = target_url
            self.allowed_domains = allowed_domains or []

            if clean_mode == "strict_lock":
                # Apply Windows Registry Policies for Edge & Chrome
                success = self._apply_registry_policies(target_url, self.allowed_domains)
                self.enforced = success
                self._start_watchdog()
                # Also launch the target URL
                if target_url:
                    webbrowser.open(target_url)
                return {
                    "success": success,
                    "mode": "strict_lock",
                    "enforced": success,
                    "target_url": target_url,
                }
            else:
                # Monitor Only Mode
                self._clear_registry_policies()
                self._stop_watchdog()
                self.enforced = False
                return {
                    "success": True,
                    "mode": "monitor",
                    "enforced": False,
                    "target_url": target_url,
                }

    def unlock(self) -> dict[str, Any]:
        """Release strict lock and restore unrestricted browsing."""
        with self._lock:
            self.mode = "monitor"
            self._clear_registry_policies()
            self._stop_watchdog()
            self.enforced = False
            return {"success": True, "action": "unlocked"}

    def update_extension_heartbeat(self, data: dict[str, Any]) -> dict[str, Any]:
        """Record real-time telemetry reported by browser extension."""
        with self._lock:
            self.last_extension_heartbeat = time.time()
            self.current_url = data.get("url", self.current_url)
            self.current_title = data.get("title", self.current_title)
            self.browser_name = data.get("browser", self.browser_name)
            return {"status": "ok", "mode": self.mode}

    def _apply_registry_policies(self, target_url: str, allowed_domains: list[str]) -> bool:
        """Apply URLBlocklist and URLAllowlist in Windows Registry (HKCU/HKLM)."""
        if os.name != "nt":
            return True

        try:
            import winreg

            # Build whitelist from target URL domain and extra allowed domains
            domains = list(allowed_domains)
            parsed = urllib.parse.urlparse(target_url)
            if parsed.hostname and parsed.hostname not in domains:
                domains.append(parsed.hostname)

            # Whitelist entries formatted for Chromium / Edge enterprise policy
            allowlist = ["[*.]" + d for d in domains]
            allowlist.extend([f"https://{d}/*" for d in domains])
            allowlist.extend([f"http://{d}/*" for d in domains])

            # Apply to Current User (so standard student sessions are immediately constrained)
            for browser_key in (r"Software\Policies\Microsoft\Edge", r"Software\Policies\Google\Chrome"):
                try:
                    key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, browser_key)
                    # Block all URLs
                    block_key = winreg.CreateKey(key, "URLBlocklist")
                    winreg.SetValueEx(block_key, "1", 0, winreg.REG_SZ, "*")
                    winreg.CloseKey(block_key)

                    # Allow only target domain(s)
                    allow_key = winreg.CreateKey(key, "URLAllowlist")
                    for idx, item in enumerate(allowlist, start=1):
                        winreg.SetValueEx(allow_key, str(idx), 0, winreg.REG_SZ, item)
                    winreg.CloseKey(allow_key)

                    # Disable InPrivate / Incognito
                    winreg.SetValueEx(key, "InPrivateModeAvailability", 0, winreg.REG_DWORD, 1)
                    winreg.SetValueEx(key, "IncognitoModeAvailability", 0, winreg.REG_DWORD, 1)
                    winreg.CloseKey(key)
                except Exception as err:
                    logger.warning("Failed applying policy to %s: %s", browser_key, err)

            logger.info("Registry URL policies applied successfully for: %s", domains)
            return True
        except Exception as exc:
            logger.error("Failed setting Windows Registry policies: %s", exc)
            return False

    def _clear_registry_policies(self) -> None:
        """Remove restrictive URLBlocklist policies from registry."""
        if os.name != "nt":
            return

        try:
            import winreg

            for browser_key in (r"Software\Policies\Microsoft\Edge", r"Software\Policies\Google\Chrome"):
                try:
                    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, browser_key, 0, winreg.KEY_ALL_ACCESS)
                    try:
                        winreg.DeleteKey(key, "URLBlocklist")
                    except FileNotFoundError:
                        pass
                    try:
                        winreg.DeleteKey(key, "URLAllowlist")
                    except FileNotFoundError:
                        pass
                    try:
                        winreg.DeleteValue(key, "InPrivateModeAvailability")
                    except FileNotFoundError:
                        pass
                    try:
                        winreg.DeleteValue(key, "IncognitoModeAvailability")
                    except FileNotFoundError:
                        pass
                    winreg.CloseKey(key)
                except FileNotFoundError:
                    pass
                except Exception as err:
                    logger.warning("Failed clearing policy on %s: %s", browser_key, err)
            logger.info("Registry URL policies cleared.")
        except Exception as exc:
            logger.error("Error clearing registry policies: %s", exc)

    def _detect_active_browser_name(self) -> str:
        """Detect foreground window executable name."""
        if os.name != "nt":
            return "Web Browser"
        try:
            user32 = ctypes.windll.user32
            hwnd = user32.GetForegroundWindow()
            length = user32.GetWindowTextLengthW(hwnd)
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buf, length + 1)
            title = buf.value
            if "Edge" in title:
                return "Microsoft Edge"
            elif "Chrome" in title:
                return "Google Chrome"
            elif "Firefox" in title:
                return "Mozilla Firefox"
            return "Default Browser"
        except Exception:
            return "Default Browser"

    def _start_watchdog(self) -> None:
        """Start background thread to terminate unauthorized unmanaged browsers during strict lock."""
        self._watchdog_active = True
        if self._watchdog_thread is None or not self._watchdog_thread.is_alive():
            self._watchdog_thread = threading.Thread(target=self._watchdog_loop, daemon=True)
            self._watchdog_thread.start()

    def _stop_watchdog(self) -> None:
        self._watchdog_active = False

    def _watchdog_loop(self) -> None:
        """Periodically inspects processes to prevent unmanaged browser bypass."""
        unmanaged_browsers = {"tor.exe", "brave.exe", "opera.exe", "vivaldi.exe"}
        while self._watchdog_active:
            try:
                # Inspect running tasks on Windows
                if os.name == "nt":
                    out = subprocess.check_output(
                        ["tasklist", "/FO", "CSV", "/NH"],
                        stderr=subprocess.DEVNULL,
                        text=True,
                    )
                    for line in out.splitlines():
                        name = line.split(",")[0].strip('"').lower()
                        if name in unmanaged_browsers:
                            logger.warning("Terminating unmanaged browser during Strict Lock: %s", name)
                            subprocess.run(["taskkill", "/F", "/IM", name], capture_output=True)
            except Exception:
                pass
            time.sleep(2.0)


# Global singleton instance for agent
browser_enforcer = BrowserEnforcer()
