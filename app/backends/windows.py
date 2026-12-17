"""
VEYON OPS - Real Windows Backend Adapter
Interacts directly with Windows subsystem, registry, services, and veyon-cli.
Enforces Rule 2: NEVER use shell=True. Always use argument lists.
Enforces Rule 8: Verified CLI syntax and registry names only.
"""

import contextlib
import os
import re
import shutil
import socket
import subprocess  # nosec B404
import time
from typing import Any

try:
    import winreg
except ImportError:
    winreg = None  # type: ignore[assignment]  # Non-Windows fallback for cross-platform development

from .base import BaseBackend


class WindowsBackend(BaseBackend):
    """Real Windows implementation using verified CLI tools, registry, and sockets."""

    DEFAULT_VEYON_PATH = r"C:\Program Files\Veyon\veyon-cli.exe"

    def __init__(self, cli_path: str | None = None) -> None:
        self._is_simulation = False
        self.cli_path = cli_path or self._locate_cli()

    @property
    def is_simulation(self) -> bool:
        return False

    def _locate_cli(self) -> str:
        which_path = shutil.which("veyon-cli")
        if which_path and os.path.isfile(which_path):
            return which_path
        if os.path.isfile(self.DEFAULT_VEYON_PATH):
            return self.DEFAULT_VEYON_PATH
        return "veyon-cli"

    def _run_cmd(
        self, args: list[str], timeout: float = 15.0
    ) -> tuple[int, str, str]:
        """Execute a command without shell=True, returning (exit_code, stdout, stderr)."""
        try:
            res = subprocess.run(  # nosec B603
                args,
                shell=False,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            return res.returncode, res.stdout.strip(), res.stderr.strip()
        except subprocess.TimeoutExpired:
            return -1, "", "Command timed out"
        except FileNotFoundError as err:
            return 127, "", f"Executable not found: {err}"
        except Exception as err:
            return 1, "", str(err)

    def get_service_status(self, service_name: str = "VeyonService") -> dict[str, Any]:
        """Query service status using sc.exe (native Windows service controller)."""
        code, out, _ = self._run_cmd(["sc.exe", "query", service_name])
        if code != 0:
            return {
                "name": service_name,
                "status": "not_installed",
                "exists": False,
                "startup_type": "unknown",
            }

        status = "stopped"
        if "RUNNING" in out:
            status = "running"
        elif "PAUSED" in out:
            status = "paused"
        elif "STOP_PENDING" in out or "START_PENDING" in out:
            status = "transitioning"

        qc_code, qc_out, _ = self._run_cmd(["sc.exe", "qc", service_name])
        startup_type = "unknown"
        if qc_code == 0:
            if "AUTO_START" in qc_out:
                startup_type = "automatic"
            elif "DEMAND_START" in qc_out:
                startup_type = "manual"
            elif "DISABLED" in qc_out:
                startup_type = "disabled"

        return {
            "name": service_name,
            "status": status,
            "exists": True,
            "startup_type": startup_type,
        }

    def ensure_service(
        self,
        service_name: str = "VeyonService",
        state: str = "running",
        startup: str = "automatic",
    ) -> dict[str, Any]:
        cur = self.get_service_status(service_name)
        if not cur["exists"]:
            return {"success": False, "error": f"Service {service_name} is not installed"}

        changed = False
        # Ensure startup type
        sc_startup_map = {"automatic": "auto", "manual": "demand", "disabled": "disabled"}
        if startup in sc_startup_map and cur["startup_type"] != startup:
            code, _, err = self._run_cmd(["sc.exe", "config", service_name, f"start={sc_startup_map[startup]}"])
            if code == 0:
                changed = True
            else:
                return {"success": False, "error": f"Failed to set startup type: {err}"}

        # Ensure state
        if state == "running" and cur["status"] != "running":
            code, _, err = self._run_cmd(["sc.exe", "start", service_name])
            if code == 0 or "already running" in err.lower():
                changed = True
            else:
                return {"success": False, "error": f"Failed to start service: {err}"}
        elif state == "stopped" and cur["status"] == "running":
            code, _, err = self._run_cmd(["sc.exe", "stop", service_name])
            if code == 0:
                changed = True
            else:
                return {"success": False, "error": f"Failed to stop service: {err}"}

        updated = self.get_service_status(service_name)
        return {"success": True, "changed": changed, "service": updated}

    def restart_service(self, service_name: str = "VeyonService") -> dict[str, Any]:
        self._run_cmd(["sc.exe", "stop", service_name])
        time.sleep(1.0)
        code, out, err = self._run_cmd(["sc.exe", "start", service_name])
        status = self.get_service_status(service_name)
        return {"success": code == 0, "output": out, "error": err, "service": status}

    def ensure_firewall_rule(
        self,
        rule_name: str = "Veyon-Server-11100",
        port: int = 11100,
        protocol: str = "TCP",
        subnet: str = "127.0.0.1/32",
        action: str = "allow",
    ) -> dict[str, Any]:
        if subnet.lower() in ("any", "*", "0.0.0.0/0", "internet"):
            raise ValueError("Firewall rule must be scoped to a specific subnet, never 'Any'.")

        # Query existing rule
        code, out, _ = self._run_cmd(
            ["netsh.exe", "advfirewall", "firewall", "show", "rule", f"name={rule_name}"]
        )
        if code == 0 and "No rules match" not in out:
            # Rule exists, delete to ensure clean configuration
            self._run_cmd(["netsh.exe", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"])

        # Add rule
        add_args = [
            "netsh.exe",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={rule_name}",
            "dir=in",
            f"action={action}",
            f"protocol={protocol}",
            f"localport={port}",
            f"remoteip={subnet}",
            "enable=yes",
        ]
        add_code, add_out, add_err = self._run_cmd(add_args)
        if add_code != 0:
            return {"success": False, "error": add_err or add_out}

        return {
            "success": True,
            "rule": {
                "name": rule_name,
                "port": port,
                "protocol": protocol,
                "subnet": subnet,
                "action": action,
            },
        }

    def ensure_sas_policy(self, value: int = 1) -> dict[str, Any]:
        """Ensure SoftwareSASGeneration registry value under System policies."""
        if winreg is None:
            return {"success": False, "error": "winreg is not available on this platform"}

        path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
        try:
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE)
        except FileNotFoundError:
            try:
                key = winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, path)
            except PermissionError as err:
                return {"success": False, "error": f"Access denied creating registry key: {err}"}
        except PermissionError as err:
            return {"success": False, "error": f"Access denied opening registry key: {err}"}

        try:
            cur_val, _ = winreg.QueryValueEx(key, "SoftwareSASGeneration")
        except FileNotFoundError:
            cur_val = None

        changed = cur_val != value
        try:
            winreg.SetValueEx(key, "SoftwareSASGeneration", 0, winreg.REG_DWORD, int(value))
        except Exception as err:
            winreg.CloseKey(key)
            return {"success": False, "error": str(err)}

        winreg.CloseKey(key)
        return {"success": True, "changed": changed, "sas_policy": value}

    def create_keypair(self, key_name: str) -> dict[str, Any]:
        if not key_name.isalpha():
            raise ValueError("Key name must contain only letters (a-z, A-Z)")
        code, out, err = self._run_cmd([self.cli_path, "authkeys", "create", key_name])
        if code != 0:
            return {"success": False, "error": err or out}
        return {"success": True, "key_name": key_name, "message": out}

    def export_public_key(self, key_name: str, dest_path: str) -> dict[str, Any]:
        code, out, err = self._run_cmd(
            [self.cli_path, "authkeys", "export", f"{key_name}/public", dest_path]
        )
        if code != 0:
            return {"success": False, "error": err or out}
        return {"success": True, "key_name": key_name, "dest_path": dest_path}

    def import_public_key(self, key_name: str, src_path: str) -> dict[str, Any]:
        code, out, err = self._run_cmd(
            [self.cli_path, "authkeys", "import", f"{key_name}/public", src_path]
        )
        if code != 0:
            return {"success": False, "error": err or out}
        return {"success": True, "key_name": key_name, "src_path": src_path}

    def list_keys(self) -> list[dict[str, Any]]:
        code, out, _ = self._run_cmd([self.cli_path, "authkeys", "list", "details"])
        if code != 0:
            return []
        keys = []
        for line in out.splitlines():
            # Match table row e.g. | teacher | public | e00fc15be972000a | BUILTIN\Administrators |
            parts = [p.strip() for p in line.split("|")]
            if len(parts) >= 5 and parts[1] not in ("NAME", ""):
                keys.append(
                    {
                        "name": parts[1],
                        "type": parts[2],
                        "pair_id": parts[3],
                        "access_group": parts[4],
                    }
                )
        return keys

    def find_private_keys(self, scan_path: str | None = None) -> list[dict[str, Any]]:
        """Identify any private key files present locally. Returns metadata only."""
        found: list[dict[str, Any]] = []
        # Check CLI table first
        keys = self.list_keys()
        for k in keys:
            if k.get("type", "").lower() == "private":
                found.append(
                    {
                        "name": k.get("name", "unknown"),
                        "type": "private",
                        "pair_id": k.get("pair_id", ""),
                        "source": "veyon-cli authkeys list",
                    }
                )

        # Check default ProgramData directory
        program_data = os.environ.get("ProgramData", r"C:\ProgramData")
        priv_dir = os.path.join(program_data, "Veyon", "keys", "private")
        if os.path.isdir(priv_dir):
            for root, _, files in os.walk(priv_dir):
                for f in files:
                    found.append(
                        {
                            "name": f,
                            "type": "private",
                            "location": os.path.join(root, f),
                            "source": "filesystem_scan",
                        }
                    )
        return found

    def purge_private_keys(self, key_name: str | None = None) -> dict[str, Any]:
        """Delete private key(s) to restore and maintain the core security invariant."""
        purged = []
        keys = self.list_keys()
        for k in keys:
            if k.get("type", "").lower() == "private":
                k_name = k.get("name", "")
                if key_name is None or k_name == key_name:
                    self._run_cmd([self.cli_path, "authkeys", "delete", f"{k_name}/private"])
                    purged.append(k_name)

        # Also purge any residual filesystem files in ProgramData keys/private
        program_data = os.environ.get("ProgramData", r"C:\ProgramData")
        priv_dir = os.path.join(program_data, "Veyon", "keys", "private")
        if os.path.isdir(priv_dir):
            for root, _, files in os.walk(priv_dir):
                for f in files:
                    if key_name is None or f == key_name:
                        file_path = os.path.join(root, f)
                        with contextlib.suppress(OSError):
                            os.remove(file_path)
                            purged.append(f)

        return {"success": True, "purged": purged}

    def probe_icmp(self, host: str, timeout_ms: int = 1000) -> tuple[bool, float]:
        """ICMP ping using ping.exe with argument list (never shell=True)."""
        args = ["ping.exe", "-n", "1", "-w", str(int(timeout_ms)), host]
        start = time.perf_counter()
        code, out, _ = self._run_cmd(args, timeout=(timeout_ms / 1000.0) + 1.0)
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        if code == 0 and ("TTL=" in out.upper() or "TIME=" in out.upper()):
            # Parse reported time if possible: time=12ms or time<1ms
            m = re.search(r"time[=<]\s*(\d+)\s*ms", out, re.IGNORECASE)
            latency = float(m.group(1)) if m else elapsed_ms
            return True, round(latency, 2)
        return False, 0.0

    def probe_tcp(self, host: str, port: int = 11100, timeout_ms: int = 1000) -> tuple[bool, float]:
        """Probe TCP port connectivity using standard socket connection."""
        timeout_sec = max(0.1, timeout_ms / 1000.0)
        start = time.perf_counter()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout_sec)
        try:
            s.connect((host, port))
            latency = (time.perf_counter() - start) * 1000.0
            return True, round(latency, 2)
        except (TimeoutError, ConnectionRefusedError, OSError):
            return False, 0.0
        finally:
            s.close()

    def push_to_host(
        self,
        host: str,
        public_key_pem: str,
        credentials: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Push public key and run remote slave provisioning via WinRM (pypsrp)."""
        if "PRIVATE KEY" in public_key_pem:
            raise ValueError("SECURITY INVARIANT VIOLATION: Refusing to push private key!")

        try:
            from pypsrp.client import Client
        except ImportError:
            return {
                "success": False,
                "error": "pypsrp is not installed; WinRM push is unavailable.",
            }

        creds = credentials or {}
        username = creds.get("username")
        password = creds.get("password")
        ssl = creds.get("ssl", False)
        auth = creds.get("auth", "negotiate")

        try:
            client = Client(host, username=username, password=password, ssl=ssl, auth=auth)
            # Write public key to temporary path on remote host
            temp_key_path = r"C:\Windows\Temp\veyon_public.pem"
            write_script = f'Set-Content -Path "{temp_key_path}" -Value @\'\n{public_key_pem}\n\'@ -Force'
            stdout, stderr, had_errors = client.execute_ps(write_script)
            if had_errors:
                return {"success": False, "error": f"Failed writing key to remote host: {stderr}"}

            # Run remote slave import and verification
            remote_script = (
                f'& "{self.cli_path}" authkeys import teacher/public "{temp_key_path}"; '
                f'Remove-Item -Path "{temp_key_path}" -Force -ErrorAction SilentlyContinue; '
                f'& "{self.cli_path}" authkeys list details'
            )
            stdout, stderr, had_errors = client.execute_ps(remote_script)
            return {
                "success": not had_errors,
                "output": stdout,
                "error": stderr if had_errors else None,
                "host": host,
            }
        except Exception as err:
            return {"success": False, "error": str(err), "host": host}

    def export_config(self, dest_path: str) -> dict[str, Any]:
        code, out, err = self._run_cmd([self.cli_path, "config", "export", dest_path])
        return {"success": code == 0, "dest_path": dest_path, "output": out, "error": err}

    def restore_config(self, src_path: str) -> dict[str, Any]:
        code, out, err = self._run_cmd([self.cli_path, "config", "import", src_path])
        return {"success": code == 0, "src_path": src_path, "output": out, "error": err}

    def launch_remote_view(self, host: str, mode: str = "view") -> dict[str, Any]:
        """Launch dynamic Veyon remote view/control session against target host."""
        env_cli = os.environ.get("VEYON_CLI_PATH")
        cli = env_cli if (env_cli and os.path.isfile(env_cli)) else self.cli_path

        # Must execute veyon-cli.exe (veyon-wcli does not launch the Qt GUI window)
        if not os.path.isfile(cli):
            fallback = r"C:\Program Files\Veyon\veyon-cli.exe"
            if os.path.isfile(fallback):
                cli = fallback
            else:
                return {
                    "success": False,
                    "host": host,
                    "error": f"Veyon CLI binary not found at '{cli}'. Ensure Veyon is installed.",
                }

        subcommand = "control" if mode == "control" else "view"
        cmd = [cli, "remoteaccess", subcommand, host]
        try:
            # Launch veyon-cli as a detached desktop GUI process so it opens interactively on screen
            creation_flags = 0
            if os.name == "nt":
                # DETACHED_PROCESS (0x00000008) | CREATE_NEW_PROCESS_GROUP (0x00000200)
                creation_flags = 0x00000008 | 0x00000200

            proc = subprocess.Popen(  # nosec B603
                cmd,
                shell=False,
                creationflags=creation_flags,
                close_fds=True,
            )
            return {
                "success": True,
                "host": host,
                "pid": proc.pid,
                "mode": subcommand,
                "message": f"Native Veyon window opened on your desktop for {host} (check your taskbar / Alt+Tab)",
            }
        except Exception as err:
            return {
                "success": False,
                "host": host,
                "error": str(err),
            }
