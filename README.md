HEAD
# VEYON OPS — Enterprise Provisioning, Verification & Remediation Platform

[![Smoke Tests](https://img.shields.io/badge/smoke__tests-9%20passed%20%2F%200%20failed-brightgreen.svg)]()
[![Code Quality](https://img.shields.io/badge/code__style-ruff%20%7C%20mypy%20%7C%20bandit-00ff66.svg)]()
[![Rule 2: shell=True](https://img.shields.io/badge/shell%3DTrue-0%20occurrences-brightgreen.svg)]()
[![Security Invariant](https://img.shields.io/badge/security__invariant-enforced%20%26%20verified-cyan.svg)]()
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Author:** **Balamurugan S**  
**Target Environment:** Windows 10/11 Enterprise x64, Python 3.11/3.12, PowerShell 5.1/7+  
**Tested On:** Windows 11 Enterprise (Build 26100) x64

---

## 1. Project Summary

**VEYON OPS** is an enterprise provisioning, continuous health verification, tamper-evident auditing, and one-click remediation layer engineered specifically for [Veyon](https://veyon.io) computer classroom networks.

VEYON OPS does **NOT** reimplement Veyon. It automates software provisioning, asymmetric key distribution, Windows Firewall scoping, background services, and Software SAS registry policies. It continuously probes student fleets using independent ICMP and TCP checks, maintains a cryptographic tamper-evident audit log, and delivers one-click remediation through an unprivileged dark hacker-terminal dashboard and an idempotent PowerShell CLI.

### The Core Security Invariant (Strictly Enforced Everywhere)
> **The private key exists on exactly ONE machine (the teacher/master PC). Every student/slave PC holds ONLY the public key. No code path, API, log or file may ever expose, transmit or store private key material anywhere else.**

---

## 2. Architecture & Privilege Separation

VEYON OPS enforces strict privilege separation to minimize host attack surface:

```
Browser UI (Tailwind CSS Dark Monospace Terminal)
       │
       ▼  (HTTP 127.0.0.1:5000 + Signed Session Cookie + CSRF Header)
Flask API Process (UNPRIVILEGED, Standard User)
  ├── SQLite 3 (WAL Mode, Tamper-Evident SHA-256 Hash Chain)
  ├── Probe Engine (ICMP Ping + TCP 11100, 4-State Truth Table)
  ├── Health Registry (10 Auto-Discovered Checks)
  └── Readiness Engine (PDF / Responsive HTML Fallback)
       │
       ▼  (Native Windows Named Pipe: \\.\pipe\veyon_ops_helper + 256-bit Token)
Privileged Helper Process (LocalSystem / Elevated Admin)
  └── Whitelist Dispatch (Exactly 12 Approved Action Modules)
       ├── veyon-cli.exe (authkeys, service, config)
       ├── Windows Registry (SoftwareSASGeneration)
       ├── netsh.exe (Inbound TCP 11100 Scoped Firewall Rules)
       └── WinRM (Remote Public Key Push & Fleet Key Rotation)
```

- **Unprivileged Web Process:** The Flask dashboard runs without administrative privileges and cannot modify system services, firewall rules, or registry entries directly.
- **Whitelisted IPC:** The Helper process executes exclusively via `\\.\pipe\veyon_ops_helper` using a 256-bit token with Windows File ACLs restricting access to `Administrators` and `SYSTEM`. It permits exactly 12 approved action modules.
- **Cross-Platform Adaptability:** Employs the Backend Adapter pattern (`WindowsBackend` for real host mutations; `FakeBackend` for testing and simulations). When `FakeBackend` is active, an un-dismissible high-visibility **SIMULATION MODE** banner is permanently displayed.

---

## 3. Non-Negotiable Engineering Rules & Compliance

| Rule # | Requirement | Implementation & Verification | Status |
|---|---|---|---|
| **Rule 1** | **Never fake data.** | All statuses derive from real network probes. Visible `SIMULATION MODE` banner when `FakeBackend` active. | Verified |
| **Rule 2** | **Never use `shell=True`.** | 0 occurrences in codebase. Verified by Python AST analysis in `lab/smoke_test.ps1`. | Verified (0) |
| **Rule 3** | **Validate all input.** | Strict Pydantic v2 schemas: RFC 1123 hostnames, IPv4/IPv6, MAC addresses. Rejects command metacharacters with HTTP 400. | Verified |
| **Rule 4** | **Never leak private keys.** | Static and runtime scanners (`tests/security/test_leakage.py`) scan git, DB, and API responses for private key headers. | Verified |
| **Rule 5** | **Tamper-evident audit.** | SHA-256 canonical hash chain links every event. `AuditEngine.verify_chain()` detects row mutation or deletion. | Verified |
| **Rule 6** | **Idempotent everything.** | All `Ensure-*` functions, provisioning scripts, and actions yield identical results on repeated execution. | Verified |
| **Rule 7** | **Snapshot before mutation.** | System captures snapshot of config, services, and firewall before changes, with verified automated rollback. | Verified |
| **Rule 8** | **Verified CLI & Registry syntax.** | Documented in `docs/VEYON_CLI_NOTES.md`. Verified `SoftwareSASGeneration` in `HKLM\...\Policies\System`. | Verified |
| **Rule 9** | **Cross-platform dev, Windows runtime.** | All Python code and tests execute on Linux/macOS via `FakeBackend` and natively on Windows 10/11. | Verified |
| **Rule 10** | **Finish what you start.** | 0 `TODO`, 0 `pass` placeholders in production code. Known constraints documented in `docs/KNOWN_LIMITATIONS.md`. | Verified (0) |

---

## 4. Quickstart Guides

### 4.1 Master (Teacher PC) Automated Provisioning
Run from an elevated Windows PowerShell console:
```powershell
# 1. Provision Teacher Master PC with inbound firewall scoped to lab subnet
.\install.ps1 -Role Master -Subnet "192.168.1.0/24" -Verbose

# 2. Test Core Security Invariant on Master
Import-Module .\powershell\VeyonOps\VeyonOps.psd1
Test-Invariant -Role Master
```

### 4.2 Slave (Student PC) Provisioning
Run on student computer, providing the Master's exported public key:
```powershell
.\install.ps1 -Role Slave -PublicKeyPath "\\master\keys\teacher_public_key.pem" -Subnet "192.168.1.0/24"
```
*Note: Slave provisioning automatically scans for and purges any private keys that may have been inadvertently copied.*

### 4.3 Launch the Web Administration Dashboard
```powershell
.\start-dashboard.ps1
```
- Opens automatically in your default browser at `http://127.0.0.1:5000`.
- **Default Admin Account:** `admin` / `Admin@VeyonOps2026!` *(Change upon first login)*
- **Default Teacher Account:** `teacher` / `Teacher@VeyonOps2026!` *(Read-only)*

### 4.4 Automated Lab Environment & Smoke Test
```powershell
# Setup simulated 4-PC classroom fleet
.\lab\setup_lab.ps1 -Mode Local

# Execute comprehensive 9-point end-to-end smoke test
.\lab\smoke_test.ps1
```

---

## 5. Probe Engine & Derived States

The Probe Engine measures network ping and Veyon TCP port 11100 independently to derive accurate diagnostic states:

| ICMP Ping | TCP Port 11100 | Derived State | UI Display Label | Description |
|:---:|:---:|---|---|---|
| **YES** | **YES** | `CONNECTED` | `service reachable` | PC is online and VeyonService is listening. |
| **NO** | **YES** | `PORT_OPEN_PING_BLOCKED` | `port open, ping blocked` | VeyonService reachable; ICMP echo blocked by firewall. |
| **YES** | **NO** | `PING_REPLIED_PORT_CLOSED` | `ping replied, port closed` | Host is online; VeyonService is stopped or firewalled. |
| **NO** | **NO** | `DISCONNECTED` | `disconnected` | Host is powered off or disconnected from network. |

---

## 6. 10 Extensible Health Checks

The Health Registry dynamically auto-discovers all checks in `app/core/health/checks/`:
1. `check_01_os_arch`: Windows 10/11 x64 architecture support.
2. `check_02_admin_rights`: Process privilege elevation validation.
3. `check_03_binaries`: Veyon binaries (`veyon-cli.exe`, `VeyonService.exe`) present on disk.
4. `check_04_cli_commands`: Validates CLI command responses (`authkeys`, `service`, `config`).
5. `check_05_service_status`: Verifies `VeyonService` is running with `Automatic` startup.
6. `check_06_port_listening`: Confirms TCP port 11100 is actively bound.
7. `check_07_firewall_scoped`: Ensures firewall rule is active and **scoped to a CIDR subnet** (flags `Any` as critical failure).
8. `check_08_keypair_isolation`: Verifies Core Security Invariant (Master has keypair; Slaves have public key only).
9. `check_09_sas_policy`: Verifies `SoftwareSASGeneration` registry value equals 1 or 3.
10. `check_10_db_audit_integrity`: Validates SQLite WAL mode and verifies SHA-256 audit hash chain.

---

## 7. Verification & Quality Gates

Run the complete test and quality suites locally:

```powershell
# 1. Run all 76 unit, security, and integration tests
.\.venv\Scripts\python.exe -m pytest

# 2. Run PowerShell Pester unit tests
Invoke-Pester tests\powershell\VeyonOps.Tests.ps1

# 3. Code formatting and linting (100% clean)
.\.venv\Scripts\python.exe -m ruff check app helper web tests

# 4. Strict static type analysis
.\.venv\Scripts\python.exe -m mypy app helper

# 5. AST security vulnerability scanner
.\.venv\Scripts\python.exe -m bandit -r app helper

# 6. PowerShell syntax analyzer
Invoke-ScriptAnalyzer -Path .\powershell\VeyonOps\ -Recurse
```

---

## 8. Documentation Index

- [Architecture & IPC Specification](file:///E:/veyon/docs/ARCHITECTURE.md)
- [STRIDE Threat Model & Mitigations](file:///E:/veyon/docs/THREAT_MODEL.md)
- [Security Policy & Disclosure](file:///E:/veyon/docs/SECURITY.md)
- [Architecture Decision Records (ADRs)](file:///E:/veyon/docs/DECISIONS.md)
- [REST API Specification](file:///E:/veyon/docs/API.md)
- [Performance & Latency Benchmarks](file:///E:/veyon/docs/BENCHMARK.md)
- [Verified Veyon CLI Syntax Notes](file:///E:/veyon/docs/VEYON_CLI_NOTES.md)
- [Known Limitations & Environment Notes](file:///E:/veyon/docs/KNOWN_LIMITATIONS.md)
- [Alternative Deployments (GPO & SMB)](file:///E:/veyon/docs/DEPLOYMENT_ALTERNATIVES.md)

---

## 9. License & Attribution

Author: **Balamurugan S**  
Licensed under the [MIT License](LICENSE).
VEYON OPS is an independent operational management platform for Veyon. Veyon is a registered trademark of the Veyon Solutions team.
# veyonops
55c9a35d1a108e4a4eaa23a7e3bd8a74c4eb8a44
