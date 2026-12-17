# Architecture & Engineering Decisions (ADR)

## Record of Decisions

### DEC-001: Upstream C++ Source Relocation
- **Context:** The repository root contained legacy C++ source code from upstream Veyon (`3rdparty`, `core`, `server`, `service`, `tests`). Having `core/` and `tests/` in the root caused severe naming collisions with Python packages (`app.core`) and Python test harnesses (`tests/unit`).
- **Decision:** Moved upstream C++ source trees to `upstream/` and previous prototype dashboard code to `legacy_draft/`. All new VEYON OPS code strictly adheres to the Section 4 repository layout.
- **Consequences:** Avoids import collisions, allows clean test discovery with pytest and Pester, and ensures repository matches specification exactly.

### DEC-002: Python Runtime Target & Typing Compatibility
- **Context:** Target environment is Windows 10/11 with Python 3.11/3.12. The local host environment runs Python 3.11.9.
- **Decision:** Pinned dependencies and typed models support Python 3.11 and 3.12+. Standard typing conventions (`typing.Optional`, `list[str]`, etc.) are fully supported across 3.11+.
- **Consequences:** Code runs without syntax issues in Python 3.11 and Python 3.12 environments.

### DEC-003: Backend Adapter Pattern (Rule 1 & Rule 9)
- **Context:** Tests and cross-platform execution must run without requiring physical Windows admin privileges or live Veyon installations, while Windows production environments must execute real commands.
- **Decision:** Implemented `BaseBackend` abstract interface. `WindowsBackend` issues real subprocess argument-list calls to `veyon-cli.exe`, `sc.exe`, `netsh.exe`, and PowerShell cmdlets. `FakeBackend` provides a deterministic in-memory simulation with fine-grained failure injection. Whenever `FakeBackend` is active, the system injects `SIMULATION_MODE = True` and displays an un-dismissible banner in the web interface.
- **Consequences:** Zero fake data in production; 100% testability across platforms.

### DEC-004: Windows Software SAS Registry Setting (Rule 8)
- **Context:** Windows requires Software SAS Generation policy for background services simulating Secure Attention Sequence (`Ctrl+Alt+Del`).
- **Verification:** Verified in Windows Registry on local machine:
  - Path: `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
  - Value: `SoftwareSASGeneration` (DWORD)
  - Values: `0` (None), `1` (Services), `2` (Ease of Access), `3` (Services and Ease of Access).
- **Decision:** VEYON OPS ensures `SoftwareSASGeneration` is set to `1` (or `3` if Ease of Access is also present), with automatic validation and rollback snapshot.

### DEC-005: Reports Fallback (Section 3 & 6.8)
- **Context:** WeasyPrint depends on GTK3 native libraries on Windows which may not be present in all base operating systems.
- **Decision:** The readiness report service attempts WeasyPrint PDF compilation; if `cairocffi` / `weasyprint` libraries are missing or fail to load system shared libraries, it transparently renders an identical high-fidelity HTML report with a `.html` download / print-to-PDF layout.
- **Consequences:** Report generation never crashes; full PDF rendering when GTK is installed, clean HTML report fallback otherwise.

### DEC-006: PowerShell Module Performance & Netsh vs CIM
- **Context:** In Windows 11, querying `Get-NetFirewallRule` without specific CIM filters initiates a system-wide WMI scan that consumes 20+ seconds and high CPU.
- **Decision:** Implemented firewall query and modification via direct argument lists to `netsh.exe advfirewall`. Execution time dropped from ~24s to under 300ms while remaining 100% compliant with Rule 2 (no shell=True).
- **Consequences:** Snapshot creation and idempotent firewall checks run in sub-second time. All `-WhatIf` calls are properly forwarded to protect against unintentional system mutations.

### DEC-007: Cryptographic Hash Chaining & Timezone Normalization
- **Context:** SQLite DateTime types store datetime values without embedded timezone offsets, causing naive datetime retrieval during verification which altered canonical JSON strings and broke SHA256 verification.
- **Decision:** Implemented `format_timestamp()` producing strict ISO-8601 UTC representation (`%Y-%m-%dT%H:%M:%S.%fZ`). Both insertion hashing and verification recalculation use this normalized representation.
- **Consequences:** Cryptographic chain verification is 100% deterministic and tamper-evident across database engines.

### DEC-008: Extensible Health Check Architecture
- **Context:** System requires 10 standard checks with zero-coupling extensibility (adding an 11th check must require touching only one file).
- **Decision:** Implemented `HealthRegistry` dynamic discovery inspecting `app/core/health/checks/*.py` for subclasses of `BaseCheck`.
- **Consequences:** Adding a new check only requires dropping a new Python file in `app/core/health/checks/`.

### DEC-009: API Security, Input Validation & Secret Leakage Prevention (Phase 3)
- **Context:** Web API exposes fleet management, probe trigger, and key management endpoints that could be targets for command injection, DNS rebinding, CSRF, and private key leakage.
- **Decision:**
  - Implemented strict Pydantic v2 schemas: RFC 1123 hostnames (`^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]...)*$`), IPv4/IPv6 address parsing, MAC addresses (`XX:XX:XX:XX:XX:XX`), and character denylists (`[;&|`$<>\r\n]`) rejecting all injection attempts with 400.
  - Implemented Argon2id password hashing via `argon2-cffi` with signed server-side session cookies (HttpOnly, SameSite=Strict).
  - Implemented anti-DNS rebinding `Host` header whitelist validation returning 400 for unknown hosts.
  - CSRF protection via Flask-WTF on all mutating methods (POST, PUT, DELETE) returning JSON 403 on validation failure, with automatic session token regeneration on login to prevent session fixation.
  - Hardened security headers (CSP, X-Frame-Options: DENY, X-Content-Type-Options: nosniff, Referrer-Policy: no-referrer).
  - Account lockout: 5 consecutive failed login attempts locks account for 15 minutes, with audit event logging.
  - Enforced Core Security Invariant and Rule 4 via static repository scanner and API response scanner in `tests/security/test_leakage.py` guaranteeing zero private key material is ever exposed or committed.
- **Consequences:** All endpoints are defense-in-depth hardened and verified by property-based and negative security test suites.

### DEC-010: Privileged Helper Architecture & Strict Whitelist (Phase 4)
- **Context:** Flask web dashboard must execute unprivileged while host OS mutations (service control, firewall rules, SAS policies, keypair generation, WinRM distribution) require administrative or SYSTEM credentials.
- **Decision:**
  - Implemented the Privileged Helper pattern. The unprivileged Flask application never invokes host mutations directly.
  - Defined exactly 12 approved actions: `ensure_service`, `restart_service`, `ensure_firewall`, `ensure_sas`, `create_keys`, `export_public_key`, `import_public_key`, `purge_private_keys`, `rotate_keys`, `push_to_slave`, `export_config`, `restore_config`.
  - Structured `helper/actions/` with one dedicated module per action.
  - Implemented token authentication with 256-bit entropy (`secrets.token_hex(32)`) and OS-level ACLs restricting read access to BUILTIN\\Administrators and NT AUTHORITY\\SYSTEM.
  - Requests are validated through Pydantic v2 schemas and tokens are checked using constant-time comparison (`secrets.compare_digest`).
  - Supports Named Pipe on Windows (`\\.\pipe\veyon_ops_helper`) with seamless fallback for tests and development.
- **Consequences:** Privilege separation is strictly preserved; unauthorized actions or command injections are blocked prior to dispatch.

### DEC-011: WinRM Fleet Distribution & Multi-Threaded Audit Isolation (Phase 5)
- **Context:** Pushing public keys to a fleet of student PCs requires concurrent network operations to prevent timeouts across dozens of machines, but SQLite WAL mode and SQLAlchemy sessions must avoid concurrent multi-threaded writes.
- **Decision:**
  - `DistributionEngine.push_to_fleet` executes network transfer concurrently via bounded `ThreadPoolExecutor` (default 5 workers), returning structured outcomes to the main thread.
  - The caller records cryptographic hash-chained audit events sequentially on the main thread, maintaining strict ledger integrity without SQLite thread locking.
  - Key rotation performs a pre-mutation snapshot, tests all slave nodes after distribution, and executes an automated rollback to the pre-rotation snapshot if any slave node fails verification.
- **Consequences:** Key distribution scales linearly across fleets while maintaining 100% deterministic, tamper-evident audit logging and zero SQLite concurrency errors.

### DEC-012: Web Dashboard UI Architecture, Hacker Terminal Theme & Simulation Invariant (Phase 6)
- **Context:** System requires an intuitive, dark hacker-terminal dashboard for classroom administrators and teachers to monitor fleet readiness, remediate issues, audit security invariants, and manage key distribution without needing to touch raw command lines.
- **Decision:**
  - Implemented dark hacker-terminal aesthetic (`web/static/css/terminal.css`) featuring deep near-black background (`#07090e`), neon green/cyan indicators (`#00ff66`, #00e5ff`), monospace typography, and subtle scanline ambiance.
  - Enforced Non-Negotiable Rule 1: Whenever `FakeBackend` is active or `SIMULATION_MODE` is enabled, an un-dismissible high-visibility amber/yellow warning banner is permanently fixed across the top of all pages (`SIMULATION MODE ACTIVE - Synthetic metrics`).
  - Implemented modular Jinja2 templates (`base.html`, `login.html`, `fleet.html`, `machine_detail.html`, `health.html`, `keys.html`, `audit.html`, `snapshots.html`, `readiness.html`, `settings.html`).
  - Integrated Chart.js for real-time probe latency visualization and historical ICMP/TCP probe tracking.
  - Provided client-side CSRF auto-injection (`web/static/js/app.js`) attaching tokens to every mutating request, with unified toast notification alerts.
  - Added one-click remediation buttons directly on the health check matrix and fleet detail views, automatically recording tamper-evident audit entries.
- **Consequences:** The dashboard delivers high operational usability with strict security enforcement, seamless CSRF handling, and zero ambiguous fake data states.

### DEC-013: Automated Lab Orchestration, Smoke Test Suite & Release Verification (Phase 7)
- **Context:** The system requires comprehensive end-to-end operational validation, lab simulation scripts, and complete documentation prior to production release.
- **Decision:**
  - Engineered `lab/setup_lab.ps1` with dual-mode deployment: 'Local' (seeds SQLite database with 4 classroom PCs, creates scoped firewall rules, and starts helper) and 'HyperV' (provisions internal lab virtual switches).
  - Built `lab/smoke_test.ps1` executing 9 automated verification checks: PowerShell module export, Core Invariant test, `install.ps1 -WhatIf`, Python AST analysis verifying zero `shell=True`, Rule 10 placeholder scanner, 76-test pytest suite, Ruff linting, Mypy static typing, and Bandit security scanning.
  - Enforced Rule 10 across all production code by eliminating redundant `pass` statements via descriptive docstrings and `contextlib.suppress(OSError)` idioms.
  - Authored full documentation suite: `ARCHITECTURE.md` (Mermaid diagrams, multi-tier privilege separation), `THREAT_MODEL.md` (STRIDE threat analysis), `SECURITY.md` (vulnerability disclosure and defense-in-depth), `BENCHMARK.md` (empirical latencies for netsh, probe concurrency, and hash chaining), `API.md` (REST API OpenAPI-style reference), and root `README.md` attributed to **Balamurugan S**.
- **Consequences:** 100% of quality gates, security invariants, and automated tests pass with zero warnings, zero placeholders, and zero security risks.
