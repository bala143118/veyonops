# VEYON OPS - STRIDE Threat Model & Security Analysis
**Author:** Balamurugan S  
**Date:** October 2026  
**Security Invariant:** Private key on Master ONLY; Public key ONLY on Slaves; Zero private key exposure in transit, storage, or logs.

---

## 1. Scope & System Trust Boundaries

The VEYON OPS deployment environment involves four primary trust boundaries:
1. **Network Boundary (Browser to Flask Dashboard):** Web browser accessing `http://127.0.0.1:5000`. Untrusted browser environment, potential for CSRF, XSS, and DNS rebinding attacks.
2. **Local IPC Boundary (Flask API to Privileged Helper):** Unprivileged Python web process communicating with elevated Windows Named Pipe server (`\\.\pipe\veyon_ops_helper`).
3. **Storage Boundary (Database & Filesystem):** Local SQLite database (`instance/veyon_ops.db`), token files, configuration snapshots, and Veyon key directories (`C:\ProgramData\Veyon\keys`).
4. **Classroom LAN Boundary (Master PC to Student Fleet):** WinRM (PowerShell Remoting / PSRP) and raw TCP port 11100 traffic across the local classroom subnet (e.g., `192.168.1.0/24`).

---

## 2. STRIDE Threat Assessment Matrix

| Threat ID | STRIDE Category | Component | Attack Description | Inherent Risk | Mitigations Implemented | Verification Test |
|---|---|---|---|---|---|---|
| **THREAT-01** | **Spoofing** | Flask API | **DNS Rebinding Attack:** Attacker tricks teacher's browser into sending requests to `attacker.com` pointing to `127.0.0.1`. | High | Strict `Host` header allow-list verification in `app/auth/host_check.py` rejecting unauthorized Host headers with HTTP 400. | `tests/security/test_security_negative.py::test_anti_dns_rebinding_bad_host_header_rejected` |
| **THREAT-02** | **Spoofing** | Helper IPC | **Unauthorized IPC Spoofing:** Rogue local process connects to Named Pipe pretending to be Flask API. | Critical | 256-bit cryptographically secure random token (`secrets.token_hex(32)`) required on every frame; constant-time verification via `secrets.compare_digest`. File ACL restricts token reading to Administrators/SYSTEM. | `tests/unit/test_helper.py::test_invalid_token_rejected_with_auth_error` |
| **THREAT-03** | **Tampering** | Audit Ledger | **Audit Row Mutation or Deletion:** Rogue actor directly edits or removes a row in SQLite to hide unauthorized actions. | High | Cryptographic SHA-256 hash chaining where each row embeds $H_i = \text{SHA256}(H_{i-1} \,||\, \text{CanonicalJSON}(Row_i))$. `AuditEngine.verify_chain()` detects any modification or gap. | `tests/unit/test_audit.py::test_audit_chain_tamper_detection_on_row_mutation` |
| **THREAT-04** | **Tampering** | Windows Registry | **SoftwareSAS Policy Downgrade:** Malware or rogue script resets `SoftwareSASGeneration` to 0, disabling remote lock. | Medium | Health Check 09 detects misconfiguration; automated remediation resets it to 1; system snapshots before every change. | `tests/unit/test_health.py` |
| **THREAT-05** | **Tampering** | Firewall | **Firewall Scope Poisoning:** Inbound rule opened to `Any` IP, allowing remote internet attackers to access Veyon port 11100. | High | Health Check 07 specifically parses `RemoteIP` via `netsh.exe` and flags `Any` as a critical `fail`. Provisioning scripts enforce CIDR validation. | `tests/unit/test_health.py::test_health_detects_unscoped_firewall_rule` |
| **THREAT-06** | **Repudiation** | Mutating APIs | **Unaccounted Administrative Changes:** Admin rotates keys or stops service without an audit trail. | High | Architectural invariant: all mutating helper actions and API operations must write a cryptographically signed audit entry before returning success. | `tests/integration/test_flow.py` |
| **THREAT-07** | **Information Disclosure** | Keys API | **Private Key Exposure via API / Logs:** Teacher private key returned in API response, logged to file, or pushed to a student PC. | Critical | **Core Security Invariant:** Strict Pydantic validators reject private key PEM headers; `test_leakage.py` scans entire repo and API responses; WinRM push verifies public-only PEM before dispatch. | `tests/security/test_leakage.py` |
| **THREAT-08** | **Information Disclosure** | User Passwords | **Database Dump / Credential Theft:** SQLite database file stolen by unauthorized local user. | High | Passwords hashed using Argon2id (`argon2-cffi`) with secure parameters ($m=65536, t=3, p=4$); passwords never stored in plaintext. | `tests/unit/test_models.py` |
| **THREAT-09** | **Information Disclosure** | Web UI | **Cross-Site Request Forgery (CSRF):** Malicious site triggers state-changing actions via victim's browser session. | High | Flask-WTF CSRF validation enforced on all POST/PUT/DELETE requests. `X-CSRFToken` header validation; session regeneration on login. | `tests/security/test_security_negative.py::test_csrf_missing_rejected_with_403` |
| **THREAT-10** | **Denial of Service** | Web Auth | **Password Brute Force:** Attacker submits thousands of login requests to guess credentials. | Medium | Account lockout after 5 consecutive failed attempts (15-minute lock); Flask-Limiter IP-level rate limiting (5 attempts/min on login). | `tests/security/test_security_negative.py::test_failed_login_lockout_after_five_attempts` |
| **THREAT-11** | **Denial of Service** | Fleet Prober | **Probe Flooding / Thread Exhaustion:** Concurrent probe triggers exhaust host sockets and network bandwidth. | Medium | Bounded `ThreadPoolExecutor` (max 10 workers for probe, 5 for WinRM distribution); individual connection timeouts (default 1000ms). | `tests/unit/test_probe.py` |
| **THREAT-12** | **Elevation of Privilege** | Subprocess Execution | **Command Injection in Hostnames/Parameters:** Malicious input like `host; rm -rf` or `host$(calc.exe)` passed to CLI. | Critical | **Rule 2:** Zero `shell=True` in entire codebase (verified by AST); all subprocess calls use explicit argument lists; Pydantic RFC 1123 hostname schemas reject command characters with HTTP 400. | `tests/security/test_security_negative.py::test_command_injection_rejected_with_400` |
| **THREAT-13** | **Elevation of Privilege** | RBAC | **Role Privilege Escalation:** Teacher account attempts to trigger key rotation or machine remediation. | High | `@roles_accepted("admin")` decorator enforces role checking; unauthenticated or teacher requests return HTTP 403 Forbidden. | `tests/security/test_security_negative.py::test_teacher_role_forbidden_on_admin_endpoints` |
| **THREAT-14** | **Elevation of Privilege** | Helper IPC | **Non-Whitelisted Action Injection:** Malicious caller requests arbitrary OS execution through Privileged Helper. | Critical | Strict whitelist of exactly 12 approved actions. Helper dynamically looks up action handlers only within `helper/actions/` and rejects anything else. | `tests/unit/test_helper.py::test_non_whitelisted_action_rejected` |

---

## 3. Vulnerability Verification & CI Gates

All identified threat mitigations are continuously guarded by automated CI gates:
1. **Static AST Analysis:** Verifies zero calls to `subprocess.run(..., shell=True)` across all Python source.
2. **Static & Runtime Secret Scanning (`test_leakage.py`):** Scans the entire file tree, SQLite tables, and API responses for `BEGIN ... PRIVATE KEY` markers.
3. **Hypothesis Property-Based Fuzzing:** Fuzzes RFC 1123 hostname, IP, and MAC schemas against random binary strings, shell metacharacters, and path traversal tokens.
4. **Bandit AST Security Scanner:** Automated static vulnerability analysis with 0 high/medium warnings tolerated.
