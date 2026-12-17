# VEYON OPS - Security Policy & Hardening Guidelines
**Author & Maintainer:** Balamurugan S  
**Classification:** Public Security Policy  
**Effective Date:** October 2026

---

## 1. The Core Security Invariant

Every feature, API endpoint, automation script, and background worker in VEYON OPS enforces, verifies, or supports this non-negotiable invariant:

> **The private key exists on exactly ONE machine (the teacher/master PC). Every student/slave PC holds ONLY the public key. No code path, API, log or file may ever expose, transmit or store private key material anywhere else.**

### Invariant Enforcement Mechanisms:
1. **Pre-Transmission Scrubbing:** `DistributionEngine.push_to_fleet` validates that public key files do not contain `PRIVATE KEY` headers before opening WinRM transport. Any private key string immediately halts the pipeline and raises `InvariantViolationError`.
2. **Slave Purge Verification:** Slave provisioning (`install.ps1 -Role Slave`) scans `C:\ProgramData\Veyon\keys\private` and purges any keys found, triggering a security alert.
3. **Database & API Isolation:** SQLite databases and API JSON responses are scanned both in CI and at runtime to guarantee that only public key fingerprints (SHA-256) and metadata are stored or returned.
4. **Automated Static Scanning:** `tests/security/test_leakage.py` scans the repository root, git history, and API payloads for `BEGIN.*PRIVATE KEY` patterns.

---

## 2. Reporting a Vulnerability

We welcome responsible security research. If you discover a vulnerability or potential security flaw in VEYON OPS:

1. **Do NOT report security vulnerabilities via public GitHub issues.**
2. Send an encrypted email with detailed reproduction steps to the author:
   - **Lead Engineer:** Balamurugan S
   - **Security Contact:** `security-veyon-ops@balamurugan.dev` (or open a confidential GitHub Security Advisory).
3. Include the following details in your advisory:
   - Vulnerability category (e.g., Privileged Helper escalation, CSRF bypass, key leakage).
   - Component affected (`helper`, `app/core`, `powershell`, or `web`).
   - Exact steps to reproduce, Proof-of-Concept (PoC) code or requests.
   - Operating system version and Python environment.
4. **Coordinated Disclosure Policy:** We aim to acknowledge receipt within 48 hours, validate the vulnerability within 5 business days, and release a patched security advisory within 14 calendar days prior to public disclosure.

---

## 3. Defense-in-Depth Architecture

### 3.1 Least Privilege & Process Separation
- The **Flask Web Application** executes as a standard unprivileged user account. It possesses no permissions to alter Windows Services, edit System Registry policies, or modify Firewall settings.
- The **Privileged Helper Service** runs as `LocalSystem` / Administrator and listens exclusively on a secure local Named Pipe (`\\.\pipe\veyon_ops_helper`).
- All communication requires a constant-time verified 256-bit authentication token (`secrets.compare_digest`). The token file has Windows File ACLs restricting read access to `BUILTIN\Administrators` and `NT AUTHORITY\SYSTEM`.
- The Helper only exposes 12 strictly validated actions in `helper/actions/`. Arbitrary command execution is impossible by design.

### 3.2 Safe Subprocess Execution (Rule 2)
- **Zero occurrences of `shell=True`** across all Python code. Subprocesses are always invoked with structured argument lists (e.g., `["netsh.exe", "advfirewall", ...]`).
- Arguments are never formatted via raw string concatenation with untrusted input.
- Validated continuously via Python Abstract Syntax Tree (AST) scanning in `lab/smoke_test.ps1`.

### 3.3 Input Validation & Command Injection Prevention (Rule 3)
- All user-supplied parameters are validated through Pydantic v2 schemas:
  - **Hostnames:** Verified against RFC 1123 (`^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]...)*$`).
  - **IP Addresses:** Verified against standard IPv4 / IPv6 network representations.
  - **MAC Addresses:** Verified against `^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$`.
  - **Character Denylist:** Any parameter containing command metacharacters (`;&|`$<>\r\n`) is immediately rejected with HTTP 400 Bad Request.

### 3.4 Tamper-Evident Audit Logging (Rule 5)
- All operational mutations, logins, failed attempts, and key actions are recorded in an append-only cryptographic ledger.
- Each log entry is bound to its predecessor via SHA-256 hash chaining ($H_i = \text{SHA256}(H_{i-1} \,||\, \text{CanonicalJSON}(Payload_i))$).
- Any manual database tampering or row deletion causes immediate cryptographic verification failure on the Audit dashboard.

### 3.5 Password Security & Session Hardening
- Passwords are hashed using state-of-the-art **Argon2id** (`argon2-cffi`) with secure parameters ($m=65536, t=3, p=4$).
- Account lockout: 5 consecutive failed login attempts locks the account for 15 minutes.
- HTTP Sessions are stored server-side with signed, HttpOnly, SameSite=Strict cookies.
- CSRF protection (Flask-WTF) is enforced across all state-mutating requests (`POST`, `PUT`, `DELETE`).
- Strict HTTP Security Headers:
  - `Content-Security-Policy: default-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net ...`
  - `X-Frame-Options: DENY`
  - `X-Content-Type-Options: nosniff`
  - `Referrer-Policy: no-referrer`
  - Anti-DNS rebinding `Host` header whitelisting (`127.0.0.1`, `localhost`).
