# VEYON OPS - REST API Reference & Specification
**Author:** Balamurugan S  
**Version:** 1.0.0  
**Base URL:** `http://127.0.0.1:5000/api`

---

## 1. Authentication & Security Headers

All API endpoints are protected by server-side signed sessions and Role-Based Access Control (RBAC).

### Security Requirements:
- **Binding:** The API binds exclusively to `127.0.0.1` (anti-DNS rebinding).
- **Session Cookie:** Sent via `session` cookie (HttpOnly, SameSite=Strict).
- **CSRF Token:** All mutating requests (`POST`, `PUT`, `DELETE`) require header:
  `X-CSRFToken: <TOKEN>` or form field `csrf_token`.
- **RBAC Roles:**
  - `admin`: Full access to fleet, keys, remediation, rollback, and settings.
  - `teacher`: Read-only access to fleet dashboard, readiness reports, and probe metrics.

---

## 2. API Endpoints Catalog

### 2.1 Authentication (`/api/auth`)

#### `POST /api/auth/login`
Authenticates a user and establishes a server-side session.
- **Request Body (JSON):**
  ```json
  {
    "username": "admin",
    "password": "SecurePassword123!"
  }
  ```
- **Responses:**
  - `200 OK`:
    ```json
    {
      "message": "Login successful",
      "user": { "id": 1, "username": "admin", "role": "admin" },
      "csrf_token": "..."
    }
    ```
  - `400 Bad Request`: Validation error (RFC 1123, command characters).
  - `401 Unauthorized`: Invalid credentials.
  - `403 Forbidden`: Account temporarily locked after 5 failed attempts.
  - `429 Too Many Requests`: Rate limit exceeded (5 requests/minute).

#### `POST /api/auth/logout`
Terminates current user session.
- **Responses:**
  - `200 OK`: `{ "message": "Logged out successfully" }`

#### `GET /api/auth/session`
Returns current session status and active role.
- **Responses:**
  - `200 OK`: `{ "authenticated": true, "user": { "id": 1, "username": "admin", "role": "admin" } }`
  - `401 Unauthorized`: Not logged in.

---

### 2.2 Fleet Management (`/api/fleet`)

#### `GET /api/fleet`
Lists all machines with latest probe state and latency.
- **Query Parameters:** `role` (master|slave), `group` (string), `status` (CONNECTED|...).
- **Response:**
  ```json
  {
    "machines": [
      {
        "id": 1,
        "hostname": "student-01.lab.local",
        "last_ip": "192.168.1.21",
        "mac_address": "00:11:22:33:44:01",
        "role": "slave",
        "group_name": "Lab-A",
        "status": "CONNECTED",
        "latency_ms": 12.4,
        "last_seen": "2026-10-30T10:00:00.000000Z"
      }
    ],
    "count": 1
  }
  ```

#### `POST /api/fleet`
Registers a new computer into the fleet. *(Admin only)*
- **Request Body (JSON):**
  ```json
  {
    "hostname": "student-02.lab.local",
    "last_ip": "192.168.1.22",
    "mac_address": "00:11:22:33:44:02",
    "role": "slave",
    "group_name": "Lab-A"
  }
  ```
- **Responses:**
  - `201 Created`: `{ "message": "Machine registered successfully", "machine": { ... } }`
  - `400 Bad Request`: Invalid hostname, IP, or MAC format.

#### `GET /api/fleet/<int:machine_id>`
Fetches details and probe history for a specific machine.

#### `PUT /api/fleet/<int:machine_id>`
Updates machine metadata. *(Admin only)*

#### `DELETE /api/fleet/<int:machine_id>`
Removes machine from fleet. *(Admin only)*

#### `POST /api/fleet/<int:machine_id>/probe`
Executes an immediate ICMP + TCP 11100 probe on a single machine.
- **Responses:**
  - `200 OK`:
    ```json
    {
      "machine_id": 1,
      "icmp_ok": true,
      "tcp_ok": true,
      "latency_ms": 8.5,
      "state": "CONNECTED"
    }
    ```

#### `POST /api/fleet/probe-all`
Dispatches concurrent probe across the entire fleet.
- **Responses:**
  - `200 OK`: `{ "probed_count": 30, "summary": { "CONNECTED": 28, "DISCONNECTED": 2 } }`

#### `POST /api/fleet/<int:machine_id>/remediate`
Executes automated remediation action on a machine. *(Admin only)*
- **Request Body (JSON):**
  ```json
  { "action": "restart_service" }
  ```
- **Allowed Actions:** `restart_service`, `repush_key`, `fix_firewall`.
- **Responses:**
  - `200 OK`: `{ "success": true, "action": "restart_service", "result": { ... } }`

---

### 2.3 Health Check Matrix (`/api/health`)

#### `GET /api/health`
Returns cached or latest status of the 10 system health checks.
- **Responses:**
  ```json
  {
    "overall": "pass",
    "checks": [
      {
        "id": "check_01_os_arch",
        "name": "OS & Architecture",
        "status": "pass",
        "detail": "Windows 11 (AMD64) supported.",
        "remediation_action": null
      },
      {
        "id": "check_07_firewall_scoped",
        "name": "Firewall Scope",
        "status": "pass",
        "detail": "Firewall rule scoped to 192.168.1.0/24",
        "remediation_action": "ensure_firewall"
      }
    ]
  }
  ```

#### `POST /api/health/run`
Executes all 10 checks synchronously and returns updated diagnostics.

---

### 2.4 Cryptographic Keys (`/api/keys`)

#### `GET /api/keys`
Returns key status, pair name, and SHA-256 fingerprint. **NEVER returns private key.**
- **Responses:**
  ```json
  {
    "has_keypair": true,
    "key_name": "teacher",
    "fingerprint_sha256": "e00fc15be972000a4b12c8e31a...",
    "invariant_secure": true
  }
  ```

#### `GET /api/keys/public-key`
Downloads the public key file (`teacher_public_key.pem`).
- **Response Headers:** `Content-Type: application/x-pem-file`, `Content-Disposition: attachment`
- **Security Check:** If the file contains `PRIVATE KEY`, the request is aborted and an alert is recorded.

#### `POST /api/keys/rotate`
Orchestrates automated key rotation across Master and all Slaves. *(Admin only)*
- **Request Body (JSON):**
  ```json
  { "new_name": "teacher2026" }
  ```
- **Safeguard:** Creates snapshot prior to mutation; automatically rolls back if any slave PC fails post-rotation reachability check.

#### `POST /api/keys/purge-private`
Scans and destroys any rogue private keys found on slave machines. *(Admin only)*

---

### 2.5 Tamper-Evident Audit Ledger (`/api/audit`)

#### `GET /api/audit`
Queries immutable cryptographic audit trail with optional pagination and filters.
- **Query Parameters:** `actor`, `action`, `limit` (default 50), `offset`.
- **Response:**
  ```json
  {
    "entries": [
      {
        "id": 1,
        "timestamp": "2026-10-30T10:00:00.000000Z",
        "actor": "admin",
        "action": "key_rotate",
        "target": "fleet",
        "status": "SUCCESS",
        "entry_hash": "a1b2c3d4..."
      }
    ],
    "total": 1
  }
  ```

#### `POST /api/audit/verify`
Recalculates SHA-256 hash chain from genesis ($id=1$) to tip.
- **Responses:**
  - `200 OK`: `{ "valid": true, "verified_count": 142, "tip_hash": "..." }`
  - `400 Bad Request`: `{ "valid": false, "error": "Chain broken at entry 45" }`

---

### 2.6 Snapshots & Rollback (`/api/snapshots`)

#### `GET /api/snapshots`
Lists all system configuration snapshots.

#### `POST /api/snapshots`
Captures a manual snapshot of Veyon configuration, service state, and firewall rules. *(Admin only)*
- **Request Body (JSON):** `{ "description": "Pre-maintenance backup" }`

#### `POST /api/snapshots/<int:snapshot_id>/rollback`
Rolls back system configuration to a previous snapshot state. *(Admin only)*

---

### 2.7 Readiness Reports (`/api/reports`)

#### `GET /api/reports/readiness`
Generates an executive readiness report.
- **Query Parameters:** `format` (`pdf` or `html`).
- **Fallback:** If GTK3/WeasyPrint is unavailable, serves high-fidelity responsive HTML printable as PDF.

---

### 2.8 System Status (`/api/system`)

#### `GET /api/system/status`
Returns runtime backend adapter mode (`windows` or `fake`), simulation flag, and uptime.
- **Responses:**
  ```json
  {
    "backend": "WindowsBackend",
    "simulation_mode": false,
    "system_time": "2026-10-30T10:00:00.000000Z"
  }
  ```
