# VEYON OPS - System Architecture & Engineering Specification
**Author:** Balamurugan S  
**Version:** 1.0.0  
**Target Runtime:** Windows 10/11 Enterprise x64, Python 3.11/3.12, PowerShell 5.1/7+

---

## 1. Executive Summary & Purpose

VEYON OPS is an enterprise provisioning, continuous health verification, tamper-evident auditing, and one-click remediation layer engineered specifically for [Veyon](https://veyon.io) computer classroom networks. It does not replace or reimplement the core Veyon engine; rather, it guarantees reliable operations, enforces asymmetric cryptographic isolation, automates fleet configuration, and isolates administrative privileges across Windows networks.

### The Core Security Invariant
> **"The private key exists on exactly ONE machine (the teacher/master PC). Every student/slave PC holds ONLY the public key. No code path, API, log or file may ever expose, transmit or store private key material anywhere else."**

---

## 2. Multi-Tier Architecture & Privilege Separation

VEYON OPS enforces strict privilege separation. The Flask web application runs in an **unprivileged** security context (standard user), bound exclusively to `127.0.0.1`. Mutating operating system actions (service management, registry policy modification, firewall configuration, asymmetric key generation, WinRM distribution) are dispatched across a secure local Inter-Process Communication (IPC) channel to a **Privileged Helper Process** running with elevated administrative (`LocalSystem` or elevated Administrator) credentials.

```mermaid
graph TD
    subgraph Browser ["Client Presentation Layer"]
        UI["Web Dashboard (Dark Terminal HTML/Tailwind/JS)"]
    end

    subgraph UserSpace ["Unprivileged Execution Context (Standard User)"]
        direction TB
        Flask["Flask Web App (127.0.0.1:5000)<br/>- Session Auth & Argon2id<br/>- Strict Pydantic v2 Validation<br/>- CSRF Protection & Security Headers"]
        EngineProbe["Probe Engine<br/>(ICMP Ping + TCP 11100)"]
        EngineAudit["Audit Engine<br/>(SHA-256 Hash Chained Ledger)"]
        EngineReadiness["Readiness Engine<br/>(Executive PDF/HTML Reports)"]
        SQLite[("SQLite 3 (WAL Mode)<br/>- No private keys stored<br/>- Canonical JSON state")]
    end

    subgraph PrivilegedHelper ["Privileged Execution Context (LocalSystem / Admin)"]
        HelperIPC["Named Pipe Server<br/>\\\\.\\pipe\\veyon_ops_helper<br/>- 256-bit Token Authentication<br/>- Strict 12-Action Whitelist"]
        Actions["12 Approved Action Modules"]
    end

    subgraph HostOS ["Host Subsystem & Classroom Fleet"]
        VeyonCLI["veyon-cli.exe<br/>(authkeys, service, config)"]
        WinNetsh["netsh.exe / Windows Firewall"]
        WinRegistry["Windows Registry (SoftwareSASGeneration)"]
        WinRM["WinRM / PowerShell Remoting<br/>(Push Public Key Only)"]
        SlavePCs["Student Fleet (Slave PCs)"]
    end

    UI -->|HTTP 127.0.0.1 + CSRF Token| Flask
    Flask --> EngineProbe
    Flask --> EngineAudit
    Flask --> EngineReadiness
    EngineAudit --> SQLite
    Flask -->|Named Pipe + Token Auth| HelperIPC
    HelperIPC --> Actions
    Actions --> VeyonCLI
    Actions --> WinNetsh
    Actions --> WinRegistry
    Actions --> WinRM
    WinRM -->|Public Key PEM ONLY| SlavePCs
```

---

## 3. Communication & Inter-Process Communication (IPC)

### 3.1 Named Pipe Protocol (`\\.\pipe\veyon_ops_helper`)
On Windows hosts, communication between Flask and the Helper uses native Windows Named Pipes with strict Access Control Lists (ACLs):
- **Access Allowed:** `NT AUTHORITY\SYSTEM` and `BUILTIN\Administrators`.
- **Access Denied:** Network / Remote users (`Deny Network Logon`), standard unprivileged users.
- **Authentication Handshake:**
  1. During initialization, the Helper writes a 256-bit cryptographically secure random token (`secrets.token_hex(32)`) to a restricted local token file (`instance/helper_token.key`) readable only by Administrators/SYSTEM.
  2. Every IPC frame contains `{ "token": "<HEX>", "action": "<NAME>", "params": { ... } }`.
  3. The Helper authenticates the token in constant time using `secrets.compare_digest`.
  4. Non-whitelisted action strings or malformed payloads are immediately rejected and logged to the tamper-evident audit ledger.

### 3.2 Whitelisted Helper Actions (Exactly 12)
The Privileged Helper strictly limits execution to these 12 modules in `helper/actions/`:
1. `ensure_service`: Enforce `VeyonService` running and automatic startup.
2. `restart_service`: Restart `VeyonService` gracefully.
3. `ensure_firewall`: Enforce inbound TCP 11100 rule restricted to the classroom CIDR subnet.
4. `ensure_sas`: Enforce `SoftwareSASGeneration` in `HKLM\...\Policies\System`.
5. `create_keys`: Generate asymmetric RSA key pair on Master.
6. `export_public_key`: Export public key PEM only.
7. `import_public_key`: Import public key on a host.
8. `purge_private_keys`: Actively scan and destroy any private keys on Slave PCs.
9. `rotate_keys`: Orchestrate key rotation with snapshot rollback safeguards.
10. `push_to_slave`: Transmit public key via WinRM.
11. `export_config`: Export Veyon configuration JSON.
12. `restore_config`: Restore Veyon configuration JSON from snapshot.

---

## 4. Key Workflows & Sequence Diagrams

### 4.1 Master Provisioning Workflow
During `install.ps1 -Role Master`:
```mermaid
sequenceDiagram
    autonumber
    actor Admin as System Administrator
    participant Script as install.ps1
    participant Module as VeyonOps Module
    participant Registry as Windows Registry
    participant Netsh as netsh.exe
    participant Veyon as veyon-cli.exe
    participant Audit as Audit Ledger

    Admin->>Script: Run -Role Master
    Script->>Module: Ensure-VeyonInstalled
    Module-->>Script: Verified (v4.8+)
    Script->>Module: Ensure-SAS
    Module->>Registry: Set SoftwareSASGeneration = 1
    Script->>Module: Ensure-Firewall -Port 11100 -Subnet 192.168.1.0/24
    Module->>Netsh: Create/Update scoped inbound rule
    Script->>Module: Ensure-Keys -Role Master
    Module->>Veyon: authkeys create teacher
    Script->>Module: Ensure-Service -Name VeyonService
    Module-->>Script: Running (Automatic)
    Script->>Module: Test-Invariant -Role Master
    Module-->>Script: Pass (Keypair intact)
    Script->>Audit: Record Provisioning Event (Signed Hash Chain)
```

### 4.2 Probe Engine & State Derivation Truth Table
The Probe Engine measures network reachability (ICMP) and service availability (TCP 11100) independently:

```mermaid
flowchart TD
    Start(["Probe Triggered"]) --> ICMP["Measure ICMP Ping (Argument-List ping.exe)"]
    Start --> TCP["Measure TCP Connect (Port 11100)"]
    ICMP --> Derive{"Evaluate Truth Table"}
    TCP --> Derive

    Derive -->|ICMP: Yes, TCP: Yes| S1["CONNECTED<br/>(Label: 'service reachable')"]
    Derive -->|ICMP: No, TCP: Yes| S2["PORT_OPEN_PING_BLOCKED<br/>(Label: 'port open, ping blocked')"]
    Derive -->|ICMP: Yes, TCP: No| S3["PING_REPLIED_PORT_CLOSED<br/>(Label: 'ping replied, port closed')"]
    Derive -->|ICMP: No, TCP: No| S4["DISCONNECTED<br/>(Label: 'disconnected')"]

    S1 --> DB[("Save ProbeResult & Update Machine Status")]
    S2 --> DB
    S3 --> DB
    S4 --> DB
```

### 4.3 Key Rotation & Automated Rollback Workflow
When an administrator triggers key rotation, the system takes an automated snapshot before any mutating change:

```mermaid
sequenceDiagram
    autonumber
    actor Admin as Administrator
    participant API as Keys API
    participant Snap as Snapshot Manager
    participant Dist as Distribution Engine
    participant Slaves as Fleet (WinRM)
    participant Probe as Probe Engine

    Admin->>API: POST /api/keys/rotate
    API->>Snap: Create Pre-Rotation Snapshot
    Snap-->>API: Snapshot ID recorded
    API->>Dist: Generate New Keypair on Master
    API->>Dist: Export New Public Key (Verify Invariant)
    API->>Dist: Push Public Key to all Slaves (WinRM Bounded Pool)
    Dist->>Slaves: Apply Public Key & Restart VeyonService
    API->>Probe: Probe Fleet Verification
    alt All Slaves Reachable
        API->>Dist: Purge Old Master Keypair
        API-->>Admin: 200 OK (Rotation Complete)
    else Any Slave Unreachable
        API->>Snap: Rollback to Pre-Rotation Snapshot
        Snap->>Dist: Restore Previous Keypair
        Snap->>Slaves: Re-Push Previous Public Key
        API-->>Admin: 500 Error (Rolled Back to Pre-Rotation State)
    end
```

---

## 5. Data Model & Tamper-Evident Hash Chain

### 5.1 Entity-Relationship Diagram
```mermaid
erDiagram
    USERS ||--o{ AUDIT_LOGS : "triggers"
    MACHINES ||--o{ PROBE_RESULTS : "monitors"
    MACHINES ||--o{ SNAPSHOTS : "captures"

    USERS {
        int id PK
        string username UK
        string password_hash
        string role "admin | teacher"
        int failed_login_attempts
        datetime locked_until
        datetime created_at
    }

    MACHINES {
        int id PK
        string hostname UK
        string last_ip
        string mac_address
        string role "master | slave"
        string group_name
        string status "CONNECTED | DISCONNECTED | ..."
        float latency_ms
        datetime last_seen
    }

    PROBE_RESULTS {
        int id PK
        int machine_id FK
        boolean icmp_ok
        boolean tcp_ok
        float latency_ms
        string derived_state
        datetime probed_at
    }

    AUDIT_LOGS {
        int id PK
        datetime timestamp
        string actor
        string action
        string target
        string status "SUCCESS | FAILURE"
        text action_params_canonical_json
        string prev_hash
        string entry_hash UK
    }

    SNAPSHOTS {
        int id PK
        string description
        string trigger_reason
        text config_payload
        datetime created_at
    }
```

### 5.2 Cryptographic Chain Formulation
Every audit entry computes:
$$\text{canonical\_payload} = \text{CanonicalJSON}(\{ \text{id}, \text{timestamp\_utc\_iso}, \text{actor}, \text{action}, \text{target}, \text{status}, \text{params} \})$$
$$\text{entry\_hash} = \text{SHA256}(\text{prev\_hash} \,||\, \text{canonical\_payload})$$

For the genesis row ($id=1$), $\text{prev\_hash} = \text{"0"*64}$. Any modification, deletion, or insertion breaks the chain and is detected by `AuditEngine.verify_chain()`.
