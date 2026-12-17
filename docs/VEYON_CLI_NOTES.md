# Veyon CLI & Windows Settings Verified Reference

## 1. Verified `veyon-cli` Binary and Syntax

Verified against installed `veyon-cli.exe` located at `C:\Program Files\Veyon\veyon-cli.exe`.

### 1.1 Authentication Keys (`authkeys`)
- **List keys:**
  ```cmd
  veyon-cli authkeys list details
  ```
  Output table format:
  ```
  +---------+---------+------------------+------------------------+
  | NAME    | TYPE    | PAIR ID          | ACCESS GROUP           |
  +---------+---------+------------------+------------------------+
  | teacher | private | e00fc15be972000a | BUILTIN\Administrators |
  | teacher | public  | e00fc15be972000a | BUILTIN\Administrators |
  +---------+---------+------------------+------------------------+
  ```
- **Create key pair:**
  ```cmd
  veyon-cli authkeys create <NAME>
  ```
  Only letters are permitted in `<NAME>`. Saves private and public key to configured key directory.
- **Export key:**
  ```cmd
  veyon-cli authkeys export <NAME>/public <FILE_PATH>
  ```
  Exports public key file (PEM format).
- **Import key:**
  ```cmd
  veyon-cli authkeys import <NAME>/public <FILE_PATH>
  ```
  Imports public key file on Slave PCs.
- **Delete key:**
  ```cmd
  veyon-cli authkeys delete <NAME>/private
  veyon-cli authkeys delete <NAME>/public
  ```
  Used on Slave PCs to purge any inadvertently transferred private keys.
- **Extract public key:**
  ```cmd
  veyon-cli authkeys extract <NAME>
  ```
- **Set access group:**
  ```cmd
  veyon-cli authkeys setaccessgroup <KEY> <GROUP>
  ```

### 1.2 Service Control (`service`)
- **Query Status:**
  ```cmd
  veyon-cli service status
  ```
  Output string: `Service is running` or `Service is not running`.
- **Start Service:**
  ```cmd
  veyon-cli service start
  ```
- **Stop Service:**
  ```cmd
  veyon-cli service stop
  ```
- **Restart Service:**
  ```cmd
  veyon-cli service restart
  ```
- **Register / Unregister:**
  ```cmd
  veyon-cli service register
  veyon-cli service unregister
  ```

### 1.3 Configuration Management (`config`)
- **Export configuration:**
  ```cmd
  veyon-cli config export <FILE_PATH>
  ```
  Exports full configuration JSON file.
- **Import configuration:**
  ```cmd
  veyon-cli config import <FILE_PATH>
  ```
  Applies configuration JSON file.
- **List all settings:**
  ```cmd
  veyon-cli config list
  ```
- **Get setting:**
  ```cmd
  veyon-cli config get <KEY>
  ```
- **Set setting:**
  ```cmd
  veyon-cli config set <KEY> <VALUE>
  ```
- **Clear configuration:**
  ```cmd
  veyon-cli config clear
  ```

### 1.4 Remote Access (`remoteaccess`)
- **Remote View:**
  ```cmd
  veyon-cli remoteaccess view <host>
  ```
  Launches interactive viewer window dynamically connecting to target `<host>`.
- **Remote Control:**
  ```cmd
  veyon-cli remoteaccess control <host>
  ```
  Launches interactive remote control window dynamically connecting to target `<host>`.

### 1.5 Verified Key Storage Paths
From `veyon-cli config list`:
- `Authentication/PrivateKeyBaseDir = %GLOBALAPPDATA%\keys\private` (typically `C:\ProgramData\Veyon\keys\private`)
- `Authentication/PublicKeyBaseDir = %GLOBALAPPDATA%\keys\public` (typically `C:\ProgramData\Veyon\keys\public`)
- `Network/VeyonServerPort = 11100`

---

## 2. Windows Registry Verification

### Software SAS Policy (Rule 8)
- **Path:** `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
- **Value Name:** `SoftwareSASGeneration`
- **Type:** `REG_DWORD`
- **Meaning:**
  - `0`: None (SAS disabled for software)
  - `1`: Services (Background services can generate SAS)
  - `2`: Ease of Access applications
  - `3`: Services and Ease of Access applications
- **Requirement:** Must be set to `1` (or `3`) for Veyon Service to simulate SAS (Ctrl+Alt+Del) for remote login/unlock.
