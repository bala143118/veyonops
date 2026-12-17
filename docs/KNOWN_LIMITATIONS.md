# Known Limitations & Verification Status

## 1. Verified in Local Environment
- **Operating System:** Windows 10/11 Enterprise x64.
- **Veyon Binary:** `C:\Program Files\Veyon\veyon-cli.exe` is installed and verified.
- **CLI Commands Verified:**
  - `authkeys list details`
  - `authkeys create`
  - `authkeys export`
  - `authkeys import`
  - `authkeys delete`
  - `service status`
  - `service start` / `stop` / `restart`
  - `config export` / `import` / `list` / `get` / `set`
- **Registry Setting:** `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\SoftwareSASGeneration` verified as DWORD with values 0, 1, 2, 3.

## 2. Unverified or Environment-Specific Limitations
- **Authenticated Network Probe:** `veyon-cli` does not provide a headless, non-interactive remote ping that verifies the asymmetric key handshake without opening a graphical master session or remote VNC connection. Therefore, the probe engine measures ICMP ping and TCP port 11100 connectivity independently and labels state (ICMP=yes, TCP=yes) as "service reachable" rather than claiming full cryptographic handshake authentication.
- **Hardware VM Cluster:** Automated provisioning via WinRM against a 4-node Hyper-V or VirtualBox lab cluster is provided as automated scripts (`lab/setup_lab.ps1`, `lab/smoke_test.ps1`). Physical/nested VM execution is dependent on hypervisor availability on the host; tests run on `FakeBackend` for continuous integration.
- **GTK3 Dependencies for WeasyPrint:** WeasyPrint requires native GTK3 C-libraries on Windows for rendering PDFs. If GTK3 is not present in the host system PATH, VEYON OPS automatically generates and serves standard responsive HTML readiness reports with browser print-to-PDF formatting.
