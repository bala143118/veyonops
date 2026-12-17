# VEYON OPS - Deployment Alternatives: SMB & Group Policy (GPO) Distribution

## Overview
While VEYON OPS defaults to WinRM / PowerShell Remoting for direct push provisioning, enterprise Windows Active Directory environments frequently utilize Group Policy Objects (GPO) and SMB network shares for automated public key distribution and fleet configuration.

This document provides step-by-step instructions and PowerShell automation scripts for deploying Veyon across fleets via SMB and Active Directory GPO.

---

## 1. Security Invariant Enforcement
> **CRITICAL INVARIANT:**
> The SMB share and GPO scripts must hold and distribute **ONLY the public key** (`teacher_public_key.pem`).
> Never place the private key, Master configuration credentials, or administrator passwords on an SMB share.

---

## 2. Setting Up the Secured Public Key SMB Share

Create a dedicated read-only network share on the Master server or Domain Controller.

```powershell
# Run on Teacher/Master PC or File Server as Administrator
$ShareDirectory = "C:\VeyonDeployment"
$PublicKeysDir = Join-Path $ShareDirectory "PublicKeys"
New-Item -ItemType Directory -Path $PublicKeysDir -Force

# Export Public Key only from Veyon
& "C:\Program Files\Veyon\veyon-cli.exe" authkeys export teacher/public "$PublicKeysDir\teacher_public_key.pem"

# Verify Invariant before sharing
$Content = Get-Content "$PublicKeysDir\teacher_public_key.pem" -Raw
if ($Content -match "PRIVATE KEY") {
    Remove-Item "$PublicKeysDir\teacher_public_key.pem" -Force
    throw "SECURITY INVARIANT VIOLATION: Private key detected. Share aborted."
}

# Create SMB Share: Domain Computers read-only, Domain Admins Full Control
New-SmbShare -Name "VeyonPublic$" `
             -Path $ShareDirectory `
             -ReadAccess "Domain Computers", "Domain Users" `
             -FullAccess "Domain Admins" `
             -Description "VEYON OPS Public Key & Config Repository"
```

---

## 3. Client Provisioning Startup Script (`GPO-Deploy-Veyon.ps1`)

Place this script into the Domain GPO Startup folder (`\\<domain>\sysvol\<domain>\Policies\{GUID}\Machine\Scripts\Startup`).

```powershell
<#
.SYNOPSIS
    GPO Computer Startup Script for Veyon Slave Provisioning.
.DESCRIPTION
    Runs as LocalSystem during computer boot.
    Imports public key from secure SMB share, scopes firewall, sets SAS policy,
    and enforces the core security invariant.
#>
[CmdletBinding()]
param(
    [string]$SmbServer = "\\master-pc.lab.local\VeyonPublic$",
    [string]$KeyName = "teacher"
)

$ErrorActionPreference = "Stop"

try {
    # 1. Verify Veyon CLI exists
    $VeyonCli = "C:\Program Files\Veyon\veyon-cli.exe"
    if (-not (Test-Path $VeyonCli)) {
        Write-Warning "Veyon not installed; skipping provisioning."
        exit 0
    }

    # 2. Copy Public Key from SMB Share
    $SmbKeyPath = "$SmbServer\PublicKeys\${KeyName}_public_key.pem"
    $LocalTempKey = "$env:TEMP\${KeyName}_public_key.pem"

    Copy-Item -Path $SmbKeyPath -Destination $LocalTempKey -Force

    # Double verify invariant on client
    $KeyData = Get-Content $LocalTempKey -Raw
    if ($KeyData -match "PRIVATE KEY") {
        Remove-Item $LocalTempKey -Force
        throw "INVARIANT VIOLATION: Private key found in public key source!"
    }

    # 3. Import Public Key
    & $VeyonCli authkeys import "$KeyName/public" $LocalTempKey

    # 4. Enforce Invariant: Purge any accidental private keys on slave
    & $VeyonCli authkeys delete "$KeyName/private" 2>$null

    # 5. Clean up temporary key file
    Remove-Item $LocalTempKey -Force -ErrorAction SilentlyContinue

    # 6. Ensure Windows Service is running and Automatic
    Set-Service -Name "VeyonService" -StartupType Automatic
    Start-Service -Name "VeyonService" -ErrorAction SilentlyContinue

    # 7. Ensure Firewall Rule (TCP 11100 scoped to Lab Subnet)
    netsh advfirewall firewall delete rule name="Veyon-Server-11100" 2>$null
    netsh advfirewall firewall add rule name="Veyon-Server-11100" dir=in action=allow protocol=TCP localport=11100 remoteip="192.168.1.0/24"

    # 8. Ensure Software SAS Generation Policy
    $SasPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    Set-ItemProperty -Path $SasPath -Name "SoftwareSASGeneration" -Value 1 -Type DWord -Force

    Write-Output "Veyon slave provisioning completed successfully."
    exit 0
}
catch {
    Write-Error "Provisioning failed: $_"
    exit 1
}
```

---

## 4. Group Policy Configuration Steps

1. Open `Group Policy Management Console` (`gpmc.msc`).
2. Create or edit a GPO linked to the Student Computers Organizational Unit (OU):
   - Example OU: `OU=Student-PCs,OU=Computers,DC=lab,DC=local`
3. Navigate to:
   - `Computer Configuration` -> `Policies` -> `Windows Settings` -> `Scripts (Startup/Shutdown)` -> `Startup`.
4. Click `Add...`:
   - Script Name: `powershell.exe`
   - Script Parameters: `-ExecutionPolicy Bypass -NonInteractive -File "\\<domain>\sysvol\<domain>\scripts\GPO-Deploy-Veyon.ps1"`
5. Optional: Configure Software Installation policy to automatically install Veyon MSI (`veyon-<version>-win64-setup.exe /S`) prior to script execution.
6. Run `gpupdate /force` on student PCs to test deployment.
