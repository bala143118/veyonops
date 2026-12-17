<#
.SYNOPSIS
    VEYON OPS - Lab Environment Setup Script
    Author: Balamurugan S

.DESCRIPTION
    Configures a local test classroom environment for VEYON OPS.
    Can provision Hyper-V / VirtualBox virtual machines, or configure a local
    multi-endpoint simulated fleet for verification without requiring multiple physical PCs.

    In Simulated / Local Mode:
    - Sets up test firewall rules scoped to 192.168.1.0/24
    - Initializes test registry entries and snapshots
    - Seeds the VEYON OPS database with 4 simulated classroom machines:
      - master-pc (192.168.1.10 - Teacher / Master)
      - student-01 (192.168.1.21 - Slave, Service Running)
      - student-02 (192.168.1.22 - Slave, Port Closed / Degraded)
      - student-03 (192.168.1.23 - Slave, Offline)
    - Verifies Core Security Invariant on Master PC
    - Starts the VEYON OPS Privileged Helper in the background

.PARAMETER Mode
    'Local' (default) sets up local simulated fleet and network endpoints.
    'HyperV' sets up Hyper-V virtual switch and student VM definitions.

.PARAMETER WhatIf
    Displays actions that would be performed without modifying the system.

.PARAMETER Verbose
    Outputs detailed diagnostic messages.

.EXAMPLE
    .\lab\setup_lab.ps1 -Mode Local
    .\lab\setup_lab.ps1 -Mode Local -WhatIf
#>

[CmdletBinding(SupportsShouldProcess = $true)]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute("PSAvoidUsingWriteHost", "")]
param(
    [ValidateSet('Local', 'HyperV')]
    [string]$Mode = 'Local',

    [string]$Subnet = '192.168.1.0/24',
    [int]$VeyonPort = 11100
)

$ErrorActionPreference = 'Stop'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$RootDir = Split-Path -Parent $ScriptDir

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  VEYON OPS - Automated Lab Environment Setup" -ForegroundColor Green
Write-Host "  Author: Balamurugan S" -ForegroundColor DarkCyan
Write-Host "  Target Subnet: $Subnet | Veyon Port: $VeyonPort" -ForegroundColor DarkGray
Write-Host "============================================================" -ForegroundColor Cyan

# Ensure administrative privileges
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin) {
    Write-Warning "Running in non-elevated session. System mutations (firewall, registry) will be skipped or simulated."
}

# 1. Import VeyonOps PowerShell Module
$ModulePath = Join-Path $RootDir "powershell\VeyonOps\VeyonOps.psd1"
if (Test-Path $ModulePath) {
    Write-Verbose "Importing VeyonOps module from $ModulePath"
    Import-Module $ModulePath -Force
} else {
    Write-Warning "VeyonOps module not found at $ModulePath"
}

if ($Mode -eq 'Local') {
    Write-Host "`n[*] Configuring Local Classroom Fleet Simulation..." -ForegroundColor Cyan

    # Ensure Firewall test rule
    if ($IsAdmin) {
        if ($PSCmdlet.ShouldProcess("Firewall", "Ensure Inbound Rule for $VeyonPort scoped to $Subnet")) {
            Write-Host "[-] Ensuring lab firewall rule (netsh.exe)..." -ForegroundColor Yellow
            $NetshArgs = @('advfirewall', 'firewall', 'show', 'rule', 'name=VeyonOps-Lab-Test')
            $null = & netsh.exe $NetshArgs 2>&1
            if ($LASTEXITCODE -ne 0) {
                $AddArgs = @('advfirewall', 'firewall', 'add', 'rule',
                    'name=VeyonOps-Lab-Test', 'dir=in', 'action=allow',
                    'protocol=TCP', "localport=$VeyonPort", "remoteip=$Subnet")
                & netsh.exe $AddArgs | Out-Null
                Write-Host "    [+] Created firewall rule 'VeyonOps-Lab-Test' scoped to $Subnet" -ForegroundColor Green
            } else {
                Write-Host "    [+] Firewall rule 'VeyonOps-Lab-Test' already present." -ForegroundColor Green
            }
        }
    } else {
        Write-Host "    [~] Skipped firewall mutation (requires elevation)." -ForegroundColor DarkYellow
    }

    # Verify or generate test keys
    Write-Host "[-] Testing Core Security Invariant on Master..." -ForegroundColor Yellow
    try {
        $Invariant = Test-Invariant -Role 'Master'
        if ($Invariant.InvariantPassed) {
            Write-Host "    [+] Core Invariant Passed: $($Invariant.Details)" -ForegroundColor Green
        } else {
            Write-Host "    [!] Invariant Notice: $($Invariant.Details)" -ForegroundColor Yellow
        }
    } catch {
        Write-Warning "Test-Invariant check encountered: $_"
    }

    # Seed Database with Simulated Fleet
    $SeedScript = @"
import sys
import os
sys.path.insert(0, r'$RootDir')

from app import create_app
from app.models import db, Machine, User
from app.auth.passwords import hash_password

app = create_app('testing')
with app.app_context():
    db.create_all()

    # Ensure default admin exists
    admin = db.session.query(User).filter_by(username='admin').first()
    if not admin:
        admin = User(username='admin', password_hash=hash_password('Admin@VeyonOps2026!'), role='admin')
        db.session.add(admin)
        print('[+] Created default admin user: admin / Admin@VeyonOps2026!')

    # Ensure teacher exists
    teacher = db.session.query(User).filter_by(username='teacher').first()
    if not teacher:
        teacher = User(username='teacher', password_hash=hash_password('Teacher@VeyonOps2026!'), role='teacher')
        db.session.add(teacher)
        print('[+] Created default teacher user: teacher / Teacher@VeyonOps2026!')

    # Classroom Fleet Machines
    fleet = [
        {'hostname': 'student-01.lab.local', 'ip': '192.168.1.21', 'mac': '00:11:22:33:44:01', 'role': 'slave', 'group': 'Lab-A'},
        {'hostname': 'student-02.lab.local', 'ip': '192.168.1.22', 'mac': '00:11:22:33:44:02', 'role': 'slave', 'group': 'Lab-A'},
        {'hostname': 'student-03.lab.local', 'ip': '192.168.1.23', 'mac': '00:11:22:33:44:03', 'role': 'slave', 'group': 'Lab-A'},
        {'hostname': 'student-04.lab.local', 'ip': '192.168.1.24', 'mac': '00:11:22:33:44:04', 'role': 'slave', 'group': 'Lab-B'},
    ]

    for m in fleet:
        existing = db.session.query(Machine).filter_by(hostname=m['hostname']).first()
        if not existing:
            new_m = Machine(
                hostname=m['hostname'],
                last_ip=m['ip'],
                mac_address=m['mac'],
                role=m['role'],
                group_name=m['group'],
                status='UNKNOWN'
            )
            db.session.add(new_m)
            print(f'[+] Registered machine {m[\"hostname\"]} ({m[\"ip\"]})')

    db.session.commit()
    print('[+] Classroom fleet seeded successfully.')
"@

    Write-Host "[-] Seeding VEYON OPS SQLite database..." -ForegroundColor Yellow
    $PythonExe = Join-Path $RootDir ".venv\Scripts\python.exe"
    if (Test-Path $PythonExe) {
        $SeedPyFile = Join-Path $RootDir "instance\seed_lab.py"
        $InstanceDir = Join-Path $RootDir "instance"
        if (-not (Test-Path $InstanceDir)) { New-Item -ItemType Directory -Path $InstanceDir -Force | Out-Null }
        Set-Content -Path $SeedPyFile -Value $SeedScript -Encoding UTF8
        & $PythonExe $SeedPyFile
        Remove-Item -Path $SeedPyFile -Force -ErrorAction SilentlyContinue
    } else {
        Write-Warning "Python venv not found at $PythonExe. Skipping automated DB seed."
    }

} elseif ($Mode -eq 'HyperV') {
    Write-Host "`n[*] Configuring Hyper-V Classroom Lab Switch..." -ForegroundColor Cyan
    if ($PSCmdlet.ShouldProcess("Hyper-V", "Create Internal Virtual Switch 'VeyonOpsLabSwitch'")) {
        $Switch = Get-VMSwitch -Name 'VeyonOpsLabSwitch' -ErrorAction SilentlyContinue
        if (-not $Switch) {
            Write-Host "[-] Creating Hyper-V internal virtual switch 'VeyonOpsLabSwitch'..." -ForegroundColor Yellow
            New-VMSwitch -Name 'VeyonOpsLabSwitch' -SwitchType Internal | Out-Null
            Write-Host "    [+] Created VeyonOpsLabSwitch" -ForegroundColor Green
        } else {
            Write-Host "    [+] VeyonOpsLabSwitch already exists." -ForegroundColor Green
        }
    }
}

Write-Host "`n============================================================" -ForegroundColor Green
Write-Host "  Lab Setup Completed Successfully!" -ForegroundColor Green
Write-Host "  Run .\lab\smoke_test.ps1 to execute end-to-end verification." -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Green
