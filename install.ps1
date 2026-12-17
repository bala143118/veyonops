<#
.SYNOPSIS
    Single-command provisioning entry point for VEYON OPS.
.DESCRIPTION
    Automates setup of Master or Slave Veyon nodes:
    - Verifies Administrator privileges
    - Checks Veyon binaries and supported version range
    - Applies hardened service, firewall, and Software SAS policies
    - Enforces the Core Security Invariant for keys
    - Provisions local SQLite database with initial admin credentials
    - Generates pre-flight snapshot and initializes privileged helper
.PARAMETER Role
    Target node role: 'Master' or 'Slave'.
.PARAMETER PublicKeyPath
    Path to Master public key (required on Slave).
.PARAMETER Subnet
    Lab subnet for firewall scoping (default: 192.168.1.0/24).
.PARAMETER AdminPassword
    Master admin password. If omitted, a cryptographically secure random password is generated and displayed.
.EXAMPLE
    .\install.ps1 -Role Master -Subnet "192.168.1.0/24"
.EXAMPLE
    .\install.ps1 -Role Slave -PublicKeyPath "\\master\keys\teacher_public.pem"
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '')]
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Position = 0, Mandatory = $true)]
    [ValidateSet("Master", "Slave")]
    [string]$Role,

    [Parameter(Mandatory = $false)]
    [string]$PublicKeyPath,

    [Parameter(Mandatory = $false)]
    [string]$Subnet = "192.168.1.0/24",

    [Parameter(Mandatory = $false)]
    [string]$AdminPassword
)

$script:ExitCode = 0

function Write-OpsLog {
    param([string]$Message, [string]$Level = "INFO")
    $ts = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $color = switch ($Level) {
        "ERROR"   { "Red" }
        "WARN"    { "Yellow" }
        "SUCCESS" { "Green" }
        default   { "Cyan" }
    }
    Write-Host "[$ts] [$Level] $Message" -ForegroundColor $color
}

Write-OpsLog "=========================================================="
Write-OpsLog "  VEYON OPS - Provisioning & Security Layer"
Write-OpsLog "  Target Role: $Role"
Write-OpsLog "=========================================================="

# 1. Verify Administrator Privileges (Exit Code 2 if non-admin)
$currentUser = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = $currentUser.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-OpsLog "This script must be executed in an elevated PowerShell session (Run as Administrator)." "ERROR"
    $script:ExitCode = 2
    exit $script:ExitCode
}
Write-OpsLog "Administrator privileges verified." "SUCCESS"

# Import VeyonOps Module
$moduleDir = Join-Path -Path $PSScriptRoot -ChildPath "powershell\VeyonOps"
$moduleFile = Join-Path -Path $moduleDir -ChildPath "VeyonOps.psd1"
if (-not (Test-Path $moduleFile)) {
    Write-OpsLog "Cannot find VeyonOps module at $moduleFile" "ERROR"
    $script:ExitCode = 1
    exit $script:ExitCode
}
Import-Module $moduleFile -Force

# 2. Check Veyon Binaries and Version (Exit Code 3 if missing)
$installed = Ensure-VeyonInstalled
if (-not $installed.Installed) {
    Write-OpsLog "Veyon binaries are not installed or cannot be located in standard paths." "ERROR"
    $script:ExitCode = 3
    exit $script:ExitCode
}
Write-OpsLog "Veyon installation verified: $($installed.CliPath) (Version: $($installed.Version))" "SUCCESS"

# 3. Apply Restrictive ACLs on Installation Directory and Data (Section 7)
try {
    Write-OpsLog "Applying restrictive security ACLs (Administrators + SYSTEM only)..."
    $acl = Get-Acl -Path $PSScriptRoot
    $acl.SetAccessRuleProtection($true, $false) # Disable inheritance, remove inherited rules
    $adminRule = [System.Security.AccessControl.FileSystemAccessRule]::new(
        "BUILTIN\Administrators", "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow"
    )
    $systemRule = [System.Security.AccessControl.FileSystemAccessRule]::new(
        "NT AUTHORITY\SYSTEM", "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow"
    )
    $acl.AddAccessRule($adminRule)
    $acl.AddAccessRule($systemRule)
    Set-Acl -Path $PSScriptRoot -AclObject $acl
    Write-OpsLog "Directory ACLs secured." "SUCCESS"
}
catch {
    Write-OpsLog "Warning: Could not set directory ACLs: $_" "WARN"
}

# 4. Ensure Service, Firewall, and SAS Policy
try {
    Write-OpsLog "Ensuring VeyonService is running with Automatic startup..."
    $svcRes = Ensure-Service -ServiceName "VeyonService" -State "Running" -StartupType "Automatic"
    Write-OpsLog "Service status: $($svcRes.Status) (Changed: $($svcRes.Changed))" "SUCCESS"

    Write-OpsLog "Configuring Windows Firewall inbound rule for port 11100 (Scoped to $Subnet)..."
    $fwRes = Ensure-Firewall -Port 11100 -Subnet $Subnet -Protocol "TCP"
    Write-OpsLog "Firewall rule: $($fwRes.RuleName) scoped to $($fwRes.Subnet) (Changed: $($fwRes.Changed))" "SUCCESS"

    Write-OpsLog "Configuring Windows Software SAS policy..."
    $sasRes = Ensure-SAS -Value 1
    Write-OpsLog "Software SAS policy set to $($sasRes.Value) (Changed: $($sasRes.Changed))" "SUCCESS"
}
catch {
    Write-OpsLog "Configuration failed during system ensure steps: $_" "ERROR"
    $script:ExitCode = 1
    exit $script:ExitCode
}

# 5. Key Configuration according to Role
try {
    if ($Role -eq "Master") {
        Write-OpsLog "Ensuring Master keypair..."
        $keyRes = Ensure-Keys -Role "Master" -KeyName "teacher"
        Write-OpsLog "Keypair status: Private=$($keyRes.HasPrivateKey), Public=$($keyRes.HasPublicKey)" "SUCCESS"
    }
    else {
        if (-not $PublicKeyPath -or -not (Test-Path $PublicKeyPath)) {
            Write-OpsLog "Slave setup requires a valid -PublicKeyPath pointing to Master's public key." "ERROR"
            $script:ExitCode = 1
            exit $script:ExitCode
        }
        Write-OpsLog "Importing public key on Slave from $PublicKeyPath..."
        $keyRes = Ensure-Keys -Role "Slave" -KeyName "teacher" -PublicKeyPath $PublicKeyPath
        Write-OpsLog "Slave key status: Public=$($keyRes.HasPublicKey), Private=$($keyRes.HasPrivateKey)" "SUCCESS"
    }
}
catch {
    Write-OpsLog "Key provisioning failed: $_" "ERROR"
    $script:ExitCode = 1
    exit $script:ExitCode
}

# 6. Verify Core Security Invariant (Exit Code 4 if violated)
Write-OpsLog "Verifying Core Security Invariant..."
$invRes = Test-Invariant -Role $Role
if (-not $invRes.InvariantPassed) {
    Write-OpsLog "SECURITY INVARIANT VIOLATION: $($invRes.Details)" "ERROR"
    $script:ExitCode = 4
    exit $script:ExitCode
}
Write-OpsLog "Security invariant verified: $($invRes.Details)" "SUCCESS"

# 7. Master-specific setup: DB, Admin User, Snapshot, Helper
if ($Role -eq "Master") {
    # Pre-flight Snapshot
    try {
        Write-OpsLog "Exporting pre-flight snapshot..."
        $snapRes = Export-Snapshot
        Write-OpsLog "Snapshot exported: $($snapRes.SnapshotPath)" "SUCCESS"
    }
    catch {
        Write-OpsLog "Warning: Could not export pre-flight snapshot: $_" "WARN"
    }

    # Python initialization & Admin user creation
    $pyExe = Join-Path -Path $PSScriptRoot -ChildPath ".venv\Scripts\python.exe"
    if (-not (Test-Path $pyExe)) {
        $pyExe = (Get-Command python -ErrorAction SilentlyContinue).Source
    }

    if ($pyExe) {
        Write-OpsLog "Initializing VEYON OPS database and security credentials..."
        # If AdminPassword was not provided, generate a strong random 20-character password
        if ([string]::IsNullOrWhiteSpace($AdminPassword)) {
            $chars = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*"
            $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
            $bytes = [byte[]]::new(20)
            $rng.GetBytes($bytes)
            $AdminPassword = -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
            $generated = $true
        }
        else {
            $generated = $false
        }

        # Initialize DB and create admin via Python CLI helper
        $initScript = @"
from app import create_app
from app.models import db, User
from app.auth.passwords import hash_password

app = create_app()
with app.app_context():
    db.create_all()
    admin = db.session.query(User).filter_by(username='admin').first()
    if not admin:
        pw_h = hash_password('$AdminPassword')
        admin = User(username='admin', pw_hash=pw_h, role='admin')
        db.session.add(admin)
        db.session.commit()
        print('ADMIN_CREATED')
    else:
        print('ADMIN_EXISTS')
"@
        try {
            $res = & $pyExe -c $initScript 2>&1
            Write-OpsLog "Database initialized. ($res)" "SUCCESS"
            if ($generated) {
                Write-OpsLog "--------------------------------------------------------" "SUCCESS"
                Write-OpsLog "  MASTER ADMIN CREDENTIALS GENERATED (Save immediately):" "SUCCESS"
                Write-OpsLog "  Username: admin" "SUCCESS"
                Write-OpsLog "  Password: $AdminPassword" "SUCCESS"
                Write-OpsLog "--------------------------------------------------------" "SUCCESS"
            }
        }
        catch {
            Write-OpsLog "Warning during database initialization: $_" "WARN"
        }
    }
}

Write-OpsLog "VEYON OPS provisioning completed successfully for Role: $Role." "SUCCESS"
exit $script:ExitCode
