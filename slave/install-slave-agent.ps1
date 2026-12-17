<#
.SYNOPSIS
    Installs and provisions the VEYON OPS Interactive Desktop Slave Agent.
.DESCRIPTION
    Provisions the Slave Agent on Windows:
    - Runs in the active interactive user session (Session 1+) avoiding Session 0 isolation.
    - Scopes Windows Firewall for TCP port 11105.
    - Registers a Windows Scheduled Task (AtLogon) for automated, resilient recovery.
    - Starts the agent immediately.
.PARAMETER Port
    Listening port (default: 11105).
.PARAMETER MasterSubnet
    Subnet / IP of the Teacher Master PC for firewall scoping (default: 0.0.0.0/0 or local subnet).
.PARAMETER SecretKey
    Cluster shared secret key for HMAC token verification.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [int]$Port = 11105,

    [Parameter(Mandatory = $false)]
    [string]$MasterSubnet = "Any",

    [Parameter(Mandatory = $false)]
    [string]$SecretKey = "veyon-ops-cluster-default-secret-2026"
)

function Write-AgentLog {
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

Write-AgentLog "=========================================================="
Write-AgentLog "  VEYON OPS - Slave Interactive Desktop Agent Provisioning"
Write-AgentLog "=========================================================="

# 1. Privilege Check
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-AgentLog "This script must be executed as Administrator." "ERROR"
    exit 2
}

$agentScript = Join-Path -Path $PSScriptRoot -ChildPath "agent.py"
if (-not (Test-Path $agentScript)) {
    Write-AgentLog "Cannot find agent.py at $agentScript" "ERROR"
    exit 1
}

# 2. Configure Windows Firewall
$ruleName = "VEYON-OPS-Slave-Desktop-Agent"
Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue | Out-Null
Write-AgentLog "Configuring Windows Firewall rule '$ruleName' for port $Port..."
New-NetFirewallRule -DisplayName $ruleName `
    -Direction Inbound `
    -Protocol TCP `
    -LocalPort $Port `
    -Action Allow `
    -RemoteAddress $MasterSubnet `
    -Profile Any | Out-Null
Write-AgentLog "Firewall rule created and scoped." "SUCCESS"

# 3. Locate Python executable
$pythonExe = (Get-Command python.exe -ErrorAction SilentlyContinue).Source
if (-not $pythonExe) {
    $candidates = @(
        "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Python310\python.exe",
        "C:\Python311\python.exe",
        "C:\Python312\python.exe",
        "C:\Python310\python.exe",
        "C:\Program Files\Python311\python.exe",
        "C:\Program Files\Python312\python.exe",
        "C:\Program Files\Python310\python.exe"
    )
    foreach ($cand in $candidates) {
        if (Test-Path $cand) {
            $pythonExe = $cand
            break
        }
    }
}
if (-not $pythonExe -or -not (Test-Path $pythonExe)) {
    Write-AgentLog "Python executable not found. Please install Python 3.10+." "ERROR"
    exit 1
}
Write-AgentLog "Python detected at: $pythonExe"

# Ensure Pillow is available for screen capture
Write-AgentLog "Checking screen capture prerequisites (Pillow)..."
& $pythonExe -c "import PIL" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-AgentLog "Installing Pillow for screen capture..."
    & $pythonExe -m pip install --quiet pillow
}

# 4. Register Windows Scheduled Task for Interactive User Logon (Session 1+)
$taskName = "VeyonOpsSlaveAgent"
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue | Out-Null

$action = New-ScheduledTaskAction -Execute $pythonExe -Argument "`"$agentScript`" --port $Port --secret `"$SecretKey`""
$trigger = New-ScheduledTaskTrigger -AtLogOn
$principal = New-ScheduledTaskPrincipal -GroupId "BUILTIN\Users" -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings | Out-Null
Write-AgentLog "Scheduled Task '$taskName' registered for interactive logon." "SUCCESS"

# 5. Start Agent Immediately
Write-AgentLog "Starting agent in current interactive session..."
Start-Process -FilePath $pythonExe -ArgumentList "`"$agentScript`" --port $Port --secret `"$SecretKey`"" -WindowStyle Hidden
Write-AgentLog "Slave Desktop Agent is now running on port $Port." "SUCCESS"
Write-AgentLog "=========================================================="
