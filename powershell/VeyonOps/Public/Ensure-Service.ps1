<#
.SYNOPSIS
    Ensures Veyon Windows Service is configured and in the target state.
.DESCRIPTION
    Configures startup type (default: Automatic) and state (default: Running)
    for VeyonService. Idempotent; reports whether changes were made.
#>
function Ensure-Service {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseApprovedVerbs', '')]
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $false)]
        [string]$ServiceName = "VeyonService",

        [Parameter(Mandatory = $false)]
        [ValidateSet("Running", "Stopped")]
        [string]$State = "Running",

        [Parameter(Mandatory = $false)]
        [ValidateSet("Automatic", "Manual", "Disabled")]
        [string]$StartupType = "Automatic"
    )

    Write-Verbose "Checking service '$ServiceName'..."
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue

    if (-not $svc) {
        Write-Verbose "Service '$ServiceName' does not exist."
        return [PSCustomObject]@{
            Success     = $false
            Changed     = $false
            Exists      = $false
            Status      = "NotInstalled"
            StartupType = "None"
            Message     = "Service '$ServiceName' was not found."
        }
    }

    $changed = $false
    $currentStatus = $svc.Status.ToString()
    $currentStartup = (Get-CimInstance Win32_Service -Filter "Name='$ServiceName'").StartMode

    # Normalize startup type name from Win32_Service (Auto -> Automatic)
    if ($currentStartup -eq "Auto") { $currentStartup = "Automatic" }

    # Configure startup type if different
    if ($currentStartup -ne $StartupType) {
        if ($PSCmdlet.ShouldProcess($ServiceName, "Set StartupType to $StartupType")) {
            Set-Service -Name $ServiceName -StartupType $StartupType -ErrorAction Stop
            $changed = $true
            Write-Verbose "Changed startup type to $StartupType."
        }
    }

    # Configure running state if different
    if ($State -eq "Running" -and $currentStatus -ne "Running") {
        if ($PSCmdlet.ShouldProcess($ServiceName, "Start Service")) {
            Start-Service -Name $ServiceName -ErrorAction Stop
            $svc.WaitForStatus("Running", [TimeSpan]::FromSeconds(10))
            $changed = $true
            Write-Verbose "Started service."
        }
    }
    elseif ($State -eq "Stopped" -and $currentStatus -ne "Stopped") {
        if ($PSCmdlet.ShouldProcess($ServiceName, "Stop Service")) {
            Stop-Service -Name $ServiceName -ErrorAction Stop
            $svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(10))
            $changed = $true
            Write-Verbose "Stopped service."
        }
    }

    $finalSvc = Get-Service -Name $ServiceName
    return [PSCustomObject]@{
        Success     = $true
        Changed     = $changed
        Exists      = $true
        Status      = $finalSvc.Status.ToString()
        StartupType = $StartupType
        Message     = "Service '$ServiceName' is in state $($finalSvc.Status)."
    }
}
