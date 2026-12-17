<#
.SYNOPSIS
    Restores system configuration from an exported snapshot.
.DESCRIPTION
    Rollback mechanism: Restores Veyon configuration JSON, service state,
    firewall rule configuration, and SAS policy from a snapshot file.
#>
function Restore-Snapshot {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseApprovedVerbs', '')]
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$SnapshotPath,

        [Parameter(Mandatory = $false)]
        [string]$CliPath = "${env:ProgramFiles}\Veyon\veyon-cli.exe"
    )

    if (-not (Test-Path $SnapshotPath)) {
        throw [System.IO.FileNotFoundException]::new("Snapshot file not found: $SnapshotPath")
    }

    if (-not (Test-Path $CliPath)) {
        $found = Get-Command veyon-cli -ErrorAction SilentlyContinue
        if ($found) { $CliPath = $found.Source }
    }

    Write-Verbose "Reading snapshot from $SnapshotPath..."
    $raw = Get-Content -Path $SnapshotPath -Raw
    $data = $raw | ConvertFrom-Json

    $changed = $false

    # 1. Restore Veyon Config
    if ($data.VeyonConfig -and $CliPath -and (Test-Path $CliPath)) {
        if ($PSCmdlet.ShouldProcess($SnapshotPath, "Restore Veyon configuration")) {
            $tempCfg = [System.IO.Path]::GetTempFileName()
            try {
                $cfgJson = if ($data.VeyonConfig -is [string]) { $data.VeyonConfig } else { $data.VeyonConfig | ConvertTo-Json -Depth 10 }
                Set-Content -Path $tempCfg -Value $cfgJson -Force -Encoding UTF8
                & $CliPath config import $tempCfg 2>&1 | Out-Null
                $changed = $true
                Write-Verbose "Restored Veyon configuration."
            }
            finally {
                if (Test-Path $tempCfg) { Remove-Item -Path $tempCfg -Force -ErrorAction SilentlyContinue }
            }
        }
    }

    # 2. Restore SAS Policy
    if ($null -ne $data.SASPolicy) {
        $targetVal = [int]$data.SASPolicy
        if ($PSCmdlet.ShouldProcess("Registry", "Restore SoftwareSASGeneration to $targetVal")) {
            $resSAS = Ensure-SAS -Value $targetVal
            if ($resSAS.Changed) { $changed = $true }
        }
    }

    # 3. Restore Firewall Rule
    if ($data.Firewall -and $data.Firewall.Exists) {
        if ($PSCmdlet.ShouldProcess("Firewall", "Restore firewall rule")) {
            $remoteAddr = if ($data.Firewall.RemoteAddress) { $data.Firewall.RemoteAddress -join "," } else { "192.168.1.0/24" }
            $resFw = Ensure-Firewall -Subnet $remoteAddr -Port ([int]$data.Firewall.LocalPort)
            if ($resFw.Changed) { $changed = $true }
        }
    }

    # 4. Restore Service State
    if ($data.Service -and $data.Service.Exists) {
        $targetStatus = if ($data.Service.Status -eq "Running") { "Running" } else { "Stopped" }
        $targetStartup = if ($data.Service.StartupType -in @("Auto", "Automatic")) { "Automatic" } else { "Manual" }
        if ($PSCmdlet.ShouldProcess("Service", "Restore service state to $targetStatus")) {
            $resSvc = Ensure-Service -State $targetStatus -StartupType $targetStartup
            if ($resSvc.Changed) { $changed = $true }
        }
    }

    Write-Verbose "Snapshot restore completed."

    return [PSCustomObject]@{
        Success      = $true
        Changed      = $changed
        RestoredPath = $SnapshotPath
        Timestamp    = $data.Timestamp
        Message      = "Restored snapshot successfully."
    }
}
