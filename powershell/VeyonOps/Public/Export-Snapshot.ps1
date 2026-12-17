<#
.SYNOPSIS
    Exports system state snapshot before mutations.
.DESCRIPTION
    Captures Veyon configuration JSON, service state, firewall configuration,
    SAS registry policy, and key metadata into a single timestamped JSON snapshot.
    NEVER includes private key contents.
#>
function Export-Snapshot {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseApprovedVerbs', '')]
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $false)]
        [string]$DestinationPath,

        [Parameter(Mandatory = $false)]
        [string]$CliPath = "${env:ProgramFiles}\Veyon\veyon-cli.exe"
    )

    if (-not (Test-Path $CliPath)) {
        $found = Get-Command veyon-cli -ErrorAction SilentlyContinue
        if ($found) { $CliPath = $found.Source }
    }

    $timestamp = (Get-Date).ToString("yyyyMMdd_HHmmss")
    if ([string]::IsNullOrWhiteSpace($DestinationPath)) {
        $snapshotDir = Join-Path -Path (Get-Location) -ChildPath "snapshots"
        if (-not (Test-Path $snapshotDir)) {
            New-Item -ItemType Directory -Path $snapshotDir -Force | Out-Null
        }
        $DestinationPath = Join-Path -Path $snapshotDir -ChildPath "snapshot_$timestamp.json"
    }

    Write-Verbose "Creating system snapshot at: $DestinationPath..."

    # 1. Export Veyon Config
    $configContent = "{}"
    if ($CliPath -and (Test-Path $CliPath)) {
        $tempCfg = [System.IO.Path]::GetTempFileName()
        try {
            & $CliPath config export $tempCfg 2>&1 | Out-Null
            if (Test-Path $tempCfg) {
                $rawCfg = Get-Content -Path $tempCfg -Raw
                if ($rawCfg) { $configContent = $rawCfg }
            }
        }
        finally {
            if (Test-Path $tempCfg) { Remove-Item -Path $tempCfg -Force -ErrorAction SilentlyContinue }
        }
    }

    # 2. Service state
    $svcInfo = $null
    $svc = Get-Service -Name "VeyonService" -ErrorAction SilentlyContinue
    if ($svc) {
        $cimSvc = Get-CimInstance Win32_Service -Filter "Name='VeyonService'" -ErrorAction SilentlyContinue
        $svcInfo = @{
            Exists      = $true
            Status      = $svc.Status.ToString()
            StartupType = if ($cimSvc) { $cimSvc.StartMode } else { "Unknown" }
        }
    }
    else {
        $svcInfo = @{ Exists = $false; Status = "NotInstalled"; StartupType = "None" }
    }

    # 3. Firewall state (via fast netsh)
    $fwInfo = $null
    $fwOut = & netsh.exe advfirewall firewall show rule "name=Veyon-Server-11100" 2>&1 | Out-String
    if ($LASTEXITCODE -eq 0 -and $fwOut -notmatch "No rules match") {
        $fwInfo = @{
            Exists   = $true
            RuleName = "Veyon-Server-11100"
            Details  = $fwOut.Trim()
        }
    }
    else {
        $fwInfo = @{ Exists = $false }
    }

    # 4. SAS Policy
    $regPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    $sasVal = (Get-ItemProperty -Path $regPath -Name "SoftwareSASGeneration" -ErrorAction SilentlyContinue).SoftwareSASGeneration

    # 5. Key Metadata (Fingerprints and names ONLY - NEVER private keys)
    $keysMeta = @()
    if ($CliPath -and (Test-Path $CliPath)) {
        $keysOut = & $CliPath authkeys list details 2>&1
        foreach ($line in ($keysOut -split "`n")) {
            $p = $line.Split('|') | ForEach-Object { $_.Trim() }
            if ($p.Count -ge 5 -and $p[1] -notin @("NAME", "")) {
                $keysMeta += @{
                    Name        = $p[1]
                    Type        = $p[2]
                    PairId      = $p[3]
                    AccessGroup = $p[4]
                }
            }
        }
    }

    $snapshotData = [PSCustomObject]@{
        Timestamp    = (Get-Date).ToString("o")
        MachineName  = $env:COMPUTERNAME
        VeyonConfig  = $configContent
        Service      = $svcInfo
        Firewall     = $fwInfo
        SASPolicy    = $sasVal
        KeysMetadata = $keysMeta
    }

    $json = $snapshotData | ConvertTo-Json -Depth 5
    Set-Content -Path $DestinationPath -Value $json -Force -Encoding UTF8

    Write-Verbose "Snapshot exported successfully to $DestinationPath."

    return [PSCustomObject]@{
        Success      = $true
        SnapshotPath = $DestinationPath
        Timestamp    = $timestamp
        MachineName  = $env:COMPUTERNAME
        Summary      = "Captured config, service ($($svcInfo.Status)), firewall, SAS ($sasVal), and $(@($keysMeta).Count) key records."
    }
}
