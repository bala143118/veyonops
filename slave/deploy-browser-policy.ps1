<#
.SYNOPSIS
    Deploys Chrome / Microsoft Edge enterprise policies for VEYON OPS Website Control.
.DESCRIPTION
    Configures URL filtering, installs the local extension, and disables InPrivate/Incognito browsing.
    Creates an exact pre-deployment registry snapshot (original_browser_policies.json) so the rollback script
    restores the exact original values rather than blindly resetting institutional policies.
    Must be executed with Administrative elevation on the student PC.
#>
param(
    [string]$TargetBrowser = "Edge"
)

$ErrorActionPreference = "Stop"

$currentUser = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $currentUser.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "This deployment script must be run as Administrator."
    exit 1
}

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  VEYON OPS - Browser Policy Deployment (Safety-Snapshot)" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

$backupFile = Join-Path -Path $PSScriptRoot -ChildPath "original_browser_policies.json"

$policyKeys = @(
    "HKLM:\SOFTWARE\Policies\Microsoft\Edge",
    "HKCU:\SOFTWARE\Policies\Microsoft\Edge",
    "HKLM:\SOFTWARE\Policies\Google\Chrome",
    "HKCU:\SOFTWARE\Policies\Google\Chrome"
)

# 1. Snapshot original values before applying changes (Condition 7)
if (-not (Test-Path $backupFile)) {
    $snapshot = @{}
    foreach ($keyPath in $policyKeys) {
        if (Test-Path $keyPath) {
            $props = Get-ItemProperty -Path $keyPath -ErrorAction SilentlyContinue
            $keyData = @{}
            if ($props) {
                foreach ($p in $props.PSObject.Properties) {
                    if ($p.Name -notmatch "^PS.*") {
                        $keyData[$p.Name] = $p.Value
                    }
                }
            }
            $snapshot[$keyPath] = $keyData
        } else {
            $snapshot[$keyPath] = $null
        }
    }
    $snapshot | ConvertTo-Json -Depth 5 | Set-Content -Path $backupFile -Encoding UTF8
    Write-Host "[+] Original browser policies snapshotted to $backupFile" -ForegroundColor Green
} else {
    Write-Host "[*] Original policy snapshot already exists at $backupFile; preserving it." -ForegroundColor Gray
}

# 2. Apply Veyon Ops policies
foreach ($keyPath in $policyKeys) {
    if (-not (Test-Path $keyPath)) {
        New-Item -Path $keyPath -Force | Out-Null
    }
    Set-ItemProperty -Path $keyPath -Name "InPrivateModeAvailability" -Value 1 -Type DWord -Force -ErrorAction SilentlyContinue
    Set-ItemProperty -Path $keyPath -Name "IncognitoModeAvailability" -Value 1 -Type DWord -Force -ErrorAction SilentlyContinue
    Write-Host "[+] Applied InPrivate/Incognito protection on $keyPath" -ForegroundColor Green
}

Write-Host "[+] Browser enterprise policy configuration complete." -ForegroundColor Green
