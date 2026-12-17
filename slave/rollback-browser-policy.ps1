<#
.SYNOPSIS
    Rolls back and restores original browser policies on student PC.
.DESCRIPTION
    Uses original_browser_policies.json snapshot if present to restore the exact original registry state,
    preserving preexisting institutional policies rather than blank resetting.
#>
$ErrorActionPreference = "SilentlyContinue"

Write-Host "==========================================================" -ForegroundColor Yellow
Write-Host "  VEYON OPS - Exact Browser Policy Rollback" -ForegroundColor Yellow
Write-Host "==========================================================" -ForegroundColor Yellow

$backupFile = Join-Path -Path $PSScriptRoot -ChildPath "original_browser_policies.json"

$policyKeys = @(
    "HKLM:\SOFTWARE\Policies\Microsoft\Edge",
    "HKCU:\SOFTWARE\Policies\Microsoft\Edge",
    "HKLM:\SOFTWARE\Policies\Google\Chrome",
    "HKCU:\SOFTWARE\Policies\Google\Chrome"
)

if (Test-Path $backupFile) {
    try {
        $json = Get-Content -Path $backupFile -Raw -Encoding UTF8 | ConvertFrom-Json
        Write-Host "[+] Restoring exact original registry snapshot from $backupFile..." -ForegroundColor Cyan

        foreach ($keyPath in $policyKeys) {
            $keyData = $json.$keyPath
            if ($null -eq $keyData) {
                # Key did not exist originally: clean up created properties
                Remove-ItemProperty -Path $keyPath -Name "URLBlocklist" -Force -ErrorAction SilentlyContinue
                Remove-ItemProperty -Path $keyPath -Name "URLAllowlist" -Force -ErrorAction SilentlyContinue
                Remove-ItemProperty -Path $keyPath -Name "InPrivateModeAvailability" -Force -ErrorAction SilentlyContinue
                Remove-ItemProperty -Path $keyPath -Name "IncognitoModeAvailability" -Force -ErrorAction SilentlyContinue
                Remove-Item -Path (Join-Path $keyPath "URLBlocklist") -Recurse -Force -ErrorAction SilentlyContinue
                Remove-Item -Path (Join-Path $keyPath "URLAllowlist") -Recurse -Force -ErrorAction SilentlyContinue
            } else {
                # Key existed originally: restore each property or remove Veyon additions
                $props = @("URLBlocklist", "URLAllowlist", "InPrivateModeAvailability", "IncognitoModeAvailability")
                foreach ($propName in $props) {
                    if ($keyData.PSObject.Properties[$propName]) {
                        Set-ItemProperty -Path $keyPath -Name $propName -Value $keyData.$propName -Force
                        Write-Host "    [Restored] $keyPath -> $propName = $($keyData.$propName)" -ForegroundColor DarkGray
                    } else {
                        Remove-ItemProperty -Path $keyPath -Name $propName -Force -ErrorAction SilentlyContinue
                    }
                }
            }
        }
        Remove-Item -Path $backupFile -Force -ErrorAction SilentlyContinue
        Write-Host "[+] Exact original policy state restored." -ForegroundColor Green
        exit 0
    } catch {
        Write-Warning "Failed reading snapshot file: $_. Falling back to default cleanup."
    }
}

# Fallback cleanup if no snapshot was found
foreach ($keyPath in $policyKeys) {
    Remove-ItemProperty -Path $keyPath -Name "URLBlocklist" -Force -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $keyPath -Name "URLAllowlist" -Force -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $keyPath -Name "InPrivateModeAvailability" -Force -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $keyPath -Name "IncognitoModeAvailability" -Force -ErrorAction SilentlyContinue
    Remove-Item -Path (Join-Path $keyPath "URLBlocklist") -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -Path (Join-Path $keyPath "URLAllowlist") -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "[+] Cleared Veyon policies from $keyPath" -ForegroundColor DarkGray
}

Write-Host "[+] Browser policy rollback complete." -ForegroundColor Green
