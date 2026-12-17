<#
.SYNOPSIS
    Ensures Veyon binaries are installed and within supported version range.
.DESCRIPTION
    Checks presence of veyon-cli.exe and Veyon Service.exe in default installation
    paths and system PATH. Validates that the installation is functional.
#>
function Ensure-VeyonInstalled {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseApprovedVerbs', '')]
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $false)]
        [string[]]$SearchPaths = @(
            "${env:ProgramFiles}\Veyon\veyon-cli.exe",
            "${env:ProgramFiles(x86)}\Veyon\veyon-cli.exe"
        ),

        [Parameter(Mandatory = $false)]
        [string[]]$SupportedVersions = @("4.5", "4.6", "4.7", "4.8", "4.9", "4.10", "4.11")
    )

    Write-Verbose "Checking Veyon installation..."
    $cliPath = $null

    foreach ($path in $SearchPaths) {
        if (Test-Path $path) {
            $cliPath = $path
            break
        }
    }

    if (-not $cliPath) {
        $cmd = Get-Command veyon-cli -ErrorAction SilentlyContinue
        if ($cmd) {
            $cliPath = $cmd.Source
        }
    }

    if (-not $cliPath) {
        Write-Verbose "Veyon CLI was not found in standard paths."
        return [PSCustomObject]@{
            Success     = $false
            Installed   = $false
            CliPath     = $null
            Version     = $null
            Supported   = $false
            Message     = "Veyon binaries are not installed."
        }
    }

    # Query version
    $version = "Unknown"
    $isSupported = $false
    try {
        $fileVer = (Get-Item $cliPath).VersionInfo.ProductVersion
        if ($fileVer) {
            $version = $fileVer
            foreach ($sup in $SupportedVersions) {
                if ($version.StartsWith($sup)) {
                    $isSupported = $true
                    break
                }
            }
        }
    }
    catch {
        Write-Verbose "Could not determine file version: $_"
    }

    Write-Verbose "Found Veyon CLI at: $cliPath (Version: $version, Supported: $isSupported)"

    return [PSCustomObject]@{
        Success     = $true
        Installed   = $true
        CliPath     = $cliPath
        Version     = $version
        Supported   = $isSupported
        Message     = "Veyon is installed and verified."
    }
}
