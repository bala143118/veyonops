# VeyonOps PowerShell Module
# Author: Balamurugan S

$publicScripts = Get-ChildItem -Path (Join-Path -Path $PSScriptRoot -ChildPath "Public\*.ps1")
foreach ($script in $publicScripts) {
    try {
        . $script.FullName
    }
    catch {
        Write-Error "Failed to dot-source script '$($script.FullName)': $_"
    }
}

Export-ModuleMember -Function @(
    "Ensure-VeyonInstalled",
    "Ensure-Service",
    "Ensure-Firewall",
    "Ensure-SAS",
    "Ensure-Keys",
    "Test-Invariant",
    "Export-Snapshot",
    "Restore-Snapshot"
)
