<#
.SYNOPSIS
    Ensures Windows Software SAS policy is enabled for Veyon Service.
.DESCRIPTION
    Sets SoftwareSASGeneration to 1 (Services) or 3 (Services and Ease of Access)
    under HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System.
    Allows Veyon Service to simulate SAS (Ctrl+Alt+Del) for remote unlocking.
#>
function Ensure-SAS {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseApprovedVerbs', '')]
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $false)]
        [ValidateSet(1, 3)]
        [int]$Value = 1
    )

    $regPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    $valName = "SoftwareSASGeneration"

    Write-Verbose "Checking Software SAS policy at $regPath..."

    if (-not (Test-Path $regPath)) {
        if ($PSCmdlet.ShouldProcess($regPath, "Create registry key")) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
        }
    }

    $currentVal = (Get-ItemProperty -Path $regPath -Name $valName -ErrorAction SilentlyContinue).$valName

    if ($null -ne $currentVal -and $currentVal -eq $Value) {
        Write-Verbose "SoftwareSASGeneration is already set to $Value."
        return [PSCustomObject]@{
            Success = $true
            Changed = $false
            Value   = $Value
            Path    = $regPath
            Message = "SoftwareSASGeneration is already set to $Value."
        }
    }

    if ($PSCmdlet.ShouldProcess($regPath, "Set $valName to $Value")) {
        Set-ItemProperty -Path $regPath -Name $valName -Value $Value -Type DWord -Force -ErrorAction Stop
        Write-Verbose "Updated $valName to $Value."
        return [PSCustomObject]@{
            Success = $true
            Changed = $true
            Value   = $Value
            Path    = $regPath
            Message = "SoftwareSASGeneration set to $Value."
        }
    }

    return [PSCustomObject]@{
        Success = $true
        Changed = $true
        Value   = $Value
        Path    = $regPath
        Message = "WhatIf execution: no changes made."
    }
}
