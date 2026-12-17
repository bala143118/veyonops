<#
.SYNOPSIS
    Ensures inbound Windows Firewall rule is created and scoped to a specific subnet.
.DESCRIPTION
    Creates or updates the inbound firewall rule for Veyon port 11100.
    Enforces that remote addresses must be scoped to a subnet, never 'Any'.
#>
function Ensure-Firewall {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseApprovedVerbs', '')]
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $false)]
        [string]$RuleName = "Veyon-Server-11100",

        [Parameter(Mandatory = $false)]
        [int]$Port = 11100,

        [Parameter(Mandatory = $false)]
        [ValidateNotNullOrEmpty()]
        [string]$Subnet = "192.168.1.0/24",

        [Parameter(Mandatory = $false)]
        [ValidateSet("TCP", "UDP")]
        [string]$Protocol = "TCP"
    )

    # Security check: Never allow unscoped subnet (Section 6.1)
    $unscoped = @("any", "*", "0.0.0.0/0", "internet")
    if ($unscoped -contains $Subnet.Trim().ToLower()) {
        throw [System.ArgumentException]::new(
            "Firewall rule must be scoped to a specific subnet, never '$Subnet'."
        )
    }

    Write-Verbose "Checking firewall rule '$RuleName' for port $Port ($Protocol) scoped to $Subnet..."

    $queryOut = & netsh.exe advfirewall firewall show rule "name=$RuleName" 2>&1 | Out-String
    $ruleExists = ($LASTEXITCODE -eq 0 -and $queryOut -notmatch "No rules match")

    if ($ruleExists) {
        $portMatches = ($queryOut -match "LocalPort:\s+.*$Port")
        $protoMatches = ($queryOut -match "Protocol:\s+.*$Protocol")
        $subnetMatches = ($queryOut -match "RemoteIP:\s+.*$([regex]::Escape($Subnet))")
        $enabledMatches = ($queryOut -match "Enabled:\s+.*Yes")

        if ($portMatches -and $protoMatches -and $subnetMatches -and $enabledMatches) {
            Write-Verbose "Firewall rule '$RuleName' already properly configured."
            return [PSCustomObject]@{
                Success  = $true
                Changed  = $false
                RuleName = $RuleName
                Port     = $Port
                Protocol = $Protocol
                Subnet   = $Subnet
                Message  = "Firewall rule is already properly configured."
            }
        }

        # Configuration differs, delete and re-add
        if ($PSCmdlet.ShouldProcess($RuleName, "Update firewall rule")) {
            & netsh.exe advfirewall firewall delete rule "name=$RuleName" 2>&1 | Out-Null
            & netsh.exe advfirewall firewall add rule "name=$RuleName" dir=in action=allow "protocol=$Protocol" "localport=$Port" "remoteip=$Subnet" enable=yes 2>&1 | Out-Null
            Write-Verbose "Updated firewall rule '$RuleName'."
            return [PSCustomObject]@{
                Success  = $true
                Changed  = $true
                RuleName = $RuleName
                Port     = $Port
                Protocol = $Protocol
                Subnet   = $Subnet
                Message  = "Firewall rule '$RuleName' was updated."
            }
        }
    }
    else {
        # Rule does not exist, create it
        if ($PSCmdlet.ShouldProcess($RuleName, "Create inbound firewall rule for $Subnet")) {
            & netsh.exe advfirewall firewall add rule "name=$RuleName" dir=in action=allow "protocol=$Protocol" "localport=$Port" "remoteip=$Subnet" enable=yes 2>&1 | Out-Null
            Write-Verbose "Created firewall rule '$RuleName'."
            return [PSCustomObject]@{
                Success  = $true
                Changed  = $true
                RuleName = $RuleName
                Port     = $Port
                Protocol = $Protocol
                Subnet   = $Subnet
                Message  = "Firewall rule '$RuleName' was created."
            }
        }
    }

    # WhatIf path fallback
    return [PSCustomObject]@{
        Success  = $true
        Changed  = $true
        RuleName = $RuleName
        Port     = $Port
        Protocol = $Protocol
        Subnet   = $Subnet
        Message  = "WhatIf execution: no changes made."
    }
}
