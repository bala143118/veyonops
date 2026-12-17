<#
.SYNOPSIS
    Tests the Core Security Invariant on the local machine.
.DESCRIPTION
    The Core Security Invariant:
    - Master PC holds BOTH private and public keys.
    - Slave PC holds ONLY public key, and ZERO private keys exist in CLI or disk.
#>
function Test-Invariant {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet("Master", "Slave")]
        [string]$Role,

        [Parameter(Mandatory = $false)]
        [string]$CliPath = "${env:ProgramFiles}\Veyon\veyon-cli.exe"
    )

    if (-not (Test-Path $CliPath)) {
        $found = Get-Command veyon-cli -ErrorAction SilentlyContinue
        if ($found) { $CliPath = $found.Source }
        else {
            return [PSCustomObject]@{
                InvariantPassed  = $false
                Role             = $Role
                PrivateKeysFound = 0
                PublicKeysFound  = 0
                Details          = "veyon-cli executable not found."
            }
        }
    }

    Write-Verbose "Auditing security invariant for Role: $Role..."

    $cliOutput = & $CliPath authkeys list details 2>&1
    $privateEntries = @()
    $publicEntries = @()

    foreach ($line in ($cliOutput -split "`n")) {
        $parts = $line.Split('|') | ForEach-Object { $_.Trim() }
        if ($parts.Count -ge 5 -and $parts[1] -notin @("NAME", "")) {
            if ($parts[2] -eq "private") {
                $privateEntries += $parts[1]
            }
            elseif ($parts[2] -eq "public") {
                $publicEntries += $parts[1]
            }
        }
    }

    # Scan filesystem for private key files
    $privDir = "${env:ProgramData}\Veyon\keys\private"
    if (Test-Path $privDir) {
        $diskFiles = Get-ChildItem -Path $privDir -Recurse -File -ErrorAction SilentlyContinue
        foreach ($f in $diskFiles) {
            $privateEntries += "disk:$($f.Name)"
        }
    }

    $passed = $false
    $details = ""

    if ($Role -eq "Slave") {
        if ($privateEntries.Count -eq 0 -and $publicEntries.Count -gt 0) {
            $passed = $true
            $details = "INVARIANT SECURE: Node holds $($publicEntries.Count) public key(s) and exactly 0 private keys."
        }
        elseif ($privateEntries.Count -gt 0) {
            $passed = $false
            $details = "INVARIANT BREACH: Slave node holds $($privateEntries.Count) private key(s)! Keys found: $($privateEntries -join ', ')"
        }
        else {
            $passed = $false
            $details = "INVARIANT WARNING: Slave node has no public keys imported."
        }
    }
    elseif ($Role -eq "Master") {
        if ($privateEntries.Count -gt 0 -and $publicEntries.Count -gt 0) {
            $passed = $true
            $details = "INVARIANT SECURE: Master node holds valid keypair (Private: $($privateEntries.Count), Public: $($publicEntries.Count))."
        }
        else {
            $passed = $false
            $details = "INVARIANT FAILURE: Master node missing public or private key (Private: $($privateEntries.Count), Public: $($publicEntries.Count))."
        }
    }

    return [PSCustomObject]@{
        InvariantPassed  = $passed
        Role             = $Role
        PrivateKeysFound = $privateEntries.Count
        PublicKeysFound  = $publicEntries.Count
        PrivateKeys      = $privateEntries
        PublicKeys       = $publicEntries
        Details          = $details
    }
}
