<#
.SYNOPSIS
    Ensures Veyon authentication keys are configured according to node role.
.DESCRIPTION
    Enforces the Core Security Invariant:
    - Master PC creates and maintains keypair (private + public).
    - Slave PC imports ONLY the public key and purges any private key discovered.
#>
function Ensure-Keys {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseApprovedVerbs', '')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '')]
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet("Master", "Slave")]
        [string]$Role,

        [Parameter(Mandatory = $false)]
        [ValidatePattern('^[a-zA-Z]+$')]
        [string]$KeyName = "teacher",

        [Parameter(Mandatory = $false)]
        [string]$PublicKeyPath,

        [Parameter(Mandatory = $false)]
        [string]$CliPath = "${env:ProgramFiles}\Veyon\veyon-cli.exe"
    )

    if (-not (Test-Path $CliPath)) {
        $found = Get-Command veyon-cli -ErrorAction SilentlyContinue
        if ($found) { $CliPath = $found.Source }
        else {
            throw [System.IO.FileNotFoundException]::new("veyon-cli executable not found.")
        }
    }

    $changed = $false
    Write-Verbose "Ensuring keys for Role: $Role (KeyName: $KeyName)..."

    # Query existing keys
    $keysOutput = & $CliPath authkeys list details 2>&1
    $hasPublic = ($keysOutput -match "$KeyName\s+\|\s+public")
    $hasPrivate = ($keysOutput -match "$KeyName\s+\|\s+private")

    if ($Role -eq "Master") {
        if (-not $hasPrivate -or -not $hasPublic) {
            if ($PSCmdlet.ShouldProcess($KeyName, "Create keypair")) {
                & $CliPath authkeys create $KeyName 2>&1 | Out-Null
                $changed = $true
                Write-Verbose "Created keypair '$KeyName' for Master node."
            }
        }
        else {
            Write-Verbose "Master keypair '$KeyName' already exists."
        }
    }
    elseif ($Role -eq "Slave") {
        if ([string]::IsNullOrWhiteSpace($PublicKeyPath) -and -not $hasPublic) {
            throw [System.ArgumentException]::new(
                "PublicKeyPath is required on Slave node when public key is not already imported."
            )
        }

        # Import public key if specified and file exists
        if (-not [string]::IsNullOrWhiteSpace($PublicKeyPath)) {
            if (-not (Test-Path $PublicKeyPath)) {
                throw [System.IO.FileNotFoundException]::new("Public key file not found: $PublicKeyPath")
            }

            # Security check: verify the imported file does not contain private key material
            $content = Get-Content -Path $PublicKeyPath -Raw
            if ($content -match "BEGIN.*PRIVATE KEY") {
                throw [System.Security.SecurityException]::new(
                    "SECURITY INVARIANT BREACH: The specified public key path contains private key material!"
                )
            }

            if (-not $hasPublic) {
                if ($PSCmdlet.ShouldProcess($PublicKeyPath, "Import public key")) {
                    & $CliPath authkeys import "$KeyName/public" $PublicKeyPath 2>&1 | Out-Null
                    $changed = $true
                    Write-Verbose "Imported public key from '$PublicKeyPath'."
                }
            }
        }

        # SCAN AND PURGE ANY PRIVATE KEYS ON SLAVE (Enforce Invariant)
        if ($hasPrivate) {
            Write-Warning "CRITICAL INVARIANT VIOLATION: Private key '$KeyName' detected on Slave! Purging immediately."
            if ($PSCmdlet.ShouldProcess($KeyName, "Purge private key from Slave")) {
                & $CliPath authkeys delete "$KeyName/private" 2>&1 | Out-Null
                $changed = $true
            }
        }

        # Filesystem purge in ProgramData\Veyon\keys\private
        $privDir = "${env:ProgramData}\Veyon\keys\private"
        if (Test-Path $privDir) {
            $leftovers = Get-ChildItem -Path $privDir -Recurse -File -ErrorAction SilentlyContinue
            foreach ($f in $leftovers) {
                Write-Warning "CRITICAL INVARIANT VIOLATION: Private key file found at $($f.FullName)! Deleting."
                if ($PSCmdlet.ShouldProcess($f.FullName, "Delete private key file")) {
                    Remove-Item -Path $f.FullName -Force -ErrorAction SilentlyContinue
                    $changed = $true
                }
            }
        }
    }

    # Final key verification
    $updatedOutput = & $CliPath authkeys list details 2>&1
    $finalPublic = ($updatedOutput -match "$KeyName\s+\|\s+public")
    $finalPrivate = ($updatedOutput -match "$KeyName\s+\|\s+private")

    return [PSCustomObject]@{
        Success        = $true
        Changed        = $changed
        Role           = $Role
        KeyName        = $KeyName
        HasPublicKey   = [bool]$finalPublic
        HasPrivateKey  = [bool]$finalPrivate
        Message        = "Keys ensured for role $Role."
    }
}
