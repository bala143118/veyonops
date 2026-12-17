# Pester Test Suite for VeyonOps PowerShell Module
# Tests: Idempotency, -WhatIf support, Invariant checks, Security constraints

$modulePath = Resolve-Path (Join-Path -Path $PSScriptRoot -ChildPath "..\..\powershell\VeyonOps\VeyonOps.psd1")
Import-Module $modulePath -Force

Describe "VeyonOps Module Import" {
    It "Exports all required public cmdlets" {
        $exported = (Get-Module VeyonOps).ExportedCommands.Keys
        $expected = @(
            'Ensure-VeyonInstalled',
            'Ensure-Service',
            'Ensure-Firewall',
            'Ensure-SAS',
            'Ensure-Keys',
            'Test-Invariant',
            'Export-Snapshot',
            'Restore-Snapshot'
        )
        foreach ($cmd in $expected) {
            $exported | Should -Contain $cmd
        }
    }
}

Describe "Ensure-VeyonInstalled" {
    It "Returns a structured object with expected properties" {
        $result = Ensure-VeyonInstalled
        $result | Should -Not -BeNullOrEmpty
        $result.Installed | Should -Not -BeNullOrEmpty
        $result.Success | Should -Not -BeNullOrEmpty
    }

    It "Detects existing veyon-cli binary on this host" {
        $result = Ensure-VeyonInstalled
        $result.Installed | Should -Be $true
        $result.CliPath | Should -Not -BeNullOrEmpty
    }
}

Describe "Ensure-Firewall Security Scoping" {
    It "Rejects unscoped 'Any' subnet" {
        { Ensure-Firewall -Subnet "Any" } | Should -Throw
    }

    It "Rejects unscoped '0.0.0.0/0' wildcard" {
        { Ensure-Firewall -Subnet "0.0.0.0/0" } | Should -Throw
    }

    It "Rejects unscoped '*' wildcard" {
        { Ensure-Firewall -Subnet "*" } | Should -Throw
    }

    It "Supports -WhatIf without executing system mutation" {
        $res = Ensure-Firewall -Subnet "192.168.1.0/24" -WhatIf
        $res.Success | Should -Be $true
        $res.Message | Should -Match "WhatIf"
    }
}

Describe "Ensure-SAS" {
    It "Supports -WhatIf without modifying registry" {
        $res = Ensure-SAS -Value 1 -WhatIf
        $res.Success | Should -Be $true
        $res.Value | Should -Be 1
    }

    It "Returns structured object with Value and Path" {
        $res = Ensure-SAS -Value 1 -WhatIf
        $res.Path | Should -Match "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"
    }
}

Describe "Ensure-Keys Security Invariant" {
    It "Rejects non-alphabetic key names" {
        { Ensure-Keys -Role Master -KeyName "teacher123" } | Should -Throw
        { Ensure-Keys -Role Master -KeyName "key;calc" } | Should -Throw
    }

    It "Throws when private key is detected in Slave public key path" {
        $tempPriv = [System.IO.Path]::GetTempFileName()
        try {
            Set-Content -Path $tempPriv -Value "-----BEGIN RSA PRIVATE KEY-----`nFAKEPRIVATE`n-----END RSA PRIVATE KEY-----"
            { Ensure-Keys -Role Slave -KeyName "teacher" -PublicKeyPath $tempPriv } | Should -Throw
        }
        finally {
            Remove-Item -Path $tempPriv -Force -ErrorAction SilentlyContinue
        }
    }
}

Describe "Test-Invariant" {
    It "Returns structured invariant verification object" {
        $res = Test-Invariant -Role Master
        $res | Should -Not -BeNullOrEmpty
        $res.InvariantPassed | Should -Not -BeNullOrEmpty
        $res.Role | Should -Be "Master"
    }

    It "Correctly evaluates Slave invariant based on host private keys" {
        $res = Test-Invariant -Role Slave
        $res | Should -Not -BeNullOrEmpty
        $res.Role | Should -Be "Slave"
        if ($res.PrivateKeysFound -gt 0) {
            $res.InvariantPassed | Should -Be $false
            $res.Details | Should -Match "INVARIANT BREACH"
        }
    }
}

Describe "Export-Snapshot and Restore-Snapshot" {
    It "Exports a valid JSON snapshot file with all required fields" {
        $tempSnap = [System.IO.Path]::GetTempFileName()
        try {
            $res = Export-Snapshot -DestinationPath $tempSnap
            $res.Success | Should -Be $true
            (Test-Path $tempSnap) | Should -Be $true

            $json = Get-Content -Path $tempSnap -Raw | ConvertFrom-Json
            $json.Timestamp | Should -Not -BeNullOrEmpty
            $json.MachineName | Should -Not -BeNullOrEmpty
            $json.Service | Should -Not -BeNullOrEmpty
            $json.Firewall | Should -Not -BeNullOrEmpty
            $json.KeysMetadata | Should -Not -BeNullOrEmpty
        }
        finally {
            Remove-Item -Path $tempSnap -Force -ErrorAction SilentlyContinue
        }
    }

    It "Supports -WhatIf on Restore-Snapshot without mutating system" {
        $tempSnap = [System.IO.Path]::GetTempFileName()
        try {
            Export-Snapshot -DestinationPath $tempSnap | Out-Null
            $res = Restore-Snapshot -SnapshotPath $tempSnap -WhatIf
            $res.Success | Should -Be $true
            $res.RestoredPath | Should -Be $tempSnap
        }
        finally {
            Remove-Item -Path $tempSnap -Force -ErrorAction SilentlyContinue
        }
    }
}
