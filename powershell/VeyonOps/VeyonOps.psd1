@{
    RootModule           = 'VeyonOps.psm1'
    ModuleVersion        = '1.0.0'
    GUID                 = 'b7e28f14-993d-4c31-893f-c6e3b2e79601'
    Author               = 'Balamurugan S'
    CompanyName          = 'VEYON OPS'
    Copyright            = '(c) 2026 Balamurugan S. All rights reserved.'
    Description          = 'Enterprise provisioning, verification, and remediation module for Veyon.'
    PowerShellVersion    = '5.1'
    FunctionsToExport    = @(
        'Ensure-VeyonInstalled',
        'Ensure-Service',
        'Ensure-Firewall',
        'Ensure-SAS',
        'Ensure-Keys',
        'Test-Invariant',
        'Export-Snapshot',
        'Restore-Snapshot'
    )
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
}
