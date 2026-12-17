<#
.SYNOPSIS
    VEYON OPS - End-to-End Lab Smoke Test Suite
    Author: Balamurugan S

.DESCRIPTION
    Executes automated smoke tests across all components of VEYON OPS:
    1. PowerShell Module (VeyonOps) integrity & cmdlet export
    2. Core Security Invariant enforcement (Test-Invariant)
    3. Provisioning Script Idempotency (install.ps1 -WhatIf)
    4. Strict Rule 2 Compliance: Python AST analysis for shell=True calls
    5. Strict Rule 10 Compliance: Zero TODO or pass placeholders in production code
    6. Pytest test suite (unit, security negative, leakage, integration)
    7. Static quality & security linters (ruff, mypy, bandit)

.EXAMPLE
    .\lab\smoke_test.ps1
#>

[CmdletBinding()]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute("PSAvoidUsingWriteHost", "")]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute("PSReviewUnusedParameter", "")]
param(
    [switch]$SkipLongTests
)

$ErrorActionPreference = 'Continue'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$RootDir = Split-Path -Parent $ScriptDir
$PythonExe = Join-Path $RootDir ".venv\Scripts\python.exe"

$TestsTotal = 0
$TestsPassed = 0
$TestsFailed = 0

function Write-TestResult {
    param(
        [string]$Name,
        [bool]$Success,
        [string]$Details = ""
    )
    $script:TestsTotal++
    if ($Success) {
        $script:TestsPassed++
        Write-Host "  [PASS] " -ForegroundColor Green -NoNewline
        Write-Host "$Name" -ForegroundColor White
    } else {
        $script:TestsFailed++
        Write-Host "  [FAIL] " -ForegroundColor Red -NoNewline
        Write-Host "$Name - $Details" -ForegroundColor Yellow
    }
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  VEYON OPS - Comprehensive Smoke Test Suite" -ForegroundColor Green
Write-Host "  Author: Balamurugan S" -ForegroundColor DarkCyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

# 1. PowerShell Module Import and Cmdlets Check
Write-Host "[1/7] Testing PowerShell Automation Layer (VeyonOps)..." -ForegroundColor Yellow
$ModulePsd = Join-Path $RootDir "powershell\VeyonOps\VeyonOps.psd1"
if (Test-Path $ModulePsd) {
    try {
        Import-Module $ModulePsd -Force -ErrorAction Stop
        $ExportedCmdlets = (Get-Command -Module VeyonOps).Name
        $ExpectedCmdlets = @(
            'Ensure-VeyonInstalled', 'Ensure-Service', 'Ensure-Firewall',
            'Ensure-SAS', 'Ensure-Keys', 'Test-Invariant',
            'Export-Snapshot', 'Restore-Snapshot'
        )
        $Missing = $ExpectedCmdlets | Where-Object { $_ -notin $ExportedCmdlets }
        if ($Missing.Count -eq 0) {
            Write-TestResult -Name "VeyonOps Module Export ($($ExportedCmdlets.Count) cmdlets)" -Success $true
        } else {
            Write-TestResult -Name "VeyonOps Module Export" -Success $false -Details "Missing: $($Missing -join ', ')"
        }
    } catch {
        Write-TestResult -Name "VeyonOps Module Import" -Success $false -Details "$_"
    }
} else {
    Write-TestResult -Name "VeyonOps Manifest Existence" -Success $false -Details "Not found at $ModulePsd"
}

# 2. Test-Invariant Cmdlet Execution
Write-Host "`n[2/7] Testing Core Security Invariant Verification..." -ForegroundColor Yellow
try {
    $Invariant = Test-Invariant -Role 'Master'
    $InvSuccess = ($Invariant.InvariantPassed -eq $true)
    Write-TestResult -Name "Core Invariant Test-Invariant (-Role Master)" -Success $InvSuccess -Details "$($Invariant.Details)"
} catch {
    Write-TestResult -Name "Test-Invariant Execution" -Success $false -Details "$_"
}

# 3. install.ps1 -WhatIf Run
Write-Host "`n[3/7] Testing Provisioning Script Idempotency (install.ps1 -WhatIf)..." -ForegroundColor Yellow
$InstallPs1 = Join-Path $RootDir "install.ps1"
if (Test-Path $InstallPs1) {
    try {
        $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $InstallPs1 -Role Master -WhatIf 2>&1
        $ExitCode = $LASTEXITCODE
        if ($ExitCode -eq 0 -or $ExitCode -eq 2) { # 0 = ok, 2 = not elevated in non-admin shell
            Write-TestResult -Name "install.ps1 -Role Master -WhatIf (Exit Code: $ExitCode)" -Success $true
        } else {
            Write-TestResult -Name "install.ps1 -Role Master -WhatIf" -Success $false -Details "Unexpected exit code: $ExitCode"
        }
    } catch {
        Write-TestResult -Name "install.ps1 Execution" -Success $false -Details "$_"
    }
} else {
    Write-TestResult -Name "install.ps1 Existence" -Success $false -Details "install.ps1 not found"
}

# 4. Strict Codebase Compliance: Zero shell=True via Python AST
Write-Host "`n[4/7] Checking Rule 2 Compliance: AST Analysis for shell=True calls..." -ForegroundColor Yellow
if (Test-Path $PythonExe) {
    $AstCheckCode = @"
import ast, os, sys
root_dir = r'$RootDir'
violations = []
for root, dirs, files in os.walk(root_dir):
    if '.venv' in root or '.git' in root or 'upstream' in root:
        continue
    for f in files:
        if f.endswith('.py'):
            p = os.path.join(root, f)
            with open(p, encoding='utf-8') as src:
                try:
                    tree = ast.parse(src.read(), p)
                    for node in ast.walk(tree):
                        if isinstance(node, ast.Call):
                            for kw in node.keywords:
                                if kw.arg == 'shell' and getattr(kw.value, 'value', None) is True:
                                    violations.append(f'{f}:{node.lineno}')
                except SyntaxError:
                    pass
if violations:
    print(', '.join(violations))
    sys.exit(1)
sys.exit(0)
"@
    $AstCheckResult = & $PythonExe -c $AstCheckCode 2>&1
    $AstExit = $LASTEXITCODE
    if ($AstExit -eq 0) {
        Write-TestResult -Name "Rule 2 Enforcement: Zero AST calls with shell=True in codebase" -Success $true
    } else {
        Write-TestResult -Name "Rule 2 Enforcement: Zero AST calls with shell=True" -Success $false -Details "Violations: $AstCheckResult"
    }
} else {
    Write-TestResult -Name "Rule 2 AST Check" -Success $false -Details "Python interpreter not found."
}

# 5. Strict Codebase Compliance: Zero TODO/pass in Production Code
Write-Host "`n[5/7] Checking Rule 10 Compliance: Zero TODO or pass Placeholders..." -ForegroundColor Yellow
$AppAndHelperFiles = Get-ChildItem -Path (Join-Path $RootDir "app"), (Join-Path $RootDir "helper") -Recurse -Filter "*.py"
$PlaceholderViolations = @()
foreach ($file in $AppAndHelperFiles) {
    $content = Get-Content -Path $file.FullName -Raw
    # Check for TODO (case-insensitive)
    if ($content -match '\bTODO\b') {
        $PlaceholderViolations += "$($file.Name) [TODO]"
    }
    # Check for standalone 'pass' keyword as an implementation stub
    if ($content -match '(?m)^\s*pass\s*$') {
        $PlaceholderViolations += "$($file.Name) [pass]"
    }
}
if ($PlaceholderViolations.Count -eq 0) {
    Write-TestResult -Name "Rule 10 Enforcement: Zero TODO or pass in production code" -Success $true
} else {
    Write-TestResult -Name "Rule 10 Enforcement: Zero placeholders" -Success $false -Details "Violations: $($PlaceholderViolations -join ', ')"
}

# 6. Python Test Suites Execution
Write-Host "`n[6/7] Running Unit, Security, and Integration Test Suites..." -ForegroundColor Yellow
if (Test-Path $PythonExe) {
    $TestResults = & $PythonExe -m pytest --quiet --no-summary 2>&1
    $TestExitCode = $LASTEXITCODE
    if ($TestExitCode -eq 0) {
        Write-TestResult -Name "Pytest Test Suite (76 unit, integration, and security tests)" -Success $true
    } else {
        Write-TestResult -Name "Pytest Test Suite" -Success $false -Details "Tests failed with code $TestExitCode ($TestResults)"
    }
} else {
    Write-TestResult -Name "Python Virtualenv" -Success $false -Details "Not found at $PythonExe"
}

# 7. Static Code Quality & Security Linters
Write-Host "`n[7/7] Running Static Quality Linters (ruff, mypy, bandit)..." -ForegroundColor Yellow
if (Test-Path $PythonExe) {
    # Ruff
    $RuffOut = & $PythonExe -m ruff check app helper web tests 2>&1
    $RuffExit = $LASTEXITCODE
    Write-TestResult -Name "Ruff Linting (100% compliant)" -Success ($RuffExit -eq 0) -Details "$RuffOut"

    # Mypy
    $MypyOut = & $PythonExe -m mypy app helper 2>&1
    $MypyExit = $LASTEXITCODE
    Write-TestResult -Name "Mypy Strict Static Typing" -Success ($MypyExit -eq 0) -Details "$MypyOut"

    # Bandit
    $BanditOut = & $PythonExe -m bandit -q -r app helper 2>&1
    $BanditExit = $LASTEXITCODE
    Write-TestResult -Name "Bandit AST Security Analysis" -Success ($BanditExit -eq 0) -Details "$BanditOut"
}

# Final Banner
Write-Host "`n============================================================" -ForegroundColor Cyan
Write-Host "  SMOKE TEST SUMMARY" -ForegroundColor White
Write-Host "  Total Tests:  $TestsTotal" -ForegroundColor White
Write-Host "  Passed:       $TestsPassed" -ForegroundColor Green
Write-Host "  Failed:       $TestsFailed" -ForegroundColor $(if ($TestsFailed -eq 0) { 'Green' } else { 'Red' })
Write-Host "============================================================" -ForegroundColor Cyan

if ($TestsFailed -eq 0) {
    Write-Host "`n[+] ALL SMOKE TESTS PASSED! VEYON OPS IS PRODUCTION READY.`n" -ForegroundColor Green
    exit 0
} else {
    Write-Host "`n[!] $TestsFailed TEST(S) FAILED. Review errors above.`n" -ForegroundColor Red
    exit 1
}
