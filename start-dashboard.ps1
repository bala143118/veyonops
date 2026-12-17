<#
.SYNOPSIS
    Starts the VEYON OPS Web Administration Dashboard.
.DESCRIPTION
    Launches the security-hardened Flask dashboard bound to 127.0.0.1 only.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '')]
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [int]$Port = 5000,

    [Parameter(Mandatory = $false)]
    [switch]$Simulation
)

$ErrorActionPreference = "Stop"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  Starting VEYON OPS Security Dashboard" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# Locate Python environment
$pyExe = Join-Path -Path $PSScriptRoot -ChildPath ".venv\Scripts\python.exe"
if (-not (Test-Path $pyExe)) {
    $pyExe = (Get-Command python -ErrorAction SilentlyContinue).Source
}

if (-not $pyExe) {
    Write-Error "Python runtime could not be found. Please ensure Python is installed."
    exit 1
}

if ($Simulation) {
    $env:VEYON_SIMULATION = "1"
    Write-Host "[!] RUNNING IN SIMULATION MODE (Test Doubles Active)" -ForegroundColor Yellow
}

$env:PYTHONPATH = $PSScriptRoot
Write-Host "[+] Local Endpoint: http://127.0.0.1:$Port/login" -ForegroundColor Green
Write-Host "----------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "  DEFAULT CREDENTIALS:" -ForegroundColor Yellow
Write-Host "  Admin:   admin   / Admin@VeyonOps2026!" -ForegroundColor White
Write-Host "  Teacher: teacher / Teacher@VeyonOps2026!" -ForegroundColor White
Write-Host "----------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "[+] Press Ctrl+C to terminate the dashboard." -ForegroundColor Gray

# Run dashboard with automatic browser launch
$runCmd = @"
import threading, time, webbrowser
from app import create_app

app = create_app()

def _open_browser():
    time.sleep(1.2)
    webbrowser.open('http://127.0.0.1:$Port/login')

threading.Thread(target=_open_browser, daemon=True).start()
app.run(host='127.0.0.1', port=$Port, debug=False)
"@

& $pyExe -c $runCmd
