@echo off
title VEYON OPS - Slave Desktop Agent
echo ========================================================
echo   Starting VEYON OPS Interactive Desktop Slave Agent
echo ========================================================
cd /d "%~dp0"

where python >nul 2>nul
if %ERRORLEVEL% EQU 0 (
    set PY_CMD=python
) else (
    if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" (
        set PY_CMD="%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
    ) else if exist "C:\Python311\python.exe" (
        set PY_CMD="C:\Python311\python.exe"
    ) else (
        echo [ERROR] Python not found! Please install Python 3.10+ from python.org.
        pause
        exit /b 1
    )
)

echo Using Python: %PY_CMD%
%PY_CMD% -c "import PIL" 2>nul
if %ERRORLEVEL% NEQ 0 (
    echo Installing Pillow prerequisite...
    %PY_CMD% -m pip install pillow
)

echo Starting agent on port 11105...
%PY_CMD% agent.py --port 11105 --secret "veyon-ops-cluster-default-secret-2026"
pause
