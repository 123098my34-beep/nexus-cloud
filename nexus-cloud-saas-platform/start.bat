@echo off
REM ==============================================================================
REM Nexus Cloud: Native Windows Launcher (No Docker Required)
REM ==============================================================================

echo =================================================================
echo Nexus Cloud: Starting Native Engine (Windows Native)
echo =================================================================

set SCRIPT_DIR=%~dp0
cd /d "%SCRIPT_DIR%"

set PYTHONPATH=%SCRIPT_DIR%
if "%PORT%"=="" set PORT=8080

python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo Python is required but not installed or not in PATH.
    pause
    exit /b 1
)

echo Local Dashboard: http://localhost:%PORT%
echo -----------------------------------------------------------------

python nexus_engine\web\server.py
pause
