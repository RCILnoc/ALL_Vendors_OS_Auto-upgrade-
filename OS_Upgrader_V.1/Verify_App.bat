@echo off
setlocal
cd /d "%~dp0"

echo ============================================================
echo   Router OS Auto-Upgrader - Verification Check
echo ============================================================
echo.

if not exist "%~dp0RouterOSAutoUpgrader.exe" (
    echo [FAIL] RouterOSAutoUpgrader.exe not found in this folder.
    if not defined NO_PAUSE pause
    exit /b 1
)

set "REPORT=%TEMP%\router_os_upgrader_selftest_%RANDOM%.txt"
if exist "%REPORT%" del /f /q "%REPORT%" >nul 2>nul

echo [1/2] Running built-in self-test (GUI, Telnet simulator, Excel, CSV, guards)...
"%~dp0RouterOSAutoUpgrader.exe" --self-test "%REPORT%"
set "RC=%ERRORLEVEL%"

echo [2/2] Self-test results:
echo ------------------------------------------------------------
if exist "%REPORT%" (
    type "%REPORT%"
    del /f /q "%REPORT%" >nul 2>nul
) else (
    echo [FAIL] No report file produced by self-test.
    set "RC=1"
)
echo ------------------------------------------------------------
echo.

if "%RC%"=="0" (
    echo [PASS] RouterOSAutoUpgrader.exe is verified and ready for use!
) else (
    echo [FAIL] Verification failed with exit code %RC%.
)
echo.
if not defined NO_PAUSE pause
exit /b %RC%
