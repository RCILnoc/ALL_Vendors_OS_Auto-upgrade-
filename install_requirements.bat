@echo off
setlocal
cd /d "%~dp0"

echo ============================================================
echo   Router OS Auto-Upgrader - Requirements Installer
echo ============================================================
echo.

set "PY_CMD="
where python >nul 2>nul
if %ERRORLEVEL%==0 (
    set "PY_CMD=python"
) else (
    where py >nul 2>nul
    if %ERRORLEVEL%==0 set "PY_CMD=py -3"
)

if "%PY_CMD%"=="" (
    echo [ERROR] Python 3 was not found on this PC.
    echo Install Python 3.10+ from https://www.python.org/downloads/
    echo ^(Check "Add Python to PATH" during installation.^)
    echo.
    echo Tip: If you have no Python installed, use dist\RouterOSAutoUpgrader.exe instead.
    if not defined NO_PAUSE pause
    exit /b 1
)

echo [1/3] Using Python:
%PY_CMD% --version
echo.

echo [2/3] Upgrading pip and installing requirements...
%PY_CMD% -m pip install --upgrade pip >nul 2>nul
if exist "%~dp0requirements.txt" (
    %PY_CMD% -m pip install -r "%~dp0requirements.txt"
) else (
    %PY_CMD% -m pip install "openpyxl>=3.1.0" "pytest>=8.0.0"
)
if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [ERROR] Failed to install required packages. Check internet/proxy access.
    if not defined NO_PAUSE pause
    exit /b 1
)

echo.
echo [3/3] Verifying required libraries...
%PY_CMD% -c "import tkinter, openpyxl, pytest; print('Verified: tkinter, openpyxl', openpyxl.__version__, ', pytest', pytest.__version__)"
if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [ERROR] Verification failed. Ensure Tcl/Tk ^(tkinter^) is included in your Python install.
    if not defined NO_PAUSE pause
    exit /b 1
)

echo.
echo All required libraries are installed and ready!
echo You can now double-click run_upgrader.bat to start the app.
echo.
if not defined NO_PAUSE pause
exit /b 0
