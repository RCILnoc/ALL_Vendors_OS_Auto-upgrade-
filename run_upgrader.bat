@echo off
setlocal
cd /d "%~dp0"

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
    echo Run install_requirements.bat after installing Python, or use dist\RouterOSAutoUpgrader.exe.
    if not defined NO_PAUSE pause
    exit /b 1
)

%PY_CMD% -c "import openpyxl" >nul 2>nul
if %ERRORLEVEL% NEQ 0 (
    echo Missing required library ^(openpyxl^). Installing requirements...
    if exist "%~dp0requirements.txt" (
        %PY_CMD% -m pip install -r "%~dp0requirements.txt"
    ) else (
        %PY_CMD% -m pip install "openpyxl>=3.1.0"
    )
    if %ERRORLEVEL% NEQ 0 (
        echo [ERROR] Could not install requirements. Run install_requirements.bat for details.
        if not defined NO_PAUSE pause
        exit /b 1
    )
)

%PY_CMD% router_os_upgrader.py
if %ERRORLEVEL% NEQ 0 (
    if not defined NO_PAUSE pause
    exit /b %ERRORLEVEL%
)
if not defined NO_PAUSE pause
exit /b 0
