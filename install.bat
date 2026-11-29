@echo off
setlocal EnableExtensions

set "SCRIPT_DIR=%~dp0"
set "VENV_DIR=%SCRIPT_DIR%.venv"
set "REQ_FILE=%SCRIPT_DIR%requirements.txt"
set "WITH_ACTIVE_TOOLS=0"

:parse_args
if "%~1"=="" goto args_done
if /I "%~1"=="--with-active-tools" (
    set "WITH_ACTIVE_TOOLS=1"
    shift
    goto parse_args
)
if /I "%~1"=="-h" goto show_help
if /I "%~1"=="--help" goto show_help
if "%~1"=="/?" goto show_help
echo Unknown option: %~1 1>&2
echo Run "install.bat --help" for usage. 1>&2
exit /b 1

:show_help
echo Usage: install.bat [--with-active-tools]
echo.
echo Creates an isolated Python virtual environment (.venv) and installs
echo core SCAN CRAWL dependencies for Windows Command Prompt (CMD).
echo.
echo Options:
echo   --with-active-tools  Show or attempt optional active-tool setup (nmap, sqlmap).
echo   -h, --help, /?       Show this help message.
exit /b 0

:args_done
echo SCAN CRAWL -- Windows CMD Installer
echo Project directory: %SCRIPT_DIR%

set "PYTHON_CMD="
python -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if not errorlevel 1 (
    set "PYTHON_CMD=python"
    goto python_found
)
py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if not errorlevel 1 (
    set "PYTHON_CMD=py -3"
    goto python_found
)
python3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if not errorlevel 1 (
    set "PYTHON_CMD=python3"
    goto python_found
)

echo Error: Python 3.10 or newer was not found on PATH (and py launcher unavailable). 1>&2
echo Install Python 3.10+ from https://www.python.org/downloads/windows/ and check "Add python.exe to PATH". 1>&2
exit /b 1

:python_found
echo Using Python interpreter: %PYTHON_CMD%

if not exist "%VENV_DIR%\Scripts\python.exe" (
    echo Creating isolated Python virtual environment in "%VENV_DIR%"...
    %PYTHON_CMD% -m venv "%VENV_DIR%"
    if errorlevel 1 (
        echo Error: Failed to create virtual environment in "%VENV_DIR%". 1>&2
        exit /b 1
    )
)

echo Installing core Python dependencies from requirements.txt into .venv...
"%VENV_DIR%\Scripts\python.exe" -m pip install --disable-pip-version-check --upgrade pip
if errorlevel 1 (
    echo Warning: Could not upgrade pip; continuing with installed pip version.
)
"%VENV_DIR%\Scripts\python.exe" -m pip install --disable-pip-version-check -r "%REQ_FILE%"
if errorlevel 1 (
    echo Error: Failed to install Python dependencies from "%REQ_FILE%". 1>&2
    exit /b 1
)

echo.
if "%WITH_ACTIVE_TOOLS%"=="1" (
    echo Optional active-check tools requested:
    where nmap >nul 2>&1
    if errorlevel 1 (
        echo   - nmap not found. Install via: winget install Insecure.Nmap  ^(or: choco install nmap^)
    ) else (
        echo   - nmap: available
    )
    where sqlmap >nul 2>&1
    if errorlevel 1 (
        echo   - sqlmap not found. Install via Chocolatey ^(choco install sqlmap^) or official release only if needed for --active.
    ) else (
        echo   - sqlmap: available
    )
) else (
    echo Active checks are disabled by default.
    echo Core passive checks require only Python 3.10+ and requirements.txt.
    echo For authorized --active checks only, nmap and sqlmap may be installed separately.
)
echo Note: Dirb is intentionally not used; --active runs a bounded same-origin built-in path check.
echo.
echo Installation complete!
echo Check environment:  scan-crawl.bat --check-env
echo Run passive scan:   scan-crawl.bat https://your-authorized-host.example --authorized
echo Run active scan:    scan-crawl.bat https://your-authorized-host.example --authorized --active
exit /b 0
