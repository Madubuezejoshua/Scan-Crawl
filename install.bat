@echo off
echo Installing Pentestee Authorized Website Security Scanner dependencies...

REM Install Python dependencies
pip install -r requirements.txt
if errorlevel 1 (
    echo Failed to install Python dependencies from requirements.txt.
    exit /b 1
)

echo.
echo Active checks are disabled by default.
echo For authorized active checks only, install nmap and sqlmap separately.
echo Chocolatey may provide: choco install nmap sqlmap
echo Note: Dirb is not used; --active runs a bounded same-origin built-in path check instead.
echo.
echo Installation complete!
echo Run passive checks: python start.py https://your-authorized-host.example --authorized
