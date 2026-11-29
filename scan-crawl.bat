@echo off
setlocal EnableExtensions

set "SCRIPT_DIR=%~dp0"
set "VENV_PY=%SCRIPT_DIR%.venv\Scripts\python.exe"
set "START_PY=%SCRIPT_DIR%start.py"

if exist "%VENV_PY%" goto run_venv

python -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if not errorlevel 1 goto run_python

py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if not errorlevel 1 goto run_py

python3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if not errorlevel 1 goto run_python3

echo Error: Python 3.10+ was not found. Run "install.bat" first. 1>&2
exit /b 1

:run_venv
"%VENV_PY%" "%START_PY%" %*
exit /b %ERRORLEVEL%

:run_python
python "%START_PY%" %*
exit /b %ERRORLEVEL%

:run_py
py -3 "%START_PY%" %*
exit /b %ERRORLEVEL%

:run_python3
python3 "%START_PY%" %*
exit /b %ERRORLEVEL%
