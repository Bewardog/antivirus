@echo off
rem Sentinel launcher: installs on first run, then opens the app.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    echo First run: creating a private Python environment and installing Sentinel...
    py -3 -m venv .venv || goto :fail
    ".venv\Scripts\python.exe" -m pip install --upgrade pip >nul
    ".venv\Scripts\python.exe" -m pip install -e . || goto :fail
)
".venv\Scripts\python.exe" -m sentinel.gui
if errorlevel 1 pause
exit /b 0
:fail
echo.
echo Setup failed. Make sure Python 3.10 or newer is installed from python.org
echo (tick "Add python.exe to PATH" and keep "py launcher" and "tcl/tk" selected).
pause
