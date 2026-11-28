@echo off
rem Sentinel launcher (0.5.1, issue #11)
rem  - first run: creates a private Python environment (.venv) and installs pinned versions
rem  - every run: checks the environment actually works; repairs it automatically if not
rem  - needs Python 3.12 or newer (the pinned numpy/scipy have no builds for older versions)
rem  - exit codes: 0 ok, 2 Python missing or too old, 3 install failed, other = Sentinel's own exit code
setlocal
cd /d "%~dp0"
set "PY=.venv\Scripts\python.exe"
set "CHECK=import sentinel, yara_x, pefile, lightgbm, sklearn, numpy, psutil, tkinter"
set "VERCHECK=import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)"
set TRIED_REBUILD=

if not exist "%PY%" goto create
"%PY%" -c "%VERCHECK%" >nul 2>&1
if errorlevel 1 goto rebuild
"%PY%" -c "%CHECK%" >nul 2>&1
if not errorlevel 1 goto run
echo Sentinel's environment is incomplete or damaged. Repairing it...
"%PY%" -c "import sys" >nul 2>&1
if errorlevel 1 goto rebuild
goto install

:rebuild
if defined TRIED_REBUILD goto pipfail
set TRIED_REBUILD=1
echo Recreating the environment from scratch...
rmdir /s /q .venv

:create
echo Setting up Sentinel (first run, needs internet, takes a few minutes)...
rem newest supported Python first; never fall back to an older one
for %%V in (3.14 3.13 3.12) do (
    if not exist "%PY%" py -%%V -m venv .venv >nul 2>&1
)
if not exist "%PY%" python -m venv .venv >nul 2>&1
if not exist "%PY%" goto nopython
"%PY%" -c "%VERCHECK%" >nul 2>&1
if errorlevel 1 goto oldpython

:install
"%PY%" -m pip install --upgrade pip >nul 2>&1
"%PY%" -m pip install -c requirements-lock.txt -e .
if errorlevel 1 goto rebuild
"%PY%" -c "%CHECK%"
if errorlevel 1 goto rebuild
echo Setup complete.

:run
"%PY%" -m sentinel.gui
set RC=%errorlevel%
if "%RC%"=="0" exit /b 0
echo.
echo Sentinel stopped with an error, exit code %RC%. The message above says why.
pause
exit /b %RC%

:oldpython
rmdir /s /q .venv
echo.
echo The Python found on this PC is older than 3.12, which Sentinel needs.
echo Install Python 3.12 or newer from https://www.python.org/downloads/windows/
echo and keep "py launcher" and "tcl/tk" ticked during setup. Then run Start.bat again.
pause
exit /b 2

:nopython
echo.
echo Python wasn't found. Install Python 3.12 or newer from https://www.python.org/downloads/windows/
echo and keep "py launcher" and "tcl/tk" ticked during setup. Then run Start.bat again.
pause
exit /b 2

:pipfail
echo.
echo Installing Sentinel's dependencies failed twice. Check your internet connection, then run
echo Start.bat again; it will repair itself. If it keeps failing, send the messages above.
pause
exit /b 3
