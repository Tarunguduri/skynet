@echo off
setlocal
cd /d "%~dp0"
title Skynet - Python 3.12 setup
if exist "C:\Program Files\Python312\python.exe" (
    "C:\Program Files\Python312\python.exe" -m venv .venv
) else (
    py -3.12 -m venv .venv
)
if errorlevel 1 goto failed
".venv\Scripts\python.exe" -m pip install -r requirements-live.txt
if errorlevel 1 goto failed
echo Setup complete. Double-click Start Skynet.cmd to run.
pause
exit /b 0
:failed
echo Setup failed. Check Python 3.12, disk space and internet access.
pause
exit /b 1
