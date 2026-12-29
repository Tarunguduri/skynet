@echo off
setlocal
cd /d "%~dp0"
title Skynet - Local Network Monitor
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" app.py --open
) else if exist "C:\Program Files\Python312\python.exe" (
    "C:\Program Files\Python312\python.exe" app.py --open
) else (
    python app.py --open
)
if errorlevel 1 (
    echo If Skynet is already running, use http://127.0.0.1:8765/
    echo For missing packages, run Setup Skynet.cmd. See README.md for details.
    pause
)
