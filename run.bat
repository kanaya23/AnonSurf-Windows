@echo off
title AnonSurf Windows Launcher
cd /d "%~dp0"

where python >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python is not installed or not in your PATH.
    echo Please install Python 3.8+ from https://www.python.org/
    pause
    exit /b 1
)

python -c "import FreeSimpleGUI" >nul 2>&1
if %errorlevel% neq 0 (
    echo [AnonSurf] Installing FreeSimpleGUI GUI framework...
    pip install FreeSimpleGUI
)

start "" pythonw AnonSurf.py
if %errorlevel% neq 0 (
    python AnonSurf.py
)
