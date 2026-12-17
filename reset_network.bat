@echo off
setlocal
title AnonSurf Emergency Network Reset

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [AnonSurf] Requesting Administrator privileges to clear any active Wintun/WFP rules...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b 0
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\emergency-reset.ps1"
if %errorlevel% neq 0 (
    echo [AnonSurf] Running fallback direct proxy reset...
    call "%~dp0reset_proxy.bat"
)

echo.
echo [AnonSurf] Network recovery finished.
pause
exit /b 0
