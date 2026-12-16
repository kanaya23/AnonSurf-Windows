@echo off
title Emergency Proxy Reset
echo [AnonSurf] Resetting Windows proxy settings to Direct (Disabled)...

reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyEnable /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyServer /t REG_SZ /d "" /f >nul 2>&1

taskkill /F /IM tor.exe >nul 2>&1

echo [AnonSurf] Proxy settings successfully restored! Your internet is now connected directly.
timeout /t 3 >nul
exit /b 0
