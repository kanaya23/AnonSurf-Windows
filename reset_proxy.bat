@echo off
setlocal
title AnonSurf Emergency Proxy Reset
echo [AnonSurf] Resetting Windows system proxy settings to Direct...

reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyEnable /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyServer /t REG_SZ /d "" /f >nul 2>&1
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v AutoConfigURL /f >nul 2>&1

powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public class WinInet { [DllImport(\"wininet.dll\", SetLastError=true)] public static extern bool InternetSetOptionW(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength); }'; [WinInet]::InternetSetOptionW([IntPtr]::Zero, 39, [IntPtr]::Zero, 0) | Out-Null; [WinInet]::InternetSetOptionW([IntPtr]::Zero, 37, [IntPtr]::Zero, 0) | Out-Null" >nul 2>&1

tasklist /FI "IMAGENAME eq tor.exe" 2>nul | find /I "tor.exe" >nul
if %errorlevel% equ 0 (
    echo [AnonSurf] Stopping tor.exe...
    taskkill /F /IM tor.exe >nul 2>&1
)

echo [AnonSurf] Proxy settings restored to Direct connection.
timeout /t 2 >nul
exit /b 0
