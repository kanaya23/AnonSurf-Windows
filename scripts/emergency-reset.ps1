param(
    [switch]$CheckOnly
)

$ErrorActionPreference = "Continue"

Write-Host "[AnonSurf] Emergency Network Recovery"
if ($CheckOnly) {
    Write-Host "[AnonSurf] CheckOnly mode: inspecting network health without mutating system state."
    $tailscale = Get-NetAdapter -Name "*Tailscale*" -ErrorAction SilentlyContinue
    $physNic = Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
        Where-Object { $_.NextHop -ne "0.0.0.0" } |
        Sort-Object RouteMetric |
        Select-Object -First 1
    $wintunNic = Get-NetAdapter -Name "AnonSurf Tor Tunnel" -ErrorAction SilentlyContinue

    Write-Host ("  Physical default route ifIndex: " + ($physNic.ifIndex -join ", ") + " nextHop: " + $physNic.NextHop)
    Write-Host ("  Tailscale adapter status: " + ($(if ($tailscale) { $tailscale.Status } else { "Not present" })))
    Write-Host ("  AnonSurf Wintun adapter: " + ($(if ($wintunNic) { $wintunNic.Status } else { "Not active" })))
    exit 0
}

# 1. Terminate helper and Tor so Windows kernel drops FWPM_SESSION_FLAG_DYNAMIC filters & Wintun adapter
foreach ($procName in @("anonsurf-helper", "tor", "lyrebird", "conjure-client")) {
    $procs = Get-Process -Name $procName -ErrorAction SilentlyContinue
    if ($procs) {
        Write-Host "[AnonSurf] Stopping $procName..."
        $procs | Stop-Process -Force -ErrorAction SilentlyContinue
    }
}

Start-Sleep -Milliseconds 400

# 2. Remove any orphaned Wintun split or tunnel subnet routes if left behind
foreach ($prefix in @("10.66.0.0/24", "10.192.0.0/10")) {
    Get-NetRoute -DestinationPrefix $prefix -ErrorAction SilentlyContinue | ForEach-Object {
        Remove-NetRoute -DestinationPrefix $_.DestinationPrefix -InterfaceIndex $_.InterfaceIndex -Confirm:$false -ErrorAction SilentlyContinue
    }
}
Get-NetRoute -DestinationPrefix "0.0.0.0/1" -ErrorAction SilentlyContinue |
    Where-Object { $_.InterfaceAlias -like "*AnonSurf*" } |
    ForEach-Object {
        Remove-NetRoute -DestinationPrefix $_.DestinationPrefix -InterfaceIndex $_.InterfaceIndex -Confirm:$false -ErrorAction SilentlyContinue
    }
Get-NetRoute -DestinationPrefix "128.0.0.0/1" -ErrorAction SilentlyContinue |
    Where-Object { $_.InterfaceAlias -like "*AnonSurf*" } |
    ForEach-Object {
        Remove-NetRoute -DestinationPrefix $_.DestinationPrefix -InterfaceIndex $_.InterfaceIndex -Confirm:$false -ErrorAction SilentlyContinue
    }

# 3. Restore Windows WinINET proxy to direct connection
$regPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
Set-ItemProperty -Path $regPath -Name "ProxyEnable" -Type DWord -Value 0 -ErrorAction SilentlyContinue
Set-ItemProperty -Path $regPath -Name "ProxyServer" -Type String -Value "" -ErrorAction SilentlyContinue
Remove-ItemProperty -Path $regPath -Name "AutoConfigURL" -ErrorAction SilentlyContinue

try {
    Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public class WinInetReset { [DllImport("wininet.dll", SetLastError=true)] public static extern bool InternetSetOptionW(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength); }' -ErrorAction SilentlyContinue
    [WinInetReset]::InternetSetOptionW([IntPtr]::Zero, 39, [IntPtr]::Zero, 0) | Out-Null
    [WinInetReset]::InternetSetOptionW([IntPtr]::Zero, 37, [IntPtr]::Zero, 0) | Out-Null
} catch {
}

# 4. Flush OS DNS cache
Clear-DnsClientCache -ErrorAction SilentlyContinue

# 5. Report restored network health
$tailscale = Get-NetAdapter -Name "*Tailscale*" -ErrorAction SilentlyContinue
$defaultRoute = Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
    Where-Object { $_.NextHop -ne "0.0.0.0" } |
    Sort-Object RouteMetric |
    Select-Object -First 1

Write-Host "[AnonSurf] Recovery complete."
Write-Host ("  Default gateway route: ifIndex=" + $defaultRoute.ifIndex + " nextHop=" + $defaultRoute.NextHop)
if ($tailscale) {
    Write-Host ("  Tailscale status: " + $tailscale.Status)
}
exit 0
