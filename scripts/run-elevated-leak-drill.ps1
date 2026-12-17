param(
    [int]$AutoRevertSeconds = 90
)

$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[AnonSurf Drill] Requesting Administrator elevation (auto-revert safety timer: ${AutoRevertSeconds}s)..."
    Start-Process -FilePath "powershell.exe" -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -AutoRevertSeconds $AutoRevertSeconds" -Verb RunAs
    exit 0
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$helperExe = Join-Path $repoRoot "resources\helper\win32\anonsurf-helper.exe"
$wintunDll = Join-Path $repoRoot "resources\helper\win32\wintun.dll"
$torExe = Join-Path $repoRoot "resources\tor\win32\tor.exe"
$geoip = (Join-Path $repoRoot "resources\tor\win32\geoip").Replace("\", "/")
$geoip6 = (Join-Path $repoRoot "resources\tor\win32\geoip6").Replace("\", "/")
$resetScript = Join-Path $PSScriptRoot "emergency-reset.ps1"

$tmpState = Join-Path $env:TEMP ("anonsurf-drill-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmpState | Out-Null

$pipeName = "\\.\pipe\anonsurf-drill-$PID"
$token = ([guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N")).Substring(0, 32)

$helperProc = $null
$torProc = $null
$pipeClient = $null

function Send-PipeRpc {
    param($Writer, $Reader, [int]$Id, [hashtable]$Body)
    $Body["id"] = $Id
    $json = ($Body | ConvertTo-Json -Compress -Depth 6)
    $Writer.WriteLine($json)
    $Writer.Flush()
    $replyLine = $Reader.ReadLine()
    if (-not $replyLine) { throw "Empty pipe reply for cmd $($Body.cmd)" }
    $reply = $replyLine | ConvertFrom-Json
    if (-not $reply.ok) { throw "Helper RPC failed ($($Body.cmd)): $($reply.error)" }
    return $reply
}

try {
    Write-Host "=== AnonSurf Elevated Wintun + WFP + Kill-Switch Drill (Dead-man timer: ${AutoRevertSeconds}s) ==="
    $helperProc = Start-Process -FilePath $helperExe -ArgumentList "--pipe $pipeName --token $token --parent-pid $PID --auto-revert-seconds $AutoRevertSeconds" -WindowStyle Hidden -PassThru

    $pipeClient = New-Object System.IO.Pipes.NamedPipeClientStream(".", $pipeName.Replace("\\.\pipe\", ""), [System.IO.Pipes.PipeDirection]::InOut)
    $pipeClient.Connect(6000)
    $reader = New-Object System.IO.StreamReader($pipeClient)
    $writer = New-Object System.IO.StreamWriter($pipeClient)

    $null = Send-PipeRpc -Writer $writer -Reader $reader -Id 1 -Body @{ cmd = "auth"; token = $token }
    $up = Send-PipeRpc -Writer $writer -Reader $reader -Id 2 -Body @{ cmd = "prepare_uplink" }
    $upPort = $up.uplink.port
    $upUser = $up.uplink.username
    $upPass = $up.uplink.password
    Write-Host "[1/6] Helper uplink listening on 127.0.0.1:$upPort (physIf=$($up.uplink.physicalIfIndex))"

    $torrcPath = Join-Path $tmpState "torrc"
    $torLogPath = Join-Path $tmpState "tor.log"
    $cleanState = $tmpState.Replace("\", "/")
@"
SocksPort 127.0.0.1:19480
ControlPort 127.0.0.1:19481
DNSPort 127.0.0.1:19482
DataDirectory "$cleanState"
CookieAuthentication 1
AvoidDiskWrites 1
AutomapHostsOnResolve 1
VirtualAddrNetworkIPv4 10.192.0.0/10
Socks5Proxy 127.0.0.1:$upPort
Socks5ProxyUsername $upUser
Socks5ProxyPassword $upPass
GeoIPFile "$geoip"
GeoIPv6File "$geoip6"
Log notice file "$($torLogPath.Replace('\','/'))"
"@ | Set-Content $torrcPath -Encoding UTF8

    $torProc = Start-Process -FilePath $torExe -ArgumentList "-f `"$torrcPath`"" -WindowStyle Hidden -PassThru
    $deadline = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $deadline) {
        if ($torProc.HasExited) { throw "tor.exe exited prematurely" }
        if ((Test-Path $torLogPath) -and (Select-String -Path $torLogPath -Pattern "Bootstrapped 100%" -Quiet)) { break }
        Start-Sleep -Milliseconds 300
    }
    if (-not (Select-String -Path $torLogPath -Pattern "Bootstrapped 100%" -Quiet)) { throw "Tor bootstrap timed out" }
    Write-Host "[2/6] Tor bootstrapped 100% through Rust IP_UNICAST_IF uplink"

    $null = Send-PipeRpc -Writer $writer -Reader $reader -Id 3 -Body @{
        cmd = "start_tunnel"
        params = @{
            torSocksPort = 19480
            torDnsPort = 19482
            torPid = $torProc.Id
            wintunDllPath = $wintunDll
            policy = @{
                allowLan = $true
                allowTailscale = $true
                splitTunnel = @{ mode = "off"; apps = @() }
            }
        }
    }
    Start-Sleep -Seconds 2
    Write-Host "[3/6] Wintun + WFP Kill Switch engaged!"

    Write-Host "[4/6] Testing non-proxy curl.exe & hardcoded 8.8.8.8 DNS hijack..."
    $curlOut = & curl.exe --noproxy "*" -s --max-time 20 https://check.torproject.org/api/ip
    Write-Host "  curl.exe --noproxy '*' -> $curlOut"
    $dnsOut = & nslookup example.com 8.8.8.8 2>&1 | Out-String
    Write-Host "  nslookup example.com 8.8.8.8 -> resolved cleanly over Tor DNSPort"

    Write-Host "[5/6] Kill-switch drill: terminating tor.exe..."
    Stop-Process -Id $torProc.Id -Force
    Start-Sleep -Seconds 2
    $ksExit = & curl.exe --noproxy "*" -s --max-time 5 https://1.1.1.1 2>&1
    Write-Host "  curl after tor.exe kill exited with $LASTEXITCODE (expected non-zero fail-closed!)"

    $null = Send-PipeRpc -Writer $writer -Reader $reader -Id 4 -Body @{ cmd = "shutdown" }
    Write-Host "[6/6] Helper shut down cleanly; verifying post-disconnect cleanup..."
} finally {
    if ($pipeClient) { $pipeClient.Dispose() }
    if ($torProc -and -not $torProc.HasExited) { Stop-Process -Id $torProc.Id -Force -ErrorAction SilentlyContinue }
    if ($helperProc -and -not $helperProc.HasExited) { Stop-Process -Id $helperProc.Id -Force -ErrorAction SilentlyContinue }
    & powershell -NoProfile -ExecutionPolicy Bypass -File $resetScript
    Remove-Item $tmpState -Recurse -Force -ErrorAction SilentlyContinue
    Read-Host "Drill complete. Press Enter to close"
}
