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

function Invoke-NativeCmd {
    param([scriptblock]$Command)
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = (& $Command 2>&1 | Out-String).Trim()
        return @{
            ExitCode = $LASTEXITCODE
            Output = $out
        }
    } finally {
        $ErrorActionPreference = $prevEap
    }
}

function Read-SharedText {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return "" }
    try {
        $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sr = New-Object System.IO.StreamReader($fs)
        try {
            return $sr.ReadToEnd()
        } finally {
            $sr.Dispose()
            $fs.Dispose()
        }
    } catch {
        return ""
    }
}

$drillPassed = $false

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
    $torStdout = Join-Path $tmpState "tor-stdout.log"
    $torStderr = Join-Path $tmpState "tor-stderr.log"
    $cleanState = $tmpState.Replace("\", "/")
    $torrcContent = @"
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
Log notice stdout
"@
    [System.IO.File]::WriteAllText($torrcPath, $torrcContent, (New-Object System.Text.UTF8Encoding($false)))

    $torProc = Start-Process -FilePath $torExe -ArgumentList "-f `"$torrcPath`"" -WindowStyle Hidden -RedirectStandardOutput $torStdout -RedirectStandardError $torStderr -PassThru
    $deadline = (Get-Date).AddSeconds(60)
    $bootstrapped = $false
    while ((Get-Date) -lt $deadline) {
        if ($torProc.HasExited) { throw "tor.exe exited prematurely (code $($torProc.ExitCode))" }
        if ((Read-SharedText $torStdout) -match "Bootstrapped 100%") {
            $bootstrapped = $true
            break
        }
        Start-Sleep -Milliseconds 300
    }
    if (-not $bootstrapped) { throw "Tor bootstrap timed out" }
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
    $curlRes = Invoke-NativeCmd { & curl.exe --noproxy "*" -s --max-time 25 https://check.torproject.org/api/ip }
    Write-Host "  curl.exe --noproxy '*' (exit=$($curlRes.ExitCode)) -> $($curlRes.Output)"
    if ($curlRes.ExitCode -ne 0 -or $curlRes.Output -notmatch '"IsTor"\s*:\s*true') {
        throw "Non-proxy curl did not verify IsTor=true (exit=$($curlRes.ExitCode), out=$($curlRes.Output))"
    }

    $dnsRes = Invoke-NativeCmd { & nslookup example.com 8.8.8.8 }
    Write-Host "  nslookup example.com 8.8.8.8 (exit=$($dnsRes.ExitCode))"
    if ($dnsRes.ExitCode -ne 0) {
        throw "Hardcoded 8.8.8.8 nslookup failed: $($dnsRes.Output)"
    }

    $st4 = Send-PipeRpc -Writer $writer -Reader $reader -Id 4 -Body @{ cmd = "get_status" }
    $lc4 = $st4.status.leakCounters
    Write-Host "  Helper counters: dnsIntercepted=$($lc4.dnsIntercepted) tcpTorStreams=$($lc4.tcpTorStreams) udpDropped=$($lc4.udpDropped) ipv6Blocked=$($lc4.ipv6Blocked)"
    if ($lc4.dnsIntercepted -le 0 -or $lc4.tcpTorStreams -le 0) {
        throw "Expected dnsIntercepted > 0 and tcpTorStreams > 0 after curl + nslookup"
    }

    Write-Host "[5/6] Kill-switch drill: terminating tor.exe..."
    Stop-Process -Id $torProc.Id -Force
    Start-Sleep -Seconds 2
    $st5 = Send-PipeRpc -Writer $writer -Reader $reader -Id 5 -Body @{ cmd = "get_status" }
    Write-Host "  killSwitchEngaged=$($st5.status.killSwitchEngaged)"
    if (-not $st5.status.killSwitchEngaged) {
        throw "Expected killSwitchEngaged=true after terminating tor.exe"
    }
    $ksRes = Invoke-NativeCmd { & curl.exe --noproxy "*" -s --max-time 5 https://1.1.1.1 }
    Write-Host "  curl after tor.exe kill exited with $($ksRes.ExitCode) (expected non-zero fail-closed)"
    if ($ksRes.ExitCode -eq 0) {
        throw "Kill switch failed open: curl succeeded after tor.exe died"
    }

    $null = Send-PipeRpc -Writer $writer -Reader $reader -Id 6 -Body @{ cmd = "shutdown" }
    Write-Host "[6/6] Helper shut down cleanly; verifying post-disconnect cleanup..."
    $drillPassed = $true
} catch {
    Write-Host "ERROR: $_" -ForegroundColor Red
    foreach ($logFile in @((Join-Path $tmpState "tor-stderr.log"), (Join-Path $tmpState "tor-stdout.log"))) {
        if (Test-Path $logFile) {
            Write-Host "--- Tail of $(Split-Path -Leaf $logFile) ---" -ForegroundColor Yellow
            $tailLines = (Read-SharedText $logFile) -split "`r?`n" | Select-Object -Last 15
            foreach ($line in $tailLines) {
                if ($line) { Write-Host "  $line" }
            }
        }
    }
} finally {
    if ($pipeClient) { $pipeClient.Dispose() }
    if ($torProc -and -not $torProc.HasExited) { Stop-Process -Id $torProc.Id -Force -ErrorAction SilentlyContinue }
    if ($helperProc -and -not $helperProc.HasExited) { Stop-Process -Id $helperProc.Id -Force -ErrorAction SilentlyContinue }
    & powershell -NoProfile -ExecutionPolicy Bypass -File $resetScript
    Remove-Item $tmpState -Recurse -Force -ErrorAction SilentlyContinue
    if ($drillPassed) {
        Write-Host "Drill PASSED" -ForegroundColor Green
    } else {
        Write-Host "Drill FAILED" -ForegroundColor Red
    }
    Read-Host "Drill complete. Press Enter to close"
}
