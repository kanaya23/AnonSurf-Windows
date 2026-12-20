# AnonSurf

Standalone portable Windows desktop application that routes either full-system traffic (Wintun + WFP kill switch) or system proxy traffic through Tor with one click.

## Features

- **Portable Single-File Executable**: Runs directly from `AnonSurf-3.0.0-portable.exe` with zero installation. Settings and Tor state are stored beside the executable in `anonsurf-data/` when writable (falling back to `%APPDATA%/anonsurf` otherwise), or automatically wiped in Ephemeral mode.
- **Full-System Tunnel (`Wintun` + `WFP` Kill Switch)**: Captures system TCP and UDP/53 DNS traffic via a virtual Wintun adapter (`anonsurf-helper.exe`), enforces dynamic `FWPM_SESSION_FLAG_DYNAMIC` WFP kill-switch rules, blocks non-Tor UDP and IPv6 leaks, excludes RFC 1918 LAN and Tailscale remote links by default, and includes per-app split tunneling (`Off` / `Exclude` / `Include`) with per-app circuit isolation.
- **Zero-Admin Proxy Mode Fallback**: Captures the previous Windows `Internet Settings` snapshot (`ProxyEnable`, `ProxyServer`, `ProxyOverride`, `AutoConfigURL`) into `proxy-backup.json` before applying Tor, restores it cleanly on exit, and recovers automatically on next launch if an unclean shutdown occurred.
- **DNS Leak Prevention & `.onion` Resolution**: Transparently intercepts UDP port 53 (including hardcoded `8.8.8.8` / `1.1.1.1`) into Tor `DNSPort`, activates `AutomapHostsOnResolve 1` (`10.192.0.0/10`) for `.onion` addresses, and supports `obfs4` (built-in or custom) and built-in `Snowflake` bridges via `lyrebird.exe`.
- **ControlPort Telemetry, Identity Rotation & Skip Exit**: Live bootstrap progress, verified exit IP and country lookup, `SIGNAL NEWNYM` rotation, one-click **Skip exit** (`ExcludeExitNodes`), live **Exit region** locking, `Ctrl+Shift+X` emergency panic disconnect, 1-click Leak Self-Audit, and clock-skew / captive-portal preflight checks.
- **Modern Tor Runtime & Integrity Verification**: Bundles the 64-bit Tor Expert Bundle (`16.0.4`, Tor `0.4.9.18`) with GeoIP databases, `lyrebird.exe`, `wintun.dll` (`0.14.1`), and `anonsurf-helper.exe`, verified at startup against `resources/manifest.sha256.json`.
- **Material You Interface**: Light, Dark, and System themes across four tonal color palettes (`Teal`, `Indigo`, `Terracotta`, `Plum`), system tray integration, and keyboard-accessible controls.

## Running the Portable Build

1. Download `AnonSurf-3.0.0-portable.exe` from the [GitHub Releases](https://github.com/kanaya23/AnonSurf-Windows/releases/latest) page (or build locally below).
2. Double-click `AnonSurf-3.0.0-portable.exe`.
3. Select **Full-System** (requests UAC elevation for the Wintun/WFP helper) or **Proxy Only** in **Settings**, then click **Connect to Tor**.
4. Click **Disconnect** (or press `Ctrl+Shift+X` while connected, or choose **Quit & Disconnect** from the system tray) to tear down the tunnel and restore network settings.

## Emergency Network & Proxy Recovery

- **Full-System / Proxy Recovery**: If a power loss or forced termination ever leaves a stale virtual adapter, route, WFP rule, or proxy setting behind, run [`reset_network.bat`](reset_network.bat) (wraps [`scripts/emergency-reset.ps1`](scripts/emergency-reset.ps1)) as Administrator to immediately restore physical routing, flush DNS, and clear proxy overrides.
- **Proxy-Only Recovery**: Run [`reset_proxy.bat`](reset_proxy.bat) to clear `ProxyEnable`, `ProxyServer`, and `AutoConfigURL` and notify WinINET immediately.

## Development, Testing & Packaging

Prerequisites: Node.js 20+, npm, and Rust toolchain (for `anonsurf-helper.exe`).

```powershell
npm install
node scripts/build-helper.mjs --test
npm run typecheck
npm test
npm run build
```

### Safe Dry-Run UI Verification (Zero System/Network Changes)

```powershell
npm run verify:ui
```

`verify:ui` launches Electron with `ANONSURF_DRY_RUN=1` and `ANONSURF_TEST_HIDDEN=1`, using an isolated temporary data directory and simulated Tor/helper/proxy adapters so host network and Windows Registry settings are untouched.

### Live Elevated Full-System Leak Drill (Administrator)

Run in an elevated PowerShell window to verify real Wintun routing, transparent DNS interception, WFP kill-switch isolation, and automatic teardown (protected by a 90-second dead-man timer and Tailscale/LAN safety):

```powershell
powershell -ExecutionPolicy Bypass -File scripts/run-elevated-leak-drill.ps1
```

### Building the Portable Executable

```powershell
$env:CSC_IDENTITY_AUTO_DISCOVERY = "false"
npm run package:portable
```

Output artifacts are written to `release/AnonSurf-3.0.0-portable.exe` and `release/win-unpacked/`.

## Attribution

AnonSurf uses Tor and pluggable transport binaries distributed by [The Tor Project](https://www.torproject.org/) and Wintun by [WireGuard](https://www.wintun.net/). Please use the Tor network responsibly and respect relay operators.
