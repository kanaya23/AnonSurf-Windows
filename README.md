# AnonSurf

Standalone portable Windows desktop application that routes system HTTP, HTTPS, and SOCKS traffic through Tor with one click.

## Features

- **Portable Single-File Executable**: Runs directly from `AnonSurf-2.0.0-portable.exe` with zero installation. Settings and Tor state are stored beside the executable in `anonsurf-data/` when writable (falling back to `%APPDATA%/anonsurf` otherwise).
- **Modern Tor Runtime**: Bundles the official 64-bit Tor Expert Bundle (`16.0.4`, Tor `0.4.9.18`) with GeoIP databases and `lyrebird` pluggable transports (`obfs4` / `webtunnel` bridges).
- **Crash-Safe System Proxy Management**: Captures the previous Windows `Internet Settings` snapshot (`ProxyEnable`, `ProxyServer`, `ProxyOverride`, `AutoConfigURL`) into `proxy-backup.json` before applying Tor, restores it cleanly on exit, and recovers automatically on next launch if an unclean shutdown occurred.
- **ControlPort Telemetry & Identity Rotation**: Live bootstrap progress, verified exit IP and country lookup through Tor's HTTP tunnel, circuit inspection, `SIGNAL NEWNYM` rotation with cooldown tracking, and optional auto-rotation (`Off`, `10m`, `30m`).
- **Live Exit Region Locking**: Selecting an Exit Region applies live without reconnecting (`SETCONF ExitNodes` + closing prior circuits) and locks all sites and circuits to the chosen country; in Automatic mode, Tor may use different exit relays per destination for cross-site unlinkability.
- **Material You Interface**: Light, Dark, and System themes across four tonal color palettes (`Teal`, `Indigo`, `Terracotta`, `Plum`), system tray integration, and keyboard-accessible controls.

## Running the Portable Build

1. Download or build `release/AnonSurf-2.0.0-portable.exe`.
2. Double-click `AnonSurf-2.0.0-portable.exe`.
3. Click **Connect to Tor** to bootstrap Tor and apply the local proxy (`127.0.0.1`).
4. Click **Disconnect** (or **Quit & Disconnect** from the system tray) to restore your previous direct or custom proxy configuration.

## Emergency Proxy Recovery

If Windows proxy settings ever remain pointing to `127.0.0.1` after a forced power loss and you do not wish to relaunch AnonSurf (which auto-recovers on startup), run [`reset_proxy.bat`](reset_proxy.bat) to clear `ProxyEnable`, `ProxyServer`, and `AutoConfigURL` and notify WinINET immediately.

## Development & Packaging

Prerequisites: Node.js 20+ and npm.

```powershell
npm install
npm run typecheck
npm test
npm run build
```

### Safe Dry-Run UI Verification (Zero System/Network Changes)

```powershell
npm run verify:ui
```

`verify:ui` launches Electron with `ANONSURF_DRY_RUN=1` and `ANONSURF_TEST_HIDDEN=1`, using an isolated temporary data directory and simulated Tor/proxy adapters so host network and Windows Registry settings are untouched.

### Building the Portable Executable

```powershell
$env:CSC_IDENTITY_AUTO_DISCOVERY = "false"
npm run package:portable
```

Output artifacts are written to `release/AnonSurf-2.0.0-portable.exe` and `release/win-unpacked/`.

## Attribution

AnonSurf uses Tor and pluggable transport binaries distributed by [The Tor Project](https://www.torproject.org/). Please use the Tor network responsibly and respect relay operators.
