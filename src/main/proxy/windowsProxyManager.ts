import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { promisify } from "node:util";
import { ActivePorts } from "../../shared/types";
import { sanitizeBypassList } from "../../shared/validation";
import { writeJsonAtomic } from "../config/settingsStore";
import { ProxySnapshot, SystemProxyAdapter } from "./proxyAdapter";

const execFileAsync = promisify(execFile);

export type PowerShellRunner = (
  script: string,
  envOverrides: Record<string, string>,
) => Promise<string>;

const PS_READ_SCRIPT = `
$ErrorActionPreference = 'Stop'
$regPath = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'
$props = Get-ItemProperty -Path $regPath
$out = [ordered]@{
  proxyEnable = if ($null -ne $props.ProxyEnable) { [int]$props.ProxyEnable } else { 0 }
  proxyServer = if ($null -ne $props.ProxyServer) { [string]$props.ProxyServer } else { $null }
  proxyOverride = if ($null -ne $props.ProxyOverride) { [string]$props.ProxyOverride } else { $null }
  autoConfigUrl = if ($null -ne $props.AutoConfigURL) { [string]$props.AutoConfigURL } else { $null }
}
$out | ConvertTo-Json -Compress
`.trim();

const PS_WRITE_SCRIPT = `
$ErrorActionPreference = 'Stop'
$regPath = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'
$enable = [int]$env:ANONSURF_PROXY_ENABLE
Set-ItemProperty -Path $regPath -Name 'ProxyEnable' -Type DWord -Value $enable

if ($env:ANONSURF_CLEAR_SERVER -eq '1') {
  Remove-ItemProperty -Path $regPath -Name 'ProxyServer' -ErrorAction SilentlyContinue
} elseif ($env:ANONSURF_HAS_SERVER -eq '1') {
  Set-ItemProperty -Path $regPath -Name 'ProxyServer' -Type String -Value $env:ANONSURF_PROXY_SERVER
}

if ($env:ANONSURF_CLEAR_OVERRIDE -eq '1') {
  Remove-ItemProperty -Path $regPath -Name 'ProxyOverride' -ErrorAction SilentlyContinue
} elseif ($env:ANONSURF_HAS_OVERRIDE -eq '1') {
  Set-ItemProperty -Path $regPath -Name 'ProxyOverride' -Type String -Value $env:ANONSURF_PROXY_OVERRIDE
}

if ($env:ANONSURF_CLEAR_AUTOCONFIG -eq '1') {
  Remove-ItemProperty -Path $regPath -Name 'AutoConfigURL' -ErrorAction SilentlyContinue
} elseif ($env:ANONSURF_HAS_AUTOCONFIG -eq '1') {
  Set-ItemProperty -Path $regPath -Name 'AutoConfigURL' -Type String -Value $env:ANONSURF_AUTO_CONFIG_URL
}

Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public class WinInetNotify { [DllImport("wininet.dll", SetLastError=true)] public static extern bool InternetSetOptionW(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength); }'
[WinInetNotify]::InternetSetOptionW([IntPtr]::Zero, 39, [IntPtr]::Zero, 0) | Out-Null
[WinInetNotify]::InternetSetOptionW([IntPtr]::Zero, 37, [IntPtr]::Zero, 0) | Out-Null
`.trim();

export async function defaultPowerShellRunner(
  script: string,
  envOverrides: Record<string, string>,
): Promise<string> {
  const { stdout } = await execFileAsync(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
    {
      windowsHide: true,
      timeout: 10_000,
      env: { ...process.env, ...envOverrides },
    },
  );
  return stdout.trim();
}

export class WindowsWinInetAdapter implements SystemProxyAdapter {
  private readonly runPs: PowerShellRunner;

  constructor(runPs: PowerShellRunner = defaultPowerShellRunner) {
    this.runPs = runPs;
  }

  async snapshotCurrent(): Promise<ProxySnapshot> {
    const raw = await this.runPs(PS_READ_SCRIPT, {});
    const parsed = JSON.parse(raw) as Partial<ProxySnapshot>;
    return {
      proxyEnable: typeof parsed.proxyEnable === "number" ? parsed.proxyEnable : 0,
      proxyServer: typeof parsed.proxyServer === "string" ? parsed.proxyServer : null,
      proxyOverride:
        typeof parsed.proxyOverride === "string" ? parsed.proxyOverride : null,
      autoConfigUrl:
        typeof parsed.autoConfigUrl === "string" ? parsed.autoConfigUrl : null,
    };
  }

  async applyTorProxy(ports: ActivePorts, bypassList: string): Promise<void> {
    const cleanBypass = sanitizeBypassList(bypassList);
    const proxyServer = `http=127.0.0.1:${ports.http};https=127.0.0.1:${ports.http};socks=127.0.0.1:${ports.socks}`;

    await this.runPs(PS_WRITE_SCRIPT, {
      ANONSURF_PROXY_ENABLE: "1",
      ANONSURF_HAS_SERVER: "1",
      ANONSURF_CLEAR_SERVER: "0",
      ANONSURF_PROXY_SERVER: proxyServer,
      ANONSURF_HAS_OVERRIDE: "1",
      ANONSURF_CLEAR_OVERRIDE: "0",
      ANONSURF_PROXY_OVERRIDE: cleanBypass,
      ANONSURF_HAS_AUTOCONFIG: "0",
      ANONSURF_CLEAR_AUTOCONFIG: "1",
      ANONSURF_AUTO_CONFIG_URL: "",
    });
  }

  async restoreSnapshot(snapshot: ProxySnapshot): Promise<void> {
    await this.runPs(PS_WRITE_SCRIPT, {
      ANONSURF_PROXY_ENABLE: snapshot.proxyEnable ? "1" : "0",
      ANONSURF_HAS_SERVER: snapshot.proxyServer !== null ? "1" : "0",
      ANONSURF_CLEAR_SERVER: snapshot.proxyServer === null ? "1" : "0",
      ANONSURF_PROXY_SERVER: snapshot.proxyServer ?? "",
      ANONSURF_HAS_OVERRIDE: snapshot.proxyOverride !== null ? "1" : "0",
      ANONSURF_CLEAR_OVERRIDE: snapshot.proxyOverride === null ? "1" : "0",
      ANONSURF_PROXY_OVERRIDE: snapshot.proxyOverride ?? "",
      ANONSURF_HAS_AUTOCONFIG: snapshot.autoConfigUrl !== null ? "1" : "0",
      ANONSURF_CLEAR_AUTOCONFIG: snapshot.autoConfigUrl === null ? "1" : "0",
      ANONSURF_AUTO_CONFIG_URL: snapshot.autoConfigUrl ?? "",
    });
  }

  async emergencyReset(): Promise<void> {
    await this.runPs(PS_WRITE_SCRIPT, {
      ANONSURF_PROXY_ENABLE: "0",
      ANONSURF_HAS_SERVER: "1",
      ANONSURF_CLEAR_SERVER: "0",
      ANONSURF_PROXY_SERVER: "",
      ANONSURF_HAS_OVERRIDE: "0",
      ANONSURF_CLEAR_OVERRIDE: "1",
      ANONSURF_PROXY_OVERRIDE: "",
      ANONSURF_HAS_AUTOCONFIG: "0",
      ANONSURF_CLEAR_AUTOCONFIG: "1",
      ANONSURF_AUTO_CONFIG_URL: "",
    });
  }
}

export class ProxyBackupStore {
  private readonly backupPath: string;
  private cachedSnapshot: ProxySnapshot | null = null;

  constructor(dataDir: string) {
    this.backupPath = path.join(dataDir, "proxy-backup.json");
  }

  hasDirtyBackup(): boolean {
    return fs.existsSync(this.backupPath);
  }

  async captureAndApply(
    adapter: SystemProxyAdapter,
    ports: ActivePorts,
    bypassList: string,
  ): Promise<void> {
    if (!this.cachedSnapshot) {
      if (this.hasDirtyBackup()) {
        this.cachedSnapshot = this.readBackupFile();
      } else {
        this.cachedSnapshot = await adapter.snapshotCurrent();
        writeJsonAtomic(this.backupPath, this.cachedSnapshot);
      }
    }
    await adapter.applyTorProxy(ports, bypassList);
  }

  async restoreAndClear(adapter: SystemProxyAdapter): Promise<void> {
    const snapshot = this.cachedSnapshot ?? this.readBackupFile();
    if (snapshot) {
      await adapter.restoreSnapshot(snapshot);
    } else {
      await adapter.emergencyReset();
    }
    this.cachedSnapshot = null;
    this.deleteBackupFile();
  }

  async recoverIfDirty(adapter: SystemProxyAdapter): Promise<boolean> {
    if (!this.hasDirtyBackup()) {
      return false;
    }
    const snapshot = this.readBackupFile();
    if (snapshot) {
      await adapter.restoreSnapshot(snapshot);
    } else {
      await adapter.emergencyReset();
    }
    this.cachedSnapshot = null;
    this.deleteBackupFile();
    return true;
  }

  private readBackupFile(): ProxySnapshot | null {
    if (!fs.existsSync(this.backupPath)) return null;
    try {
      const raw = JSON.parse(fs.readFileSync(this.backupPath, "utf8")) as Partial<ProxySnapshot>;
      return {
        proxyEnable: typeof raw.proxyEnable === "number" ? raw.proxyEnable : 0,
        proxyServer: typeof raw.proxyServer === "string" ? raw.proxyServer : null,
        proxyOverride: typeof raw.proxyOverride === "string" ? raw.proxyOverride : null,
        autoConfigUrl: typeof raw.autoConfigUrl === "string" ? raw.autoConfigUrl : null,
      };
    } catch {
      return null;
    }
  }

  private deleteBackupFile(): void {
    try {
      if (fs.existsSync(this.backupPath)) {
        fs.unlinkSync(this.backupPath);
      }
    } catch {
      // Best-effort removal
    }
  }
}
