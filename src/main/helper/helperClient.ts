import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import { promisify } from "node:util";
import {
  HelperStatus,
  LeakCounters,
  SplitTunnelConfig,
} from "../../shared/types";

const execFileAsync = promisify(execFile);

export interface HelperUplinkInfo {
  port: number;
  username: string;
  password: string;
  physicalIfIndex: number;
}

export interface HelperTunnelPolicy {
  allowLan: boolean;
  allowTailscale: boolean;
  splitTunnel: SplitTunnelConfig;
}

export interface HelperRuntimeStatus {
  tunnelActive: boolean;
  killSwitchEngaged: boolean;
  captivePortalBypass: boolean;
  physicalIfIndex: number;
  wintunLuid: number;
  uplinkPort: number | null;
  leakCounters: LeakCounters;
}

export interface HelperStartTunnelParams {
  torSocksPort: number;
  torDnsPort: number;
  torPid: number;
  wintunDllPath: string;
  policy: HelperTunnelPolicy;
}

export interface HelperClient {
  ensureStarted(helperBinaryPath: string): Promise<void>;
  prepareUplink(): Promise<HelperUplinkInfo>;
  startTunnel(params: HelperStartTunnelParams): Promise<HelperRuntimeStatus>;
  stopTunnel(): Promise<void>;
  updatePolicy(policy: HelperTunnelPolicy): Promise<HelperRuntimeStatus>;
  pauseForCaptivePortal(): Promise<HelperRuntimeStatus>;
  resumeFromCaptivePortal(): Promise<HelperRuntimeStatus>;
  updatePhysicalInterface(): Promise<HelperRuntimeStatus>;
  getStatus(): Promise<HelperRuntimeStatus>;
  shutdown(): Promise<void>;
}

interface RawHelperResponse {
  id: number;
  ok: boolean;
  error?: string;
  uplink?: HelperUplinkInfo;
  status?: HelperRuntimeStatus;
}

export class WindowsNamedPipeHelperClient implements HelperClient {
  private socket: net.Socket | null = null;
  private pipeName = "";
  private token = "";
  private nextId = 1;
  private buf = "";
  private pending = new Map<
    number,
    { resolve: (r: RawHelperResponse) => void; reject: (e: Error) => void }
  >();

  async ensureStarted(helperBinaryPath: string): Promise<void> {
    if (this.socket && !this.socket.destroyed) {
      return;
    }
    if (!fs.existsSync(helperBinaryPath)) {
      throw new Error(`Privileged helper binary missing: ${helperBinaryPath}`);
    }

    const sessionId = `${process.pid}-${crypto.randomBytes(6).toString("hex")}`;
    this.pipeName = `\\\\.\\pipe\\anonsurf-helper-${sessionId}`;
    this.token = crypto.randomBytes(16).toString("hex");

    const argList = `--pipe ${this.pipeName} --token ${this.token} --parent-pid ${process.pid}`;
    const psCmd =
      "Start-Process -FilePath $env:ANONSURF_HELPER_BIN -ArgumentList $env:ANONSURF_HELPER_ARGS -Verb RunAs -WindowStyle Hidden";

    try {
      await execFileAsync(
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", psCmd],
        {
          windowsHide: true,
          timeout: 30_000,
          env: {
            ...process.env,
            ANONSURF_HELPER_BIN: helperBinaryPath,
            ANONSURF_HELPER_ARGS: argList,
          },
        },
      );
    } catch {
      throw new Error(
        "Administrator permission is required for Full-System Tunnel (UAC prompt was cancelled or denied).",
      );
    }

    await this.connectWithRetry(6000);
    await this.sendCommand({ cmd: "auth", token: this.token });
  }

  private async connectWithRetry(timeoutMs: number): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      try {
        const sock = await new Promise<net.Socket>((resolve, reject) => {
          const client = net.createConnection(this.pipeName);
          client.once("connect", () => resolve(client));
          client.once("error", reject);
        });
        this.socket = sock;
        this.buf = "";
        sock.on("data", (chunk) => {
          this.buf += chunk.toString("utf8");
          let idx: number;
          while ((idx = this.buf.indexOf("\n")) !== -1) {
            const line = this.buf.slice(0, idx).trim();
            this.buf = this.buf.slice(idx + 1);
            if (!line) continue;
            try {
              const parsed = JSON.parse(line) as RawHelperResponse;
              const entry = this.pending.get(parsed.id);
              if (entry) {
                this.pending.delete(parsed.id);
                entry.resolve(parsed);
              }
            } catch {
              // Ignore malformed line
            }
          }
        });
        sock.on("close", () => {
          this.socket = null;
          for (const [, p] of this.pending) {
            p.reject(new Error("Helper named pipe closed"));
          }
          this.pending.clear();
        });
        return;
      } catch {
        await new Promise((r) => setTimeout(r, 150));
      }
    }
    throw new Error("Timed out connecting to elevated AnonSurf helper pipe.");
  }

  private sendCommand(
    payload: Record<string, unknown>,
    timeoutMs = 8000,
  ): Promise<RawHelperResponse> {
    if (!this.socket || this.socket.destroyed) {
      return Promise.reject(new Error("Helper pipe is not connected."));
    }
    const id = this.nextId++;
    const line = `${JSON.stringify({ id, ...payload })}\n`;

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.pending.has(id)) {
          this.pending.delete(id);
          reject(new Error(`Helper command timed out (${String(payload.cmd)})`));
        }
      }, timeoutMs);

      this.pending.set(id, {
        resolve: (res) => {
          clearTimeout(timer);
          if (!res.ok) {
            reject(new Error(res.error || "Helper command failed"));
          } else {
            resolve(res);
          }
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });

      this.socket!.write(line, "utf8");
    });
  }

  async prepareUplink(): Promise<HelperUplinkInfo> {
    const res = await this.sendCommand({ cmd: "prepare_uplink" });
    if (!res.uplink) {
      throw new Error("Helper did not return uplink details.");
    }
    return res.uplink;
  }

  async startTunnel(
    params: HelperStartTunnelParams,
  ): Promise<HelperRuntimeStatus> {
    const res = await this.sendCommand(
      { cmd: "start_tunnel", params },
      12_000,
    );
    return res.status!;
  }

  async stopTunnel(): Promise<void> {
    if (!this.socket || this.socket.destroyed) return;
    await this.sendCommand({ cmd: "stop_tunnel" });
  }

  async updatePolicy(
    policy: HelperTunnelPolicy,
  ): Promise<HelperRuntimeStatus> {
    const res = await this.sendCommand({ cmd: "update_policy", policy });
    return res.status!;
  }

  async pauseForCaptivePortal(): Promise<HelperRuntimeStatus> {
    const res = await this.sendCommand({ cmd: "pause_for_captive_portal" });
    return res.status!;
  }

  async resumeFromCaptivePortal(): Promise<HelperRuntimeStatus> {
    const res = await this.sendCommand({ cmd: "resume_from_captive_portal" });
    return res.status!;
  }

  async updatePhysicalInterface(): Promise<HelperRuntimeStatus> {
    const res = await this.sendCommand({ cmd: "update_physical_interface" });
    return res.status!;
  }

  async getStatus(): Promise<HelperRuntimeStatus> {
    const res = await this.sendCommand({ cmd: "get_status" });
    return res.status!;
  }

  async shutdown(): Promise<void> {
    if (!this.socket || this.socket.destroyed) return;
    try {
      await this.sendCommand({ cmd: "shutdown" }, 3000);
    } catch {
      // Ignore during shutdown
    }
    try {
      this.socket?.destroy();
    } catch {
      // Ignore
    }
    this.socket = null;
  }
}

export class DryRunHelperClient implements HelperClient {
  private active = false;
  private killSwitch = false;
  private portalBypass = false;
  private counters: LeakCounters = {
    dnsIntercepted: 0,
    udpDropped: 0,
    ipv6Blocked: 0,
    tcpTorStreams: 0,
    tcpDirectStreams: 0,
  };

  async ensureStarted(): Promise<void> {}

  async prepareUplink(): Promise<HelperUplinkInfo> {
    return {
      port: 19999,
      username: "dryrun",
      password: "dryrun-password",
      physicalIfIndex: 14,
    };
  }

  async startTunnel(): Promise<HelperRuntimeStatus> {
    this.active = true;
    this.killSwitch = false;
    this.portalBypass = false;
    this.counters = {
      dnsIntercepted: 4,
      udpDropped: 2,
      ipv6Blocked: 1,
      tcpTorStreams: 6,
      tcpDirectStreams: 0,
    };
    return this.snapshot();
  }

  async stopTunnel(): Promise<void> {
    this.active = false;
    this.killSwitch = false;
    this.portalBypass = false;
  }

  async updatePolicy(): Promise<HelperRuntimeStatus> {
    return this.snapshot();
  }

  async pauseForCaptivePortal(): Promise<HelperRuntimeStatus> {
    this.portalBypass = true;
    return this.snapshot();
  }

  async resumeFromCaptivePortal(): Promise<HelperRuntimeStatus> {
    this.portalBypass = false;
    return this.snapshot();
  }

  async updatePhysicalInterface(): Promise<HelperRuntimeStatus> {
    return this.snapshot();
  }

  async getStatus(): Promise<HelperRuntimeStatus> {
    if (this.active) {
      this.counters.dnsIntercepted += 1;
      this.counters.tcpTorStreams += 1;
    }
    return this.snapshot();
  }

  async shutdown(): Promise<void> {
    this.active = false;
    this.killSwitch = false;
  }

  setSimulatedKillSwitch(engaged: boolean): void {
    this.killSwitch = engaged;
  }

  helperStatus(): HelperStatus {
    if (this.killSwitch) return "kill_switch";
    return this.active ? "running" : "idle";
  }

  private snapshot(): HelperRuntimeStatus {
    return {
      tunnelActive: this.active,
      killSwitchEngaged: this.killSwitch,
      captivePortalBypass: this.portalBypass,
      physicalIfIndex: 14,
      wintunLuid: this.active ? 1001 : 0,
      uplinkPort: 19999,
      leakCounters: { ...this.counters },
    };
  }
}
