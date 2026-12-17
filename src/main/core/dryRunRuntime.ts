import { EventEmitter } from "node:events";
import { ActivePorts, CircuitInfo } from "../../shared/types";
import { ExitIpResult } from "../network/ipCheckService";
import { TorStartOptions } from "../tor/torController";
import { TorControlLike, TorControllerLike } from "./connectionManager";

const SIMULATED_EXITS: Array<{ ip: string; cc: string }> = [
  { ip: "185.220.101.42", cc: "de" },
  { ip: "199.249.230.105", cc: "us" },
  { ip: "51.158.147.82", cc: "fr" },
  { ip: "185.100.87.202", cc: "nl" },
  { ip: "192.42.116.198", cc: "ch" },
];

export class DryRunTorController extends EventEmitter implements TorControllerLike {
  ports: ActivePorts | null = null;
  authCookiePath: string | null = null;
  private running = false;
  private cancelled = false;

  isRunning(): boolean {
    return this.running;
  }

  async start(options: TorStartOptions): Promise<ActivePorts> {
    this.cancelled = false;
    this.running = true;
    const ports: ActivePorts = {
      socks: options.basePort,
      control: options.basePort + 1,
      dns: options.basePort + 2,
      http: options.basePort + 3,
    };
    this.ports = ports;

    const stages: Array<[number, string, string]> = [
      [15, "conn_pt", "Connecting to directory mirror"],
      [45, "loading_descriptors", "Loading relay descriptors"],
      [75, "enough_dirinfo", "Building initial circuits"],
      [100, "done", "Done"],
    ];

    for (const [percent, tag, summary] of stages) {
      await new Promise((r) => setTimeout(r, 120));
      if (this.cancelled) {
        this.running = false;
        this.ports = null;
        throw new Error("Connection cancelled by user.");
      }
      this.emit("log", {
        level: "info",
        message: `[notice] Bootstrapped ${percent}% (${tag}): ${summary}`,
      });
      this.emit("bootstrap", { percent, tag, summary });
    }

    return ports;
  }

  async stop(): Promise<void> {
    this.cancelled = true;
    this.running = false;
    this.ports = null;
  }
}

export class DryRunTorControlClient extends EventEmitter implements TorControlLike {
  private exitIdx = 0;
  private forcedCountry = "";
  private bwTimer: NodeJS.Timeout | null = null;

  async connect(): Promise<void> {}
  async authenticate(): Promise<void> {}

  async subscribeBandwidth(): Promise<void> {
    this.bwTimer = setInterval(() => {
      this.emit("bw", { bytesRead: 24576, bytesWritten: 6144 });
    }, 1000);
    this.bwTimer.unref?.();
  }

  async newNym(): Promise<void> {
    this.exitIdx = (this.exitIdx + 1) % SIMULATED_EXITS.length;
  }

  async shutdown(): Promise<void> {
    this.close();
  }

  async getVersion(): Promise<string> {
    return "0.4.9.18 (dry-run)";
  }

  async getTrafficTotals(): Promise<{ bytesRead: number; bytesWritten: number }> {
    return { bytesRead: 102400, bytesWritten: 24576 };
  }

  async getCountryForIp(ip: string): Promise<string | null> {
    const found = SIMULATED_EXITS.find((e) => e.ip === ip);
    return found ? found.cc : (this.forcedCountry || "de");
  }

  async getCircuits(): Promise<CircuitInfo[]> {
    const exit = this.activeExitEntry(this.forcedCountry);
    return [
      {
        id: "1",
        status: "BUILT",
        relays: ["GuardRelay01", "MiddleRelay04", `Exit-${exit.cc.toUpperCase()}`],
      },
    ];
  }

  async setExitCountry(countryCode: string): Promise<void> {
    this.forcedCountry = countryCode.trim().toLowerCase();
  }

  async closeBuiltCircuits(): Promise<number> {
    this.exitIdx = (this.exitIdx + 1) % SIMULATED_EXITS.length;
    return 1;
  }

  private activeExitEntry(exitCountry?: string): { ip: string; cc: string } {
    const target = (exitCountry ?? this.forcedCountry).trim().toLowerCase();
    if (target) {
      const matched = SIMULATED_EXITS.find((e) => e.cc === target);
      if (matched) return matched;
    }
    return SIMULATED_EXITS[this.exitIdx];
  }

  currentExit(exitCountry?: string): ExitIpResult {
    return { ip: this.activeExitEntry(exitCountry).ip, isTor: true };
  }

  close(): void {
    if (this.bwTimer) {
      clearInterval(this.bwTimer);
      this.bwTimer = null;
    }
  }
}
