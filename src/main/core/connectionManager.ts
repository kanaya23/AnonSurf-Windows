import { EventEmitter } from "node:events";
import path from "node:path";
import {
  ActivePorts,
  AppSettings,
  CircuitInfo,
  ConnectionErrorInfo,
  ConnectionSnapshot,
  DiagnosticLogEntry,
  getCountryName,
} from "../../shared/types";
import { TorResourcePaths } from "../config/paths";
import { SettingsStore } from "../config/settingsStore";
import { checkExitIpViaTorHttpTunnel, ExitIpResult } from "../network/ipCheckService";
import { SystemProxyAdapter } from "../proxy/proxyAdapter";
import { ProxyBackupStore } from "../proxy/windowsProxyManager";
import { TorControlClient } from "../tor/torControlClient";
import { TorController, TorStartOptions } from "../tor/torController";

export interface TorControlLike {
  connect(timeoutMs?: number): Promise<void>;
  authenticate(cookiePath: string): Promise<void>;
  subscribeBandwidth(): Promise<void>;
  newNym(): Promise<void>;
  shutdown(): Promise<void>;
  getVersion(): Promise<string>;
  getTrafficTotals(): Promise<{ bytesRead: number; bytesWritten: number }>;
  getCountryForIp(ip: string): Promise<string | null>;
  getCircuits(): Promise<CircuitInfo[]>;
  setExitCountry(countryCode: string): Promise<void>;
  closeBuiltCircuits(): Promise<number>;
  on(event: "bw", listener: (data: { bytesRead: number; bytesWritten: number }) => void): this;
  close(): void;
}

export interface TorControllerLike {
  ports: ActivePorts | null;
  authCookiePath: string | null;
  isRunning(): boolean;
  start(options: TorStartOptions): Promise<ActivePorts>;
  stop(controlClient?: TorControlClient | null): Promise<void>;
  on(event: "bootstrap", listener: (ev: { percent: number; tag: string; summary: string }) => void): this;
  on(event: "log", listener: (ev: { level: "info" | "warn" | "error"; message: string }) => void): this;
  on(event: "exit", listener: (ev: { code: number | null; signal: string | null }) => void): this;
}

export interface ConnectionManagerDeps {
  dataDir: string;
  torPaths: TorResourcePaths;
  settingsStore: SettingsStore;
  proxyAdapter: SystemProxyAdapter;
  proxyBackupStore: ProxyBackupStore;
  dryRun: boolean;
  createController?: () => TorControllerLike;
  createControlClient?: (port: number) => TorControlLike;
  checkExitIp?: (httpPort: number) => Promise<ExitIpResult>;
}

const MAX_LOG_ENTRIES = 300;
const NEWNYM_COOLDOWN_MS = 10_000;

export class ConnectionManager extends EventEmitter {
  private readonly deps: ConnectionManagerDeps;
  private controller: TorControllerLike | null = null;
  private controlClient: TorControlLike | null = null;
  private logs: DiagnosticLogEntry[] = [];
  private opLock: Promise<void> = Promise.resolve();
  private autoRotateTimer: NodeJS.Timeout | null = null;
  private statsTimer: NodeJS.Timeout | null = null;
  private cooldownTimer: NodeJS.Timeout | null = null;
  private lastNewNymAt = 0;
  private lastExitRelay: string | null = null;
  private lastIpCheckAt = 0;
  private cancelRequested = false;

  private state: ConnectionSnapshot;

  constructor(deps: ConnectionManagerDeps) {
    super();
    this.deps = deps;
    this.state = {
      phase: "disconnected",
      bootstrapPercent: 0,
      bootstrapSummary: "",
      exitIp: null,
      exitCountryCode: null,
      exitCountryName: null,
      isTorVerified: false,
      connectedAt: null,
      bytesRead: 0,
      bytesWritten: 0,
      activePorts: null,
      torVersion: null,
      circuits: [],
      error: null,
      newNymCooldownSec: 0,
      dryRun: deps.dryRun,
    };
  }

  getSnapshot(): ConnectionSnapshot {
    return {
      ...this.state,
      activePorts: this.state.activePorts ? { ...this.state.activePorts } : null,
      circuits: this.state.circuits.map((c) => ({ ...c, relays: [...c.relays] })),
      error: this.state.error ? { ...this.state.error } : null,
    };
  }

  getSettings(): AppSettings {
    return this.deps.settingsStore.get();
  }

  getLogs(): DiagnosticLogEntry[] {
    return [...this.logs];
  }

  clearLogs(): void {
    this.logs = [];
  }

  private enqueueOp<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.opLock.then(fn, fn);
    this.opLock = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  private pushLog(
    level: DiagnosticLogEntry["level"],
    source: DiagnosticLogEntry["source"],
    message: string,
  ): void {
    const entry: DiagnosticLogEntry = {
      timestamp: new Date().toISOString(),
      level,
      source,
      message,
    };
    this.logs.push(entry);
    if (this.logs.length > MAX_LOG_ENTRIES) {
      this.logs.shift();
    }
    this.emit("log", entry);
  }

  private patchState(patch: Partial<ConnectionSnapshot>): void {
    this.state = { ...this.state, ...patch };
    this.emit("state", this.getSnapshot());
  }

  async recoverDirtyProxyOnStartup(): Promise<boolean> {
    try {
      const recovered = await this.deps.proxyBackupStore.recoverIfDirty(
        this.deps.proxyAdapter,
      );
      if (recovered) {
        this.pushLog(
          "warn",
          "proxy",
          "Recovered and restored prior Windows proxy settings from an unclean exit.",
        );
      }
      return recovered;
    } catch (err) {
      this.pushLog(
        "error",
        "proxy",
        `Failed to recover prior proxy backup: ${(err as Error).message}`,
      );
      return false;
    }
  }

  updateSettings(patch: Partial<AppSettings>): AppSettings {
    const prev = this.deps.settingsStore.get();
    const updated = this.deps.settingsStore.update(patch);

    if (
      prev.autoRotateMinutes !== updated.autoRotateMinutes &&
      this.state.phase === "connected"
    ) {
      this.configureAutoRotateTimer(updated.autoRotateMinutes);
    }

    if (
      patch.exitCountry !== undefined &&
      prev.exitCountry !== updated.exitCountry &&
      this.state.phase === "connected"
    ) {
      void this.applyExitCountryChange(updated.exitCountry);
    }

    this.pushLog("info", "app", "Updated application settings.");
    return updated;
  }

  applyExitCountryLive(countryCode: string): Promise<ConnectionSnapshot> {
    const updated = this.deps.settingsStore.update({ exitCountry: countryCode });
    this.pushLog(
      "info",
      "app",
      `Updated exit region to ${updated.exitCountry ? updated.exitCountry.toUpperCase() : "Automatic"}.`,
    );
    return this.applyExitCountryChange(updated.exitCountry);
  }

  private applyExitCountryChange(countryCode: string): Promise<ConnectionSnapshot> {
    return this.enqueueOp(async () => {
      if (this.state.phase !== "connected" || !this.controlClient) {
        return this.getSnapshot();
      }

      this.patchState({
        phase: "rotating",
        exitIp: null,
        exitCountryCode: null,
        exitCountryName: null,
        isTorVerified: false,
      });

      try {
        await this.controlClient.setExitCountry(countryCode);
        const closed = await this.controlClient.closeBuiltCircuits();
        try {
          await this.controlClient.newNym();
          this.lastNewNymAt = Date.now();
          this.startCooldownTicker();
        } catch {
          // Tor rate-limits NEWNYM to once per 10s; closing circuits already forces rebuild
        }
        this.lastExitRelay = null;
        this.pushLog(
          "info",
          "control",
          `Applied live exit region (${countryCode ? countryCode.toUpperCase() : "Automatic"}), closed ${closed} circuit(s).`,
        );
        this.patchState({ phase: "connected" });
        await this.populateExitMetadata(3);
      } catch (err) {
        this.pushLog(
          "error",
          "control",
          `Failed to switch exit region live: ${(err as Error).message}`,
        );
        this.patchState({ phase: "connected" });
      }
      return this.getSnapshot();
    });
  }

  connect(): Promise<ConnectionSnapshot> {
    return this.enqueueOp(async () => {
      if (
        this.state.phase === "connected" ||
        this.state.phase === "bootstrapping"
      ) {
        return this.getSnapshot();
      }

      this.cancelRequested = false;
      const settings = this.deps.settingsStore.get();
      const torDataDir = path.join(this.deps.dataDir, "tor-state");

      this.patchState({
        phase: "bootstrapping",
        bootstrapPercent: 0,
        bootstrapSummary: "Starting Tor process",
        exitIp: null,
        exitCountryCode: null,
        exitCountryName: null,
        isTorVerified: false,
        connectedAt: null,
        bytesRead: 0,
        bytesWritten: 0,
        activePorts: null,
        circuits: [],
        error: null,
      });

      const controller = this.deps.createController
        ? this.deps.createController()
        : new TorController();
      this.controller = controller;

      controller.on("bootstrap", (ev) => {
        if (this.state.phase === "bootstrapping") {
          this.patchState({
            bootstrapPercent: ev.percent,
            bootstrapSummary: ev.summary,
          });
        }
      });

      controller.on("log", (ev) => {
        this.pushLog(ev.level, "tor", ev.message);
      });

      controller.on("exit", ({ code }) => {
        if (
          this.state.phase === "connected" ||
          this.state.phase === "rotating"
        ) {
          this.pushLog(
            "error",
            "tor",
            `Tor process stopped unexpectedly (code ${code ?? "null"}). Restoring proxy.`,
          );
          void this.handleUnexpectedTorExit();
        }
      });

      try {
        const ports = await controller.start({
          binaryPath: this.deps.torPaths.torBinaryPath,
          dataDirectory: torDataDir,
          basePort: settings.basePort,
          useAutoPorts: settings.useAutoPorts,
          geoipPath: this.deps.torPaths.geoipPath,
          geoip6Path: this.deps.torPaths.geoip6Path,
          exitCountry: settings.exitCountry,
          bridgesEnabled: settings.bridgesEnabled,
          bridges: settings.bridges,
          lyrebirdPath: this.deps.torPaths.lyrebirdPath,
        });

        if (this.cancelRequested) {
          await controller.stop();
          this.controller = null;
          this.patchState({
            phase: "disconnected",
            bootstrapPercent: 0,
            bootstrapSummary: "",
            activePorts: null,
          });
          return this.getSnapshot();
        }

        const controlClient = this.deps.createControlClient
          ? this.deps.createControlClient(ports.control)
          : new TorControlClient(ports.control);
        this.controlClient = controlClient;

        await controlClient.connect();
        if (controller.authCookiePath) {
          await controlClient.authenticate(controller.authCookiePath);
        }

        let torVersion: string | null = null;
        try {
          torVersion = await controlClient.getVersion();
        } catch {
          torVersion = null;
        }

        try {
          await controlClient.subscribeBandwidth();
          controlClient.on("bw", ({ bytesRead, bytesWritten }) => {
            if (this.state.phase === "connected") {
              this.patchState({
                bytesRead: this.state.bytesRead + bytesRead,
                bytesWritten: this.state.bytesWritten + bytesWritten,
              });
            }
          });
        } catch {
          // Bandwidth event subscription is non-fatal
        }

        this.pushLog(
          "info",
          "proxy",
          `Applying Windows system proxy on 127.0.0.1:${ports.http} (HTTP) and :${ports.socks} (SOCKS).`,
        );

        await this.deps.proxyBackupStore.captureAndApply(
          this.deps.proxyAdapter,
          ports,
          settings.proxyBypassList,
        );

        this.patchState({
          phase: "connected",
          bootstrapPercent: 100,
          bootstrapSummary: "Connected",
          connectedAt: Date.now(),
          activePorts: ports,
          torVersion,
          error: null,
        });

        this.lastExitRelay = null;
        this.lastIpCheckAt = 0;
        this.configureAutoRotateTimer(settings.autoRotateMinutes);
        this.configureStatsTimer();
        void this.populateExitMetadata(3);

        return this.getSnapshot();
      } catch (err) {
        const message = (err as Error).message || "Failed to connect to Tor.";
        this.pushLog("error", "app", message);

        try {
          await this.deps.proxyBackupStore.restoreAndClear(this.deps.proxyAdapter);
        } catch {
          // Best-effort proxy cleanup
        }
        try {
          this.controlClient?.close();
        } catch {
          // Ignore
        }
        this.controlClient = null;

        try {
          await controller.stop();
        } catch {
          // Ignore
        }
        this.controller = null;

        if (this.cancelRequested) {
          this.patchState({
            phase: "disconnected",
            bootstrapPercent: 0,
            bootstrapSummary: "",
            activePorts: null,
            error: null,
          });
        } else {
          const errorInfo: ConnectionErrorInfo = {
            code: message.toLowerCase().includes("port")
              ? "PORT_CONFLICT"
              : "TOR_CONNECT_FAILED",
            message,
            recoveryAction: message.toLowerCase().includes("port")
              ? "check_ports"
              : "retry",
          };
          this.patchState({
            phase: "error",
            bootstrapPercent: 0,
            bootstrapSummary: "",
            activePorts: null,
            error: errorInfo,
          });
        }
        return this.getSnapshot();
      }
    });
  }

  async cancelConnect(): Promise<ConnectionSnapshot> {
    this.cancelRequested = true;
    if (this.state.phase === "bootstrapping" && this.controller) {
      this.pushLog("info", "app", "Cancelling Tor bootstrap...");
      await this.controller.stop();
    }
    return this.enqueueOp(async () => {
      await this.cleanupActiveSession();
      this.patchState({
        phase: "disconnected",
        bootstrapPercent: 0,
        bootstrapSummary: "",
        exitIp: null,
        exitCountryCode: null,
        exitCountryName: null,
        isTorVerified: false,
        connectedAt: null,
        bytesRead: 0,
        bytesWritten: 0,
        activePorts: null,
        circuits: [],
        error: null,
      });
      return this.getSnapshot();
    });
  }

  disconnect(): Promise<ConnectionSnapshot> {
    return this.enqueueOp(async () => {
      if (this.state.phase === "disconnected") {
        return this.getSnapshot();
      }
      this.patchState({ phase: "disconnecting" });
      await this.cleanupActiveSession();
      this.patchState({
        phase: "disconnected",
        bootstrapPercent: 0,
        bootstrapSummary: "",
        exitIp: null,
        exitCountryCode: null,
        exitCountryName: null,
        isTorVerified: false,
        connectedAt: null,
        bytesRead: 0,
        bytesWritten: 0,
        activePorts: null,
        circuits: [],
        error: null,
      });
      this.pushLog("info", "app", "Disconnected from Tor and restored direct proxy.");
      return this.getSnapshot();
    });
  }

  rotateIdentity(): Promise<ConnectionSnapshot> {
    return this.enqueueOp(async () => {
      if (this.state.phase !== "connected" || !this.controlClient) {
        return this.getSnapshot();
      }

      const elapsed = Date.now() - this.lastNewNymAt;
      if (elapsed < NEWNYM_COOLDOWN_MS) {
        const remaining = Math.ceil((NEWNYM_COOLDOWN_MS - elapsed) / 1000);
        this.patchState({ newNymCooldownSec: remaining });
        return this.getSnapshot();
      }

      this.patchState({ phase: "rotating" });
      try {
        await this.controlClient.newNym();
        this.lastNewNymAt = Date.now();
        this.startCooldownTicker();
        this.pushLog("info", "control", "Requested new Tor circuit (SIGNAL NEWNYM).");
        this.patchState({
          phase: "connected",
          exitIp: null,
          exitCountryCode: null,
          exitCountryName: null,
          isTorVerified: false,
        });
        await this.populateExitMetadata(3);
      } catch (err) {
        this.pushLog(
          "error",
          "control",
          `Failed to rotate identity: ${(err as Error).message}`,
        );
        this.patchState({ phase: "connected" });
      }
      return this.getSnapshot();
    });
  }

  async refreshExitIp(): Promise<ConnectionSnapshot> {
    if (this.state.phase !== "connected") {
      return this.getSnapshot();
    }
    await this.populateExitMetadata();
    return this.getSnapshot();
  }

  emergencyResetProxy(): Promise<ConnectionSnapshot> {
    return this.enqueueOp(async () => {
      await this.cleanupActiveSession();
      await this.deps.proxyAdapter.emergencyReset();
      this.pushLog(
        "warn",
        "proxy",
        "Executed emergency Windows proxy reset to direct connection.",
      );
      this.patchState({
        phase: "disconnected",
        bootstrapPercent: 0,
        bootstrapSummary: "",
        exitIp: null,
        exitCountryCode: null,
        exitCountryName: null,
        isTorVerified: false,
        connectedAt: null,
        bytesRead: 0,
        bytesWritten: 0,
        activePorts: null,
        circuits: [],
        error: null,
      });
      return this.getSnapshot();
    });
  }

  async dispose(): Promise<void> {
    this.clearTimers();
    await this.enqueueOp(async () => {
      await this.cleanupActiveSession();
    });
  }

  private async handleUnexpectedTorExit(): Promise<void> {
    await this.enqueueOp(async () => {
      this.clearTimers();
      try {
        this.controlClient?.close();
      } catch {
        // Ignore
      }
      this.controlClient = null;
      this.controller = null;

      try {
        await this.deps.proxyBackupStore.restoreAndClear(this.deps.proxyAdapter);
      } catch {
        // Ignore
      }

      this.patchState({
        phase: "error",
        bootstrapPercent: 0,
        bootstrapSummary: "",
        activePorts: null,
        exitIp: null,
        exitCountryCode: null,
        exitCountryName: null,
        isTorVerified: false,
        error: {
          code: "TOR_PROCESS_EXITED",
          message: "Tor stopped unexpectedly. Direct connection was restored.",
          recoveryAction: "retry",
        },
      });
    });
  }

  private async cleanupActiveSession(): Promise<void> {
    this.clearTimers();
    try {
      await this.deps.proxyBackupStore.restoreAndClear(this.deps.proxyAdapter);
    } catch (err) {
      this.pushLog(
        "error",
        "proxy",
        `Failed to restore proxy snapshot: ${(err as Error).message}`,
      );
    }

    const ctrlClient = this.controlClient;
    this.controlClient = null;

    if (this.controller) {
      try {
        await this.controller.stop(
          ctrlClient instanceof TorControlClient ? ctrlClient : null,
        );
      } catch {
        // Ignore
      }
      this.controller = null;
    }

    try {
      ctrlClient?.close();
    } catch {
      // Ignore
    }
  }

  private async populateExitMetadata(maxAttempts = 3): Promise<void> {
    const ports = this.state.activePorts;
    const ctrl = this.controlClient;
    if (!ports || this.state.phase !== "connected") return;

    const checkFn =
      this.deps.checkExitIp ??
      ((httpPort: number) =>
        checkExitIpViaTorHttpTunnel({ httpProxyPort: httpPort }));

    let lastErr: Error | null = null;
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      if (this.state.phase !== "connected" || !this.state.activePorts) return;
      try {
        const ipRes = await checkFn(ports.http);
        if (this.state.phase !== "connected") return;

        let countryCode: string | null = null;
        if (ctrl) {
          try {
            countryCode = await ctrl.getCountryForIp(ipRes.ip);
          } catch {
            countryCode = null;
          }
        }

        const expectedCountry = this.deps.settingsStore.get().exitCountry;
        if (
          expectedCountry &&
          countryCode &&
          countryCode !== expectedCountry &&
          attempt < maxAttempts - 1
        ) {
          await new Promise((r) => setTimeout(r, 1500));
          continue;
        }

        let circuits = this.state.circuits;
        if (ctrl) {
          try {
            circuits = await ctrl.getCircuits();
          } catch {
            // Non-fatal
          }
        }

        this.lastIpCheckAt = Date.now();
        const firstRelays = circuits[0]?.relays;
        if (firstRelays && firstRelays.length > 0) {
          this.lastExitRelay = firstRelays[firstRelays.length - 1];
        }

        this.patchState({
          exitIp: ipRes.ip,
          isTorVerified: ipRes.isTor,
          exitCountryCode: countryCode,
          exitCountryName: getCountryName(countryCode),
          circuits,
        });
        this.pushLog(
          "info",
          "app",
          `Verified exit IP: ${ipRes.ip}${countryCode ? ` (${countryCode.toUpperCase()})` : ""}`,
        );
        return;
      } catch (err) {
        lastErr = err as Error;
        if (attempt < maxAttempts - 1) {
          await new Promise((r) => setTimeout(r, 1500));
        }
      }
    }

    if (lastErr) {
      this.pushLog(
        "warn",
        "app",
        `Could not verify exit IP yet: ${lastErr.message}`,
      );
    }
  }

  private configureAutoRotateTimer(minutes: number): void {
    if (this.autoRotateTimer) {
      clearInterval(this.autoRotateTimer);
      this.autoRotateTimer = null;
    }
    if (minutes > 0) {
      this.autoRotateTimer = setInterval(() => {
        if (this.state.phase === "connected") {
          void this.rotateIdentity();
        }
      }, minutes * 60_000);
      this.autoRotateTimer.unref?.();
    }
  }

  private configureStatsTimer(): void {
    if (this.statsTimer) {
      clearInterval(this.statsTimer);
      this.statsTimer = null;
    }
    this.statsTimer = setInterval(async () => {
      if (this.state.phase !== "connected" || !this.controlClient) return;
      try {
        const circuits = await this.controlClient.getCircuits();
        this.patchState({ circuits });

        const firstRelays = circuits[0]?.relays;
        const primaryExit =
          firstRelays && firstRelays.length > 0
            ? firstRelays[firstRelays.length - 1]
            : null;
        if (
          primaryExit &&
          this.lastExitRelay &&
          primaryExit !== this.lastExitRelay &&
          Date.now() - this.lastIpCheckAt >= 15_000
        ) {
          this.lastExitRelay = primaryExit;
          void this.populateExitMetadata(1);
        }
      } catch {
        // Ignore transient control errors
      }
    }, 8000);
    this.statsTimer.unref?.();
  }

  private startCooldownTicker(): void {
    if (this.cooldownTimer) {
      clearInterval(this.cooldownTimer);
      this.cooldownTimer = null;
    }
    this.patchState({ newNymCooldownSec: 10 });
    this.cooldownTimer = setInterval(() => {
      const elapsed = Date.now() - this.lastNewNymAt;
      const remaining = Math.max(0, Math.ceil((NEWNYM_COOLDOWN_MS - elapsed) / 1000));
      this.patchState({ newNymCooldownSec: remaining });
      if (remaining === 0 && this.cooldownTimer) {
        clearInterval(this.cooldownTimer);
        this.cooldownTimer = null;
      }
    }, 1000);
    this.cooldownTimer.unref?.();
  }

  private clearTimers(): void {
    if (this.autoRotateTimer) {
      clearInterval(this.autoRotateTimer);
      this.autoRotateTimer = null;
    }
    if (this.statsTimer) {
      clearInterval(this.statsTimer);
      this.statsTimer = null;
    }
    if (this.cooldownTimer) {
      clearInterval(this.cooldownTimer);
      this.cooldownTimer = null;
    }
  }
}
