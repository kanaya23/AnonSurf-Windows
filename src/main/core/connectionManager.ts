import { execFile } from "node:child_process";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import {
  ActivePorts,
  AppSettings,
  CircuitInfo,
  ConnectionErrorInfo,
  ConnectionSnapshot,
  DiagnosticLogEntry,
  getCountryName,
  LeakAuditReport,
  LeakCounters,
} from "../../shared/types";
import {
  HelperResourcePaths,
  resolveResourcesBaseDir,
  TorResourcePaths,
} from "../config/paths";
import { SettingsStore } from "../config/settingsStore";
import { HelperClient, WindowsNamedPipeHelperClient } from "../helper/helperClient";
import { checkExitIpViaTorHttpTunnel, ExitIpResult } from "../network/ipCheckService";
import {
  checkCaptivePortal,
  checkSystemClockSkew,
  runLeakSelfAudit,
  verifyBinaryManifest,
} from "../network/preflightChecks";
import { SystemProxyAdapter } from "../proxy/proxyAdapter";
import { ProxyBackupStore } from "../proxy/windowsProxyManager";
import { TorControlClient } from "../tor/torControlClient";
import { TorController, TorStartOptions } from "../tor/torController";

const execFileAsync = promisify(execFile);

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
  setExcludedExits(fingerprints: string[]): Promise<void>;
  closeBuiltCircuits(): Promise<number>;
  on(event: "bw", listener: (data: { bytesRead: number; bytesWritten: number }) => void): this;
  close(): void;
}

export interface TorControllerLike {
  ports: ActivePorts | null;
  pid: number | null;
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
  helperPaths?: HelperResourcePaths;
  isPackaged?: boolean;
  settingsStore: SettingsStore;
  proxyAdapter: SystemProxyAdapter;
  proxyBackupStore: ProxyBackupStore;
  dryRun: boolean;
  createController?: () => TorControllerLike;
  createControlClient?: (port: number) => TorControlLike;
  createHelperClient?: () => HelperClient;
  checkExitIp?: (httpPort: number) => Promise<ExitIpResult>;
  checkClockSkewFn?: () => Promise<{ skewSeconds: number | null; warning: string | null }>;
  checkCaptivePortalFn?: () => Promise<{ detected: boolean; detail: string | null }>;
  flushOsDnsFn?: () => Promise<void>;
}

const MAX_LOG_ENTRIES = 300;
const NEWNYM_COOLDOWN_MS = 10_000;
const EMPTY_COUNTERS: LeakCounters = {
  dnsIntercepted: 0,
  udpDropped: 0,
  ipv6Blocked: 0,
  tcpTorStreams: 0,
  tcpDirectStreams: 0,
};

export class ConnectionManager extends EventEmitter {
  private readonly deps: ConnectionManagerDeps;
  private controller: TorControllerLike | null = null;
  private controlClient: TorControlLike | null = null;
  private helperClient: HelperClient | null = null;
  private logs: DiagnosticLogEntry[] = [];
  private opLock: Promise<void> = Promise.resolve();
  private autoRotateTimer: NodeJS.Timeout | null = null;
  private statsTimer: NodeJS.Timeout | null = null;
  private cooldownTimer: NodeJS.Timeout | null = null;
  private lastNewNymAt = 0;
  private lastExitRelay: string | null = null;
  private lastIpCheckAt = 0;
  private cancelRequested = false;
  private excludedExits: string[] = [];
  private ephemeralDir: string | null = null;

  private state: ConnectionSnapshot;

  constructor(deps: ConnectionManagerDeps) {
    super();
    this.deps = deps;

    let torBinaryVerified = true;
    if (!deps.dryRun && deps.helperPaths) {
      const baseDir = resolveResourcesBaseDir(Boolean(deps.isPackaged));
      const check = verifyBinaryManifest(baseDir, deps.helperPaths.manifestPath);
      torBinaryVerified = check.verified;
    }

    const initialSettings = deps.settingsStore.get();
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
      activeMode: initialSettings.tunnelMode,
      killSwitchEngaged: false,
      clockSkewWarning: null,
      captivePortalDetected: false,
      torBinaryVerified,
      excludedExitsCount: 0,
      currentExitFingerprint: null,
      leakCounters: { ...EMPTY_COUNTERS },
      helperStatus: "idle",
    };
  }

  getSnapshot(): ConnectionSnapshot {
    return {
      ...this.state,
      activePorts: this.state.activePorts ? { ...this.state.activePorts } : null,
      circuits: this.state.circuits.map((c) => ({ ...c, relays: [...c.relays] })),
      error: this.state.error ? { ...this.state.error } : null,
      leakCounters: { ...this.state.leakCounters },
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

    if (
      (patch.allowLan !== undefined ||
        patch.allowTailscale !== undefined ||
        patch.splitTunnelMode !== undefined ||
        patch.splitTunnelApps !== undefined) &&
      this.state.phase === "connected" &&
      this.state.activeMode === "full_system" &&
      this.helperClient
    ) {
      void this.helperClient
        .updatePolicy({
          allowLan: updated.allowLan,
          allowTailscale: updated.allowTailscale,
          splitTunnel: {
            mode: updated.splitTunnelMode,
            apps: updated.splitTunnelApps,
          },
        })
        .catch((err) => {
          this.pushLog(
            "warn",
            "helper",
            `Failed to push live split-tunnel policy: ${(err as Error).message}`,
          );
        });
    }

    if (this.state.phase === "disconnected" && patch.tunnelMode !== undefined) {
      this.patchState({ activeMode: updated.tunnelMode });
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
          // Rate-limited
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
      const activeMode = settings.tunnelMode;

      const torDataDir = settings.ephemeralMode
        ? fs.mkdtempSync(path.join(os.tmpdir(), "anonsurf-ephemeral-"))
        : path.join(this.deps.dataDir, "tor-state");
      this.ephemeralDir = settings.ephemeralMode ? torDataDir : null;

      this.patchState({
        phase: "bootstrapping",
        activeMode,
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
        killSwitchEngaged: false,
        clockSkewWarning: null,
        captivePortalDetected: false,
        leakCounters: { ...EMPTY_COUNTERS },
        helperStatus: "idle",
      });

      // Non-blocking clock skew preflight check
      void this.runClockSkewPreflight();

      let uplinkProxy: { port: number; username: string; password: string } | null =
        null;

      if (activeMode === "full_system") {
        // Optional captive portal detection before engaging strict WFP
        if (!this.deps.dryRun) {
          const checkPortal =
            this.deps.checkCaptivePortalFn ?? (() => checkCaptivePortal());
          const portalRes = await checkPortal();
          if (portalRes.detected) {
            this.patchState({ captivePortalDetected: true });
            this.pushLog(
              "warn",
              "app",
              portalRes.detail ?? "Wi-Fi captive portal sign-in may be required.",
            );
          }
        }

        const helper = this.deps.createHelperClient
          ? this.deps.createHelperClient()
          : new WindowsNamedPipeHelperClient();
        this.helperClient = helper;

        try {
          this.patchState({ bootstrapSummary: "Starting privileged tunnel helper" });
          const helperBin = this.deps.helperPaths?.helperBinaryPath ?? "";
          await helper.ensureStarted(helperBin);
          const uplink = await helper.prepareUplink();
          uplinkProxy = {
            port: uplink.port,
            username: uplink.username,
            password: uplink.password,
          };
          this.patchState({ helperStatus: "running" });
          this.pushLog(
            "info",
            "helper",
            `Helper uplink relay listening on 127.0.0.1:${uplink.port} (ifIndex ${uplink.physicalIfIndex}).`,
          );
        } catch (err) {
          const message = (err as Error).message || "Failed to start privileged helper.";
          this.pushLog("error", "helper", message);
          this.helperClient = null;
          this.patchState({
            phase: "error",
            helperStatus: "error",
            error: {
              code: "HELPER_START_FAILED",
              message,
              recoveryAction: "retry",
            },
          });
          return this.getSnapshot();
        }
      }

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
            `Tor process stopped unexpectedly (code ${code ?? "null"}).`,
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
          excludedExitFingerprints: this.excludedExits,
          bridgeMode: settings.bridgeMode,
          bridgesEnabled: settings.bridgesEnabled,
          bridges: settings.bridges,
          lyrebirdPath: this.deps.torPaths.lyrebirdPath,
          ptConfigPath: this.deps.torPaths.ptConfigPath,
          uplinkProxy,
        });

        if (this.cancelRequested) {
          await controller.stop();
          this.controller = null;
          await this.helperClient?.shutdown();
          this.helperClient = null;
          this.patchState({
            phase: "disconnected",
            bootstrapPercent: 0,
            bootstrapSummary: "",
            activePorts: null,
            helperStatus: "idle",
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
          // Non-fatal
        }

        if (activeMode === "full_system" && this.helperClient) {
          const wintunDll = this.deps.helperPaths?.wintunDllPath ?? "";
          const helperState = await this.helperClient.startTunnel({
            torSocksPort: ports.socks,
            torDnsPort: ports.dns,
            torPid: controller.pid ?? 0,
            wintunDllPath: wintunDll,
            policy: {
              allowLan: settings.allowLan,
              allowTailscale: settings.allowTailscale,
              splitTunnel: {
                mode: settings.splitTunnelMode,
                apps: settings.splitTunnelApps,
              },
            },
          });
          this.patchState({
            leakCounters: helperState.leakCounters,
            killSwitchEngaged: helperState.killSwitchEngaged,
            helperStatus: "running",
          });
          this.pushLog(
            "info",
            "helper",
            `Full-System Wintun + WFP active (ifIndex ${helperState.physicalIfIndex}).`,
          );
        } else {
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
        }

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

        await this.cleanupActiveSession();

        if (this.cancelRequested) {
          this.patchState({
            phase: "disconnected",
            bootstrapPercent: 0,
            bootstrapSummary: "",
            activePorts: null,
            error: null,
            helperStatus: "idle",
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
            helperStatus: "idle",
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
        killSwitchEngaged: false,
        helperStatus: "idle",
        leakCounters: { ...EMPTY_COUNTERS },
      });
      return this.getSnapshot();
    });
  }

  disconnect(): Promise<ConnectionSnapshot> {
    return this.enqueueOp(async () => {
      if (this.state.phase === "disconnected" && !this.helperClient) {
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
        killSwitchEngaged: false,
        captivePortalDetected: false,
        currentExitFingerprint: null,
        helperStatus: "idle",
        leakCounters: { ...EMPTY_COUNTERS },
      });
      this.pushLog("info", "app", "Disconnected from Tor and restored network.");
      return this.getSnapshot();
    });
  }

  async panicDisconnect(): Promise<ConnectionSnapshot> {
    this.excludedExits = [];
    this.patchState({ excludedExitsCount: 0 });
    const snap = await this.disconnect();
    await this.flushOsDnsCache();
    this.pushLog("warn", "app", "Executed Panic Disconnect and flushed OS DNS cache.");
    return snap;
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

  skipCurrentExit(): Promise<ConnectionSnapshot> {
    return this.enqueueOp(async () => {
      if (this.state.phase !== "connected" || !this.controlClient) {
        return this.getSnapshot();
      }

      const fp =
        this.state.currentExitFingerprint ??
        this.state.circuits[0]?.exitFingerprint ??
        null;

      if (!fp) {
        this.pushLog("warn", "control", "No active exit fingerprint to exclude yet.");
        return this.getSnapshot();
      }

      if (!this.excludedExits.includes(fp)) {
        this.excludedExits.push(fp);
        if (this.excludedExits.length > 32) {
          this.excludedExits.shift();
        }
      }

      this.patchState({
        phase: "rotating",
        exitIp: null,
        exitCountryCode: null,
        exitCountryName: null,
        isTorVerified: false,
        excludedExitsCount: this.excludedExits.length,
      });

      try {
        await this.controlClient.setExcludedExits(this.excludedExits);
        await this.controlClient.closeBuiltCircuits();
        try {
          await this.controlClient.newNym();
          this.lastNewNymAt = Date.now();
          this.startCooldownTicker();
        } catch {
          // Rate-limited
        }
        this.lastExitRelay = null;
        this.pushLog(
          "info",
          "control",
          `Excluded exit relay (${fp.slice(0, 9)}...) and switched circuit.`,
        );
        this.patchState({ phase: "connected" });
        await this.populateExitMetadata(3);
      } catch (err) {
        this.pushLog(
          "error",
          "control",
          `Failed to skip current exit: ${(err as Error).message}`,
        );
        this.patchState({ phase: "connected" });
      }
      return this.getSnapshot();
    });
  }

  async pauseCaptivePortal(): Promise<ConnectionSnapshot> {
    if (this.helperClient && this.state.activeMode === "full_system") {
      await this.helperClient.pauseForCaptivePortal();
      this.patchState({ captivePortalDetected: true });
      this.pushLog("info", "helper", "Paused WFP blocks for captive portal sign-in.");
    }
    return this.getSnapshot();
  }

  async resumeCaptivePortal(): Promise<ConnectionSnapshot> {
    if (this.helperClient && this.state.activeMode === "full_system") {
      await this.helperClient.resumeFromCaptivePortal();
      this.patchState({ captivePortalDetected: false });
      this.pushLog("info", "helper", "Resumed WFP leak protection after captive portal.");
    }
    return this.getSnapshot();
  }

  async onSystemResume(): Promise<void> {
    if (this.state.phase !== "connected") return;
    this.pushLog("info", "app", "System resumed from sleep; checking tunnel health.");
    if (this.helperClient && this.state.activeMode === "full_system") {
      try {
        await this.helperClient.updatePhysicalInterface();
      } catch (err) {
        this.pushLog(
          "warn",
          "helper",
          `Could not refresh physical interface after resume: ${(err as Error).message}`,
        );
      }
    }
    if (this.controlClient) {
      try {
        await this.controlClient.closeBuiltCircuits();
        await this.populateExitMetadata(2);
      } catch {
        // Ignore transient wake-up delay
      }
    }
  }

  async runLeakAudit(): Promise<LeakAuditReport> {
    const checkFn =
      this.deps.checkExitIp ??
      ((httpPort: number) =>
        checkExitIpViaTorHttpTunnel({ httpProxyPort: httpPort }));

    return runLeakSelfAudit({
      activeMode: this.state.activeMode,
      httpPort: this.state.activePorts?.http ?? null,
      dnsPort: this.state.activePorts?.dns ?? null,
      torBinaryVerified: this.state.torBinaryVerified,
      killSwitchEngaged: this.state.killSwitchEngaged,
      helperActive:
        this.state.activeMode === "full_system" &&
        (this.state.helperStatus === "running" ||
          this.state.helperStatus === "kill_switch"),
      dryRun: this.deps.dryRun,
      checkExitIpFn: checkFn,
    });
  }

  async refreshExitIp(): Promise<ConnectionSnapshot> {
    if (this.state.phase !== "connected") {
      return this.getSnapshot();
    }
    await this.populateExitMetadata(2);
    return this.getSnapshot();
  }

  emergencyResetProxy(): Promise<ConnectionSnapshot> {
    return this.enqueueOp(async () => {
      await this.cleanupActiveSession();
      await this.deps.proxyAdapter.emergencyReset();
      await this.flushOsDnsCache();
      this.pushLog(
        "warn",
        "proxy",
        "Executed emergency proxy & network reset to direct connection.",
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
        killSwitchEngaged: false,
        helperStatus: "idle",
        leakCounters: { ...EMPTY_COUNTERS },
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

  private async runClockSkewPreflight(): Promise<void> {
    if (this.deps.dryRun) return;
    try {
      const fn = this.deps.checkClockSkewFn ?? (() => checkSystemClockSkew());
      const res = await fn();
      if (res.warning) {
        this.patchState({ clockSkewWarning: res.warning });
        this.pushLog("warn", "app", res.warning);
      }
    } catch {
      // Non-fatal
    }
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

      if (this.state.activeMode === "full_system" && this.helperClient) {
        // Keep WFP Kill Switch engaged until user clicks Disconnect or Connect!
        this.patchState({
          phase: "error",
          bootstrapPercent: 0,
          bootstrapSummary: "",
          activePorts: null,
          exitIp: null,
          exitCountryCode: null,
          exitCountryName: null,
          isTorVerified: false,
          killSwitchEngaged: true,
          helperStatus: "kill_switch",
          error: {
            code: "TOR_KILL_SWITCH_ENGAGED",
            message:
              "Tor stopped unexpectedly. WFP Kill Switch is blocking outbound leaks until you reconnect or disconnect.",
            recoveryAction: "retry",
          },
        });
        return;
      }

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
    if (this.helperClient) {
      try {
        await this.helperClient.stopTunnel();
        await this.helperClient.shutdown();
      } catch (err) {
        this.pushLog(
          "warn",
          "helper",
          `Helper shutdown error: ${(err as Error).message}`,
        );
      }
      this.helperClient = null;
    }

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

    if (this.ephemeralDir) {
      try {
        fs.rmSync(this.ephemeralDir, { recursive: true, force: true });
      } catch {
        // Best-effort cleanup
      }
      this.ephemeralDir = null;
      await this.flushOsDnsCache();
    }
  }

  private async flushOsDnsCache(): Promise<void> {
    if (this.deps.dryRun) return;
    if (this.deps.flushOsDnsFn) {
      await this.deps.flushOsDnsFn();
      return;
    }
    if (process.platform === "win32") {
      try {
        await execFileAsync("ipconfig.exe", ["/flushdns"], {
          windowsHide: true,
          timeout: 4000,
        });
      } catch {
        // Non-fatal
      }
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
        const currentExitFingerprint = circuits[0]?.exitFingerprint ?? null;

        this.patchState({
          exitIp: ipRes.ip,
          isTorVerified: ipRes.isTor,
          exitCountryCode: countryCode,
          exitCountryName: getCountryName(countryCode),
          circuits,
          currentExitFingerprint,
        });
        this.pushLog(
          "info",
          "app",
          `Verified exit node (${countryCode ? countryCode.toUpperCase() : "unknown"}).`,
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
      if (this.state.phase !== "connected") return;

      if (this.helperClient && this.state.activeMode === "full_system") {
        try {
          const hs = await this.helperClient.getStatus();
          this.patchState({
            leakCounters: hs.leakCounters,
            killSwitchEngaged: hs.killSwitchEngaged,
            helperStatus: hs.killSwitchEngaged
              ? "kill_switch"
              : hs.tunnelActive
                ? "running"
                : "idle",
          });
        } catch {
          // Non-fatal
        }
      }

      if (!this.controlClient) return;
      try {
        const circuits = await this.controlClient.getCircuits();
        this.patchState({
          circuits,
          currentExitFingerprint: circuits[0]?.exitFingerprint ?? this.state.currentExitFingerprint,
        });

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
    }, 5000);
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
