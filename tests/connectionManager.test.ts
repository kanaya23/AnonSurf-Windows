import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { SettingsStore } from "../src/main/config/settingsStore";
import {
  ConnectionManager,
  TorControlLike,
  TorControllerLike,
} from "../src/main/core/connectionManager";
import { DryRunHelperClient } from "../src/main/helper/helperClient";
import { DryRunProxyAdapter } from "../src/main/proxy/proxyAdapter";
import { ProxyBackupStore } from "../src/main/proxy/windowsProxyManager";
import { ActivePorts } from "../src/shared/types";

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

class FakeController extends EventEmitter implements TorControllerLike {
  ports: ActivePorts | null = null;
  authCookiePath: string | null = null;
  running = false;
  shouldFail = false;

  get pid() {
    return this.running ? 9999 : null;
  }

  isRunning() {
    return this.running;
  }

  async start(): Promise<ActivePorts> {
    if (this.shouldFail) {
      throw new Error("Port block 10080-10083 is already in use.");
    }
    this.running = true;
    this.ports = { socks: 10080, control: 10081, dns: 10082, http: 10083 };
    this.emit("bootstrap", { percent: 50, tag: "loading", summary: "Loading" });
    this.emit("bootstrap", { percent: 100, tag: "done", summary: "Done" });
    return this.ports;
  }

  async stop(): Promise<void> {
    this.running = false;
    this.ports = null;
  }
}

class FakeControl extends EventEmitter implements TorControlLike {
  newNymCount = 0;
  exitCountryCalls: string[] = [];
  excludedExitsCalls: string[][] = [];
  closeCircuitsCount = 0;
  currentCountry = "de";

  async connect() {}
  async authenticate() {}
  async subscribeBandwidth() {}
  async newNym() {
    this.newNymCount += 1;
  }
  async shutdown() {}
  async getVersion() {
    return "0.4.9.18";
  }
  async getTrafficTotals() {
    return { bytesRead: 0, bytesWritten: 0 };
  }
  async getCountryForIp() {
    return this.currentCountry;
  }
  async getCircuits() {
    return [
      {
        id: "1",
        status: "BUILT",
        relays: ["G1", "M1", "E1"],
        exitFingerprint: "$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      },
    ];
  }
  async setExitCountry(countryCode: string) {
    this.exitCountryCalls.push(countryCode);
    this.currentCountry = countryCode || "de";
  }
  async setExcludedExits(fingerprints: string[]) {
    this.excludedExitsCalls.push(fingerprints);
  }
  async closeBuiltCircuits() {
    this.closeCircuitsCount += 1;
    return 1;
  }
  close() {}
}

describe("ConnectionManager", () => {
  it("handles connect, NEWNYM cooldown, settings update, and disconnect cleanly", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "anonsurf-cm-"));
    tempDirs.push(dir);
    const settingsStore = new SettingsStore(dir);
    const proxyAdapter = new DryRunProxyAdapter();
    const proxyBackupStore = new ProxyBackupStore(dir);
    const fakeCtrl = new FakeControl();

    const cm = new ConnectionManager({
      dataDir: dir,
      torPaths: {
        torBinaryPath: "tor.exe",
        lyrebirdPath: null,
        geoipPath: null,
        geoip6Path: null,
        ptConfigPath: null,
      },
      settingsStore,
      proxyAdapter,
      proxyBackupStore,
      dryRun: true,
      createController: () => new FakeController(),
      createControlClient: () => fakeCtrl,
      checkExitIp: async () => ({
        ip: fakeCtrl.newNymCount === 0 ? "185.220.101.42" : "199.249.230.105",
        isTor: true,
      }),
    });

    const [snap1, snap2] = await Promise.all([cm.connect(), cm.connect()]);
    expect(snap1.phase).toBe("connected");
    expect(snap2.phase).toBe("connected");

    // Allow async exit metadata population
    await new Promise((r) => setTimeout(r, 20));
    expect(cm.getSnapshot().exitIp).toBe("185.220.101.42");
    expect(cm.getSnapshot().exitCountryCode).toBe("de");

    await cm.rotateIdentity();
    expect(fakeCtrl.newNymCount).toBe(1);
    expect(cm.getSnapshot().exitIp).toBe("199.249.230.105");
    expect(cm.getSnapshot().newNymCooldownSec).toBeGreaterThan(0);

    // Second immediate rotation hits cooldown
    await cm.rotateIdentity();
    expect(fakeCtrl.newNymCount).toBe(1);

    // Live region switching while connected
    const switched = await cm.applyExitCountryLive("nl");
    expect(fakeCtrl.exitCountryCalls).toContain("nl");
    expect(fakeCtrl.closeCircuitsCount).toBe(1);
    expect(switched.exitCountryCode).toBe("nl");
    expect(cm.getSettings().exitCountry).toBe("nl");

    // Skip current exit -> excludes active fingerprint
    const skipped = await cm.skipCurrentExit();
    expect(fakeCtrl.excludedExitsCalls[0]).toEqual([
      "$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ]);
    expect(skipped.excludedExitsCount).toBe(1);

    const disc = await cm.disconnect();
    expect(disc.phase).toBe("disconnected");
    expect(proxyBackupStore.hasDirtyBackup()).toBe(false);

    await cm.dispose();
  });

  it("supports full_system mode and engages WFP kill switch if tor.exe exits unexpectedly", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "anonsurf-full-"));
    tempDirs.push(dir);
    const settingsStore = new SettingsStore(dir);
    settingsStore.update({ tunnelMode: "full_system", splitTunnelMode: "exclude", splitTunnelApps: ["discord.exe"] });
    const proxyAdapter = new DryRunProxyAdapter();
    const proxyBackupStore = new ProxyBackupStore(dir);
    const fakeController = new FakeController();
    const fakeCtrl = new FakeControl();
    const helper = new DryRunHelperClient();

    const cm = new ConnectionManager({
      dataDir: dir,
      torPaths: {
        torBinaryPath: "tor.exe",
        lyrebirdPath: null,
        geoipPath: null,
        geoip6Path: null,
        ptConfigPath: null,
      },
      settingsStore,
      proxyAdapter,
      proxyBackupStore,
      dryRun: true,
      createController: () => fakeController,
      createControlClient: () => fakeCtrl,
      createHelperClient: () => helper,
      checkExitIp: async () => ({ ip: "185.220.101.42", isTor: true }),
    });

    const snap = await cm.connect();
    expect(snap.phase).toBe("connected");
    expect(snap.activeMode).toBe("full_system");
    expect(snap.helperStatus).toBe("running");

    // Simulate tor.exe crashing unexpectedly while tunnel is active
    fakeController.emit("exit", { code: 1, signal: null });
    await new Promise((r) => setTimeout(r, 30));
    expect(cm.getSnapshot().killSwitchEngaged).toBe(true);
    expect(cm.getSnapshot().helperStatus).toBe("kill_switch");

    const unlocked = await cm.disconnect();
    expect(unlocked.killSwitchEngaged).toBe(false);
    expect(unlocked.helperStatus).toBe("idle");
    await cm.dispose();
  });

  it("transitions to error state with check_ports recovery when ports are busy", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "anonsurf-cmerr-"));
    tempDirs.push(dir);
    const settingsStore = new SettingsStore(dir);
    const proxyAdapter = new DryRunProxyAdapter();
    const proxyBackupStore = new ProxyBackupStore(dir);

    const failing = new FakeController();
    failing.shouldFail = true;

    const cm = new ConnectionManager({
      dataDir: dir,
      torPaths: {
        torBinaryPath: "tor.exe",
        lyrebirdPath: null,
        geoipPath: null,
        geoip6Path: null,
        ptConfigPath: null,
      },
      settingsStore,
      proxyAdapter,
      proxyBackupStore,
      dryRun: true,
      createController: () => failing,
    });

    const snap = await cm.connect();
    expect(snap.phase).toBe("error");
    expect(snap.error?.recoveryAction).toBe("check_ports");
    await cm.dispose();
  });
});
