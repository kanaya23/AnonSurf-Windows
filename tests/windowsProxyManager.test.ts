import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { ProxySnapshot } from "../src/main/proxy/proxyAdapter";
import {
  ProxyBackupStore,
  WindowsWinInetAdapter,
} from "../src/main/proxy/windowsProxyManager";

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("WindowsWinInetAdapter & ProxyBackupStore", () => {
  it("passes registry values strictly through env vars and restores prior snapshot on disconnect", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "anonsurf-proxy-"));
    tempDirs.push(dir);

    const registryState: ProxySnapshot = {
      proxyEnable: 1,
      proxyServer: "corp-proxy.internal:8080",
      proxyOverride: "<local>;*.corp.internal",
      autoConfigUrl: "http://pac.corp.internal/proxy.pac",
    };
    const recordedEnvs: Array<Record<string, string>> = [];

    const adapter = new WindowsWinInetAdapter(async (script, env) => {
      if (script.includes("ConvertTo-Json")) {
        return JSON.stringify(registryState);
      }
      recordedEnvs.push(env);
      registryState.proxyEnable = Number(env.ANONSURF_PROXY_ENABLE);
      if (env.ANONSURF_CLEAR_SERVER === "1") registryState.proxyServer = null;
      else if (env.ANONSURF_HAS_SERVER === "1") registryState.proxyServer = env.ANONSURF_PROXY_SERVER;

      if (env.ANONSURF_CLEAR_OVERRIDE === "1") registryState.proxyOverride = null;
      else if (env.ANONSURF_HAS_OVERRIDE === "1") registryState.proxyOverride = env.ANONSURF_PROXY_OVERRIDE;

      if (env.ANONSURF_CLEAR_AUTOCONFIG === "1") registryState.autoConfigUrl = null;
      else if (env.ANONSURF_HAS_AUTOCONFIG === "1") registryState.autoConfigUrl = env.ANONSURF_AUTO_CONFIG_URL;
      return "";
    });

    const backupStore = new ProxyBackupStore(dir);
    await backupStore.captureAndApply(
      adapter,
      { socks: 10080, control: 10081, dns: 10082, http: 10083 },
      "<local>;localhost;127.*",
    );

    expect(backupStore.hasDirtyBackup()).toBe(true);
    expect(registryState.proxyEnable).toBe(1);
    expect(registryState.proxyServer).toBe(
      "http=127.0.0.1:10083;https=127.0.0.1:10083;socks=127.0.0.1:10080",
    );
    expect(registryState.autoConfigUrl).toBeNull();
    expect(recordedEnvs[0].ANONSURF_PROXY_OVERRIDE).toBe("<local>;localhost;127.*");

    await backupStore.restoreAndClear(adapter);
    expect(backupStore.hasDirtyBackup()).toBe(false);
    expect(registryState).toEqual({
      proxyEnable: 1,
      proxyServer: "corp-proxy.internal:8080",
      proxyOverride: "<local>;*.corp.internal",
      autoConfigUrl: "http://pac.corp.internal/proxy.pac",
    });
  });

  it("recovers dirty proxy backup left behind after a simulated crash", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "anonsurf-crash-"));
    tempDirs.push(dir);

    const prior: ProxySnapshot = {
      proxyEnable: 0,
      proxyServer: null,
      proxyOverride: null,
      autoConfigUrl: null,
    };
    fs.writeFileSync(path.join(dir, "proxy-backup.json"), JSON.stringify(prior), "utf8");

    let current: ProxySnapshot = {
      proxyEnable: 1,
      proxyServer: "http=127.0.0.1:10083",
      proxyOverride: "<local>",
      autoConfigUrl: null,
    };

    const mockAdapter = {
      async snapshotCurrent() {
        return { ...current };
      },
      async applyTorProxy() {},
      async restoreSnapshot(snap: ProxySnapshot) {
        current = { ...snap };
      },
      async emergencyReset() {
        current = { proxyEnable: 0, proxyServer: null, proxyOverride: null, autoConfigUrl: null };
      },
    };

    const store = new ProxyBackupStore(dir);
    expect(store.hasDirtyBackup()).toBe(true);
    const recovered = await store.recoverIfDirty(mockAdapter);
    expect(recovered).toBe(true);
    expect(store.hasDirtyBackup()).toBe(false);
    expect(current).toEqual(prior);
  });
});
