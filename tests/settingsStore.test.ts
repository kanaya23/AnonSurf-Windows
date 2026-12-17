import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { resolveDataDir } from "../src/main/config/paths";
import { SettingsStore } from "../src/main/config/settingsStore";
import { DEFAULT_SETTINGS } from "../src/shared/validation";

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("SettingsStore & Portable Path Resolution", () => {
  it("prefers ANONSURF_DATA_DIR, then writable PORTABLE_EXECUTABLE_DIR, then fallback", () => {
    const explicit = fs.mkdtempSync(path.join(os.tmpdir(), "anonsurf-explicit-"));
    const portable = fs.mkdtempSync(path.join(os.tmpdir(), "anonsurf-portable-"));
    tempDirs.push(explicit, portable);

    expect(
      resolveDataDir(() => "/fallback", {
        ANONSURF_DATA_DIR: explicit,
        PORTABLE_EXECUTABLE_DIR: portable,
      }),
    ).toBe(path.resolve(explicit));

    expect(
      resolveDataDir(() => "/fallback", {
        PORTABLE_EXECUTABLE_DIR: portable,
      }),
    ).toBe(path.join(portable, "anonsurf-data"));
  });

  it("recovers defaults on corrupt JSON and persists validated updates atomically", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "anonsurf-set-"));
    tempDirs.push(dir);
    fs.writeFileSync(path.join(dir, "settings.json"), "{corrupt-json", "utf8");

    const store = new SettingsStore(dir);
    expect(store.get()).toEqual(DEFAULT_SETTINGS);

    const updated = store.update({
      theme: "dark",
      colorSeed: "indigo",
      exitCountry: "JP",
      autoRotateMinutes: 10,
      basePort: 12000,
      tunnelMode: "full_system",
      splitTunnelMode: "exclude",
      splitTunnelApps: ["C:\\Apps\\Discord.exe", "curl.exe"],
      bridgeMode: "snowflake",
      ephemeralMode: true,
    });

    expect(updated.theme).toBe("dark");
    expect(updated.colorSeed).toBe("indigo");
    expect(updated.exitCountry).toBe("jp");
    expect(updated.autoRotateMinutes).toBe(10);
    expect(updated.basePort).toBe(12000);
    expect(updated.tunnelMode).toBe("full_system");
    expect(updated.splitTunnelApps).toEqual(["discord.exe", "curl.exe"]);
    expect(updated.bridgeMode).toBe("snowflake");
    expect(updated.ephemeralMode).toBe(true);

    const reloaded = new SettingsStore(dir);
    expect(reloaded.get()).toEqual(updated);

    expect(() => store.update({ basePort: 80 })).toThrow();
    expect(() => store.update({ splitTunnelApps: ["bad;app"] })).toThrow();
  });
});
