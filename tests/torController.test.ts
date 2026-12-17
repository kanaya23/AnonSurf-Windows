import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  allocateTorPorts,
  parseBootstrapLine,
  TorController,
} from "../src/main/tor/torController";

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("TorController", () => {
  it("parses Tor bootstrap log lines accurately", () => {
    expect(
      parseBootstrapLine(
        "Dec 17 06:50:00.000 [notice] Bootstrapped 45% (loading_descriptors): Loading relay descriptors",
      ),
    ).toEqual({
      percent: 45,
      tag: "loading_descriptors",
      summary: "Loading relay descriptors",
    });

    expect(parseBootstrapLine("[notice] Opened Socks listener")).toBeNull();
  });

  it("skips busy ports when useAutoPorts is true and rejects when false", async () => {
    const occupied = net.createServer();
    await new Promise<void>((resolve) => occupied.listen(0, "127.0.0.1", resolve));
    const busyPort = (occupied.address() as net.AddressInfo).port;

    try {
      await expect(allocateTorPorts(busyPort, false)).rejects.toThrow(/already in use/i);
      const ports = await allocateTorPorts(busyPort, true);
      expect(ports.socks).toBeGreaterThanOrEqual(busyPort + 4);
    } finally {
      await new Promise<void>((resolve) => occupied.close(() => resolve()));
    }
  });

  it("bootstraps to 100%, drains stdout/stderr continuously, and stops cleanly", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "anonsurf-torctrl-"));
    tempDirs.push(dir);
    const fakeTorBin = path.join(dir, "fake-tor.exe");
    const mockScript = path.join(dir, "mock-tor.js");
    fs.writeFileSync(fakeTorBin, "placeholder", "utf8");
    fs.writeFileSync(
      mockScript,
      `
let torrc = "";
process.stdin.on("data", (c) => { torrc += c.toString("utf8"); });
process.stdin.on("end", () => {
  console.log("[notice] Bootstrapped 10% (conn_pt): Connecting");
  console.error("[warn] harmless stderr line");
  setTimeout(() => console.log("[notice] Bootstrapped 100% (done): Done"), 40);
});
setInterval(() => {}, 1000);
process.on("SIGTERM", () => process.exit(0));
`,
      "utf8",
    );

    const controller = new TorController(((
      _cmd: string,
      args: readonly string[],
      opts: Parameters<typeof spawn>[2],
    ) => spawn(process.execPath, [mockScript, ...args], opts)) as typeof spawn);

    const seenPercents: number[] = [];
    controller.on("bootstrap", (ev) => seenPercents.push(ev.percent));

    const ports = await controller.start({
      binaryPath: fakeTorBin,
      dataDirectory: path.join(dir, "state"),
      basePort: 31080,
      useAutoPorts: true,
      bootstrapTimeoutMs: 5000,
    });

    expect(ports.socks).toBeGreaterThanOrEqual(31080);
    expect(seenPercents).toEqual([10, 100]);
    expect(controller.isRunning()).toBe(true);

    await controller.stop();
    expect(controller.isRunning()).toBe(false);
  });

  it("supports cancelling mid-bootstrap cleanly", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "anonsurf-torabort-"));
    tempDirs.push(dir);
    const fakeTorBin = path.join(dir, "fake-tor.exe");
    const mockScript = path.join(dir, "mock-tor-hang.js");
    fs.writeFileSync(fakeTorBin, "placeholder", "utf8");
    fs.writeFileSync(
      mockScript,
      `
console.log("[notice] Bootstrapped 15% (conn_pt): Connecting");
setInterval(() => {}, 1000);
`,
      "utf8",
    );

    const controller = new TorController(((
      _cmd: string,
      args: readonly string[],
      opts: Parameters<typeof spawn>[2],
    ) => spawn(process.execPath, [mockScript, ...args], opts)) as typeof spawn);

    const startPromise = controller.start({
      binaryPath: fakeTorBin,
      dataDirectory: path.join(dir, "state"),
      basePort: 32080,
      useAutoPorts: true,
      bootstrapTimeoutMs: 10_000,
    });

    await new Promise<void>((resolve) => {
      controller.once("bootstrap", () => resolve());
    });

    await controller.stop();
    await expect(startPromise).rejects.toThrow(/cancelled/i);
  });
});
