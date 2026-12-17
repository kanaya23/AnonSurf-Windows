import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import {
  resolveHelperPaths,
  resolveResourcesBaseDir,
  resolveTorPaths,
} from "../src/main/config/paths";
import { checkExitIpViaTorHttpTunnel } from "../src/main/network/ipCheckService";
import {
  checkCaptivePortal,
  checkSystemClockSkew,
  isOnionVirtualIp,
  queryOnionDns,
  verifyBinaryManifest,
} from "../src/main/network/preflightChecks";
import { buildTorrc } from "../src/main/tor/torConfig";
import { TorControlClient } from "../src/main/tor/torControlClient";
import { TorController } from "../src/main/tor/torController";

function fetchIpifyOverTunnel(httpPort: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const raw = net.createConnection({ host: "127.0.0.1", port: httpPort });
    const timer = setTimeout(() => {
      raw.destroy();
      reject(new Error("ipify request timed out"));
    }, 15_000);

    raw.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });

    raw.once("connect", () => {
      raw.write(
        "CONNECT api.ipify.org:443 HTTP/1.1\r\nHost: api.ipify.org:443\r\nConnection: close\r\n\r\n",
      );
      let buf = "";
      const onData = (c: Buffer) => {
        buf += c.toString("latin1");
        if (!buf.includes("\r\n\r\n")) return;
        raw.off("data", onData);
        const status = buf.slice(0, buf.indexOf("\r\n"));
        if (!/^HTTP\/1\.[01] 200\b/.test(status)) {
          clearTimeout(timer);
          raw.destroy();
          reject(new Error(`CONNECT failed: ${status}`));
          return;
        }
        const tlsSock = tls.connect({ socket: raw, servername: "api.ipify.org" });
        let body = "";
        tlsSock.on("data", (d) => {
          body += d.toString("utf8");
        });
        tlsSock.once("error", (err) => {
          clearTimeout(timer);
          reject(err);
        });
        tlsSock.once("end", () => {
          clearTimeout(timer);
          try {
            const idx = body.indexOf("\r\n\r\n");
            const payload = JSON.parse(body.slice(idx + 4).trim()) as { ip: string };
            resolve(payload.ip);
          } catch (err) {
            reject(err);
          }
        });
        tlsSock.once("secureConnect", () => {
          tlsSock.write(
            "GET /?format=json HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n",
          );
        });
      };
      raw.on("data", onData);
    });
  });
}

async function waitForVerifiedExit(
  httpPort: number,
  ctrl: TorControlClient,
  expectedCountry: string | null,
  maxAttempts = 6,
): Promise<{ ip: string; isTor: boolean; country: string | null }> {
  let lastErr: Error | null = null;
  for (let i = 0; i < maxAttempts; i++) {
    try {
      const res = await checkExitIpViaTorHttpTunnel({
        httpProxyPort: httpPort,
        timeoutMs: 15_000,
      });
      const country = await ctrl.getCountryForIp(res.ip);
      if (!expectedCountry || country === expectedCountry) {
        return { ip: res.ip, isTor: res.isTor, country };
      }
    } catch (err) {
      lastErr = err as Error;
    }
    await new Promise((r) => setTimeout(r, 2000));
  }
  throw lastErr ?? new Error(`Failed to reach exit country ${expectedCountry}`);
}

async function main() {
  const torPaths = resolveTorPaths(false);
  const helperPaths = resolveHelperPaths(false);
  const tmpDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "anonsurf-live-tor-"));
  let controller: TorController | null = null;
  let ctrl: TorControlClient | null = null;
  let helperProc: ReturnType<typeof spawn> | null = null;

  try {
    console.log("=== TEST A: Live Automatic Bootstrap & Exit Consistency ===");
    controller = new TorController();
    const stateA = path.join(tmpDataDir, "state-a");
    const ports = await controller.start({
      binaryPath: torPaths.torBinaryPath,
      dataDirectory: stateA,
      basePort: 19080,
      useAutoPorts: true,
      geoipPath: torPaths.geoipPath,
      geoip6Path: torPaths.geoip6Path,
      bootstrapTimeoutMs: 60_000,
    });

    ctrl = new TorControlClient(ports.control);
    await ctrl.connect();
    await ctrl.authenticate(controller.authCookiePath!);
    const ver = await ctrl.getVersion();
    console.log(`Bootstrapped Tor ${ver} on ports ${JSON.stringify(ports)}`);

    const torCheck = await waitForVerifiedExit(ports.http, ctrl, null);
    if (!torCheck.isTor) throw new Error("check.torproject.org returned IsTor=false");
    const ipifyIp = await fetchIpifyOverTunnel(ports.http);
    console.log(
      `Test A: check.torproject.org=${torCheck.ip} (${torCheck.country}), api.ipify.org=${ipifyIp}`,
    );

    console.log("\n=== TEST B: Live Manual Region Select (Hot-Switch) ===");
    for (const target of ["de", "nl", "us"]) {
      await ctrl.setExitCountry(target);
      await ctrl.closeBuiltCircuits();
      try {
        await ctrl.newNym();
      } catch {
        // Rate limit
      }
      const res = await waitForVerifiedExit(ports.http, ctrl, target);
      if (!res.isTor || res.country !== target) {
        throw new Error(`Expected ${target}, got ${res.country} (${res.ip})`);
      }
      console.log(`Hot-switch -> ${target.toUpperCase()}: IP=${res.ip}, country=${res.country}`);
      if (target === "de") {
        const ipifyDe = await fetchIpifyOverTunnel(ports.http);
        const ccDe = await ctrl.getCountryForIp(ipifyDe);
        console.log(`  Multi-site lock (DE): api.ipify.org=${ipifyDe} (${ccDe})`);
        if (ccDe !== "de") throw new Error(`Multi-site lock failed: ${ccDe}`);
      }
    }

    await ctrl.setExitCountry("");
    await ctrl.closeBuiltCircuits();
    const autoRes = await waitForVerifiedExit(ports.http, ctrl, null);
    console.log(`Hot-switch -> AUTO: IP=${autoRes.ip}, country=${autoRes.country}`);

    console.log("\n=== TEST C: Live ExcludeExitNodes (Skip Exit) ===");
    const circuitsBefore = await ctrl.getCircuits();
    const fpBefore = circuitsBefore[0]?.exitFingerprint;
    if (!fpBefore) throw new Error("Expected active exit fingerprint");
    await ctrl.setExcludedExits([fpBefore]);
    await ctrl.closeBuiltCircuits();
    const afterSkip = await waitForVerifiedExit(ports.http, ctrl, null);
    const circuitsAfter = await ctrl.getCircuits();
    const fpAfter = circuitsAfter[0]?.exitFingerprint;
    console.log(
      `Skip Exit: before=${fpBefore} -> after=${fpAfter} (${afterSkip.ip}, isTor=${afterSkip.isTor})`,
    );
    if (!afterSkip.isTor || fpAfter === fpBefore) {
      throw new Error("ExcludeExitNodes did not rotate away from excluded fingerprint");
    }

    console.log("\n=== TEST D: Live .onion DNS Mapping (AutomapHostsOnResolve) ===");
    const onionMapped = await queryOnionDns(ports.dns);
    console.log(`Mapped DuckDuckGo .onion -> ${onionMapped}`);
    if (!isOnionVirtualIp(onionMapped)) {
      throw new Error(`Expected 10.192.0.0/10 address, got ${onionMapped}`);
    }

    await controller.stop(ctrl);
    ctrl.close();
    ctrl = null;
    controller = null;

    console.log("\n=== TEST E: Live Fresh Connect with Manual Region CH ===");
    controller = new TorController();
    const stateE = path.join(tmpDataDir, "state-e");
    const portsE = await controller.start({
      binaryPath: torPaths.torBinaryPath,
      dataDirectory: stateE,
      basePort: 19180,
      useAutoPorts: true,
      geoipPath: torPaths.geoipPath,
      geoip6Path: torPaths.geoip6Path,
      exitCountry: "ch",
      bootstrapTimeoutMs: 60_000,
    });
    ctrl = new TorControlClient(portsE.control);
    await ctrl.connect();
    await ctrl.authenticate(controller.authCookiePath!);
    const chRes = await waitForVerifiedExit(portsE.http, ctrl, "ch");
    console.log(`Fresh connect CH: IP=${chRes.ip}, country=${chRes.country}`);
    await controller.stop(ctrl);
    ctrl.close();
    ctrl = null;
    controller = null;

    console.log("\n=== TEST F: Live Rust Helper IP_UNICAST_IF Uplink + Real tor.exe ===");
    const uUser = "upuser";
    const uPass = crypto.randomBytes(8).toString("hex");
    helperProc = spawn(
      helperPaths.helperBinaryPath,
      ["--mode", "uplink-only", "--port", "0", "--user", uUser, "--pass", uPass],
      { stdio: ["ignore", "pipe", "pipe"], windowsHide: true },
    );

    const uplinkInfo = await new Promise<{ port: number; physIf: number }>(
      (resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("Helper uplink start timeout")), 5000);
        helperProc!.stdout?.once("data", (d) => {
          clearTimeout(timer);
          resolve(JSON.parse(d.toString("utf8").trim()));
        });
        helperProc!.once("exit", (code) => {
          clearTimeout(timer);
          reject(new Error(`Helper exited prematurely (${code})`));
        });
      },
    );
    console.log(`Rust uplink relay active: ${JSON.stringify(uplinkInfo)}`);

    controller = new TorController();
    const stateF = path.join(tmpDataDir, "state-f");
    const portsF = await controller.start({
      binaryPath: torPaths.torBinaryPath,
      dataDirectory: stateF,
      basePort: 19280,
      useAutoPorts: true,
      geoipPath: torPaths.geoipPath,
      geoip6Path: torPaths.geoip6Path,
      uplinkProxy: { port: uplinkInfo.port, username: uUser, password: uPass },
      bootstrapTimeoutMs: 60_000,
    });
    ctrl = new TorControlClient(portsF.control);
    await ctrl.connect();
    await ctrl.authenticate(controller.authCookiePath!);
    const uplinkExit = await waitForVerifiedExit(portsF.http, ctrl, null);
    console.log(
      `Tor via Rust IP_UNICAST_IF uplink: IP=${uplinkExit.ip} (${uplinkExit.country}), isTor=${uplinkExit.isTor}`,
    );
    if (!uplinkExit.isTor) {
      throw new Error("Tor via Rust uplink failed IsTor verification");
    }

    console.log("\n=== TEST G: Live Bridge Pluggable Transport Launch & Preflight Checks ===");
    for (const mode of ["snowflake", "obfs4_builtin"] as const) {
      const stateV = path.join(tmpDataDir, `verify-${mode}`);
      fs.mkdirSync(stateV, { recursive: true });
      const torrc = buildTorrc({
        ports: { socks: 19380, control: 19381, dns: 19382, http: 19383 },
        dataDirectory: stateV,
        bridgeMode: mode,
        lyrebirdPath: torPaths.lyrebirdPath,
        ptConfigPath: torPaths.ptConfigPath,
      });
      const res = spawnSync(torPaths.torBinaryPath, ["--verify-config", "-f", "-"], {
        input: torrc,
        encoding: "utf8",
      });
      if (res.status !== 0) {
        throw new Error(`${mode} torrc failed verify-config: ${res.stderr || res.stdout}`);
      }
      console.log(`tor.exe --verify-config (${mode}): VALID`);

      // Also verify tor.exe actually launches lyrebird.exe (conn_done_pt) rather than CreateProcessA failure
      await new Promise<void>((resolve, reject) => {
        const ptProc = spawn(torPaths.torBinaryPath, ["-f", "-"], {
          stdio: ["pipe", "pipe", "pipe"],
          windowsHide: true,
        });
        let settled = false;
        let out = "";
        const timer = setTimeout(() => {
          if (!settled) {
            settled = true;
            ptProc.kill("SIGKILL");
            reject(new Error(`${mode} pluggable transport did not reach conn_done_pt within 12s:\n${out}`));
          }
        }, 12_000);
        const onData = (chunk: Buffer) => {
          out += chunk.toString("utf8");
          if (out.includes("Managed proxy") && out.includes("failed at launch")) {
            if (!settled) {
              settled = true;
              clearTimeout(timer);
              ptProc.kill("SIGKILL");
              reject(new Error(`${mode} pluggable transport failed at launch:\n${out}`));
            }
          } else if (out.includes("conn_done_pt") || out.includes("Bootstrapped 100%")) {
            if (!settled) {
              settled = true;
              clearTimeout(timer);
              ptProc.kill("SIGKILL");
              console.log(`tor.exe + lyrebird.exe (${mode}): PT CONNECTED`);
              resolve();
            }
          }
        };
        ptProc.stdout?.on("data", onData);
        ptProc.stderr?.on("data", onData);
        ptProc.once("exit", (code) => {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            reject(new Error(`${mode} tor exited (${code}) before PT connected:\n${out}`));
          }
        });
        ptProc.stdin?.write(torrc);
        ptProc.stdin?.end();
      });
    }

    const manifestRes = verifyBinaryManifest(
      resolveResourcesBaseDir(false),
      helperPaths.manifestPath,
    );
    console.log(`Manifest SHA-256 verified: ${manifestRes.verified}`);
    if (!manifestRes.verified) {
      throw new Error(`Manifest check failed: ${manifestRes.details.join("; ")}`);
    }

    const clockRes = await checkSystemClockSkew();
    const portalRes = await checkCaptivePortal();
    console.log(
      `Preflight: clockSkewSec=${clockRes.skewSeconds}, captivePortal=${portalRes.detected}`,
    );

    console.log("\nALL LIVE TOR & HELPER TESTS PASSED!");
  } finally {
    if (controller) {
      await controller.stop(ctrl);
    }
    ctrl?.close();
    if (helperProc && !helperProc.killed) {
      helperProc.kill();
    }
    fs.rmSync(tmpDataDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error("Live Tor test failed:", err);
  process.exit(1);
});
