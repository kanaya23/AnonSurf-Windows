import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { resolveTorPaths } from "../src/main/config/paths";
import { checkExitIpViaTorHttpTunnel } from "../src/main/network/ipCheckService";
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
      console.log(
        `  attempt ${i + 1}: got ${res.ip} (${country}), waiting for ${expectedCountry}...`,
      );
    } catch (err) {
      lastErr = err as Error;
      console.log(`  attempt ${i + 1}: transient error (${lastErr.message}), retrying...`);
    }
    await new Promise((r) => setTimeout(r, 2000));
  }
  throw lastErr ?? new Error(`Failed to reach exit country ${expectedCountry}`);
}

async function main() {
  const torPaths = resolveTorPaths(false);
  const tmpDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "anonsurf-live-tor-"));
  let controller: TorController | null = null;
  let ctrl: TorControlClient | null = null;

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
      `Test A result: check.torproject.org=${torCheck.ip} (${torCheck.country}), api.ipify.org=${ipifyIp}, match=${torCheck.ip === ipifyIp}`,
    );

    console.log("\n=== TEST B: Live Manual Region Select (Hot-Switch) ===");
    for (const target of ["de", "nl", "us"]) {
      await ctrl.setExitCountry(target);
      await ctrl.closeBuiltCircuits();
      try {
        await ctrl.newNym();
      } catch {
        // Ignore rate-limit
      }
      const res = await waitForVerifiedExit(ports.http, ctrl, target);
      if (!res.isTor || res.country !== target) {
        throw new Error(`Expected ${target}, got ${res.country} (${res.ip})`);
      }
      console.log(`Hot-switch -> ${target.toUpperCase()}: IP=${res.ip}, country=${res.country}, isTor=${res.isTor}`);
      if (target === "de") {
        const ipifyIp = await fetchIpifyOverTunnel(ports.http);
        const ipifyCountry = await ctrl.getCountryForIp(ipifyIp);
        console.log(`  Multi-site lock check (DE): api.ipify.org=${ipifyIp} (${ipifyCountry})`);
        if (ipifyCountry !== "de") {
          throw new Error(`Multi-site country lock failed: api.ipify.org returned ${ipifyCountry} instead of de`);
        }
      }
    }

    await ctrl.setExitCountry("");
    await ctrl.closeBuiltCircuits();
    const autoRes = await waitForVerifiedExit(ports.http, ctrl, null);
    console.log(`Hot-switch -> AUTO: IP=${autoRes.ip}, country=${autoRes.country}, isTor=${autoRes.isTor}`);

    await controller.stop(ctrl);
    ctrl.close();
    ctrl = null;
    controller = null;

    console.log("\n=== TEST C: Live Fresh Connect with Manual Region CH ===");
    controller = new TorController();
    const stateC = path.join(tmpDataDir, "state-c");
    const portsC = await controller.start({
      binaryPath: torPaths.torBinaryPath,
      dataDirectory: stateC,
      basePort: 19180,
      useAutoPorts: true,
      geoipPath: torPaths.geoipPath,
      geoip6Path: torPaths.geoip6Path,
      exitCountry: "ch",
      bootstrapTimeoutMs: 60_000,
    });
    ctrl = new TorControlClient(portsC.control);
    await ctrl.connect();
    await ctrl.authenticate(controller.authCookiePath!);
    const chRes = await waitForVerifiedExit(portsC.http, ctrl, "ch");
    if (!chRes.isTor || chRes.country !== "ch") {
      throw new Error(`Expected ch, got ${chRes.country} (${chRes.ip})`);
    }
    console.log(`Fresh connect CH: IP=${chRes.ip}, country=${chRes.country}, isTor=${chRes.isTor}`);

    console.log("\nALL LIVE TOR TESTS PASSED!");
  } finally {
    if (controller) {
      await controller.stop(ctrl);
    }
    ctrl?.close();
    fs.rmSync(tmpDataDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error("Live Tor test failed:", err);
  process.exit(1);
});
