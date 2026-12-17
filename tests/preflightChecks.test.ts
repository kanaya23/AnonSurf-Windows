import crypto from "node:crypto";
import dgram from "node:dgram";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  buildDnsAQuery,
  checkCaptivePortal,
  isOnionVirtualIp,
  parseDnsAResponse,
  queryOnionDns,
  runLeakSelfAudit,
  verifyBinaryManifest,
} from "../src/main/network/preflightChecks";

const cleanups: Array<() => Promise<void> | void> = [];

afterEach(async () => {
  while (cleanups.length > 0) {
    await cleanups.pop()!();
  }
});

describe("preflightChecks & leak audit", () => {
  it("verifies binary manifest SHA-256 and detects tampering", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "anonsurf-manifest-"));
    cleanups.push(() => fs.rmSync(dir, { recursive: true, force: true }));

    const binPath = path.join(dir, "tor.exe");
    fs.writeFileSync(binPath, "genuine-binary-bytes", "utf8");
    const hash = crypto.createHash("sha256").update("genuine-binary-bytes").digest("hex");

    const manifestPath = path.join(dir, "manifest.sha256.json");
    fs.writeFileSync(
      manifestPath,
      JSON.stringify({ files: { "tor.exe": { sha256: hash, size: 20 } } }),
      "utf8",
    );

    expect(verifyBinaryManifest(dir, manifestPath).verified).toBe(true);

    fs.writeFileSync(binPath, "tampered-binary-bytes", "utf8");
    const tampered = verifyBinaryManifest(dir, manifestPath);
    expect(tampered.verified).toBe(false);
    expect(tampered.details[0]).toContain("Checksum mismatch");
  });

  it("detects captive portal redirect vs clean Microsoft Connect Test", async () => {
    let portalMode = false;
    const srv = http.createServer((_req, res) => {
      if (portalMode) {
        res.writeHead(302, { Location: "http://wifi-login.local/" });
        res.end();
      } else {
        res.writeHead(200, { "Content-Type": "text/plain" });
        res.end("Microsoft Connect Test");
      }
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const port = (srv.address() as { port: number }).port;
    cleanups.push(() => new Promise<void>((r) => srv.close(() => r())));

    const ok = await checkCaptivePortal(`http://127.0.0.1:${port}/connecttest.txt`);
    expect(ok.detected).toBe(false);

    portalMode = true;
    const portal = await checkCaptivePortal(`http://127.0.0.1:${port}/connecttest.txt`);
    expect(portal.detected).toBe(true);
  });

  it("queries UDP DNS and parses virtual .onion IPv4 response", async () => {
    const udp = dgram.createSocket("udp4");
    await new Promise<void>((r) => udp.bind(0, "127.0.0.1", r));
    const port = udp.address().port;
    cleanups.push(() => new Promise<void>((r) => udp.close(() => r())));

    udp.on("message", (msg, rinfo) => {
      // Echo back a minimal DNS response with 1 answer pointing to 10.192.0.42
      const header = Buffer.from(msg.subarray(0, 12));
      header.writeUInt16BE(0x8180, 2); // QR=1, RA=1
      header.writeUInt16BE(1, 6); // ANCOUNT=1
      const question = msg.subarray(12);
      const answer = Buffer.from([
        0xc0, 0x0c, // pointer to QNAME
        0x00, 0x01, // TYPE A
        0x00, 0x01, // CLASS IN
        0x00, 0x00, 0x00, 0x3c, // TTL 60
        0x00, 0x04, // RDLENGTH 4
        10, 192, 0, 42,
      ]);
      const reply = Buffer.concat([header, question, answer]);
      udp.send(reply, rinfo.port, rinfo.address);
    });

    const q = buildDnsAQuery("example.onion");
    expect(q.length).toBeGreaterThan(12);
    expect(parseDnsAResponse(q)).toBeNull();

    const ip = await queryOnionDns(port, "example.onion");
    expect(ip).toBe("10.192.0.42");
    expect(isOnionVirtualIp(ip)).toBe(true);
    expect(isOnionVirtualIp("192.168.1.1")).toBe(false);

    const report = await runLeakSelfAudit({
      activeMode: "full_system",
      httpPort: 10083,
      dnsPort: port,
      torBinaryVerified: true,
      killSwitchEngaged: false,
      helperActive: true,
      dryRun: false,
      checkExitIpFn: async () => ({ ip: "185.220.101.42", isTor: true }),
    });
    expect(report.checks.every((c) => c.status === "pass")).toBe(true);
  });
});
