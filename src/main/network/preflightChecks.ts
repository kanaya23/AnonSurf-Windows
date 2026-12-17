import crypto from "node:crypto";
import dgram from "node:dgram";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import path from "node:path";
import {
  AuditCheckItem,
  LeakAuditReport,
  TunnelMode,
} from "../../shared/types";
import { ExitIpResult } from "./ipCheckService";

export interface ManifestCheckResult {
  verified: boolean;
  details: string[];
}

export function verifyBinaryManifest(
  resourcesBaseDir: string,
  manifestPath: string,
): ManifestCheckResult {
  if (!fs.existsSync(manifestPath)) {
    return { verified: false, details: ["Manifest file missing"] };
  }
  try {
    const raw = JSON.parse(fs.readFileSync(manifestPath, "utf8")) as {
      files?: Record<string, { sha256: string; size: number }>;
    };
    const files = raw.files ?? {};
    const entries = Object.entries(files);
    if (entries.length === 0) {
      return { verified: false, details: ["Manifest contains no entries"] };
    }

    const details: string[] = [];
    let allOk = true;
    for (const [rel, expected] of entries) {
      const target = path.join(resourcesBaseDir, rel);
      if (!fs.existsSync(target)) {
        allOk = false;
        details.push(`Missing ${rel}`);
        continue;
      }
      const actual = crypto
        .createHash("sha256")
        .update(fs.readFileSync(target))
        .digest("hex");
      if (actual !== expected.sha256) {
        allOk = false;
        details.push(`Checksum mismatch for ${rel}`);
      } else {
        details.push(`OK ${rel}`);
      }
    }
    return { verified: allOk, details };
  } catch (err) {
    return {
      verified: false,
      details: [`Failed to parse manifest: ${(err as Error).message}`],
    };
  }
}

export async function checkSystemClockSkew(
  url = "https://check.torproject.org/",
  timeoutMs = 4000,
): Promise<{ skewSeconds: number | null; warning: string | null }> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (skewSeconds: number | null, warning: string | null) => {
      if (settled) return;
      settled = true;
      resolve({ skewSeconds, warning });
    };

    const req = https.request(
      url,
      { method: "HEAD", timeout: timeoutMs },
      (res) => {
        const dateHeader = res.headers.date;
        res.resume();
        if (!dateHeader) {
          finish(null, null);
          return;
        }
        const serverMs = Date.parse(dateHeader);
        if (!Number.isFinite(serverMs)) {
          finish(null, null);
          return;
        }
        const skewSeconds = Math.round((Date.now() - serverMs) / 1000);
        if (Math.abs(skewSeconds) > 300) {
          finish(
            skewSeconds,
            `System clock is off by ${Math.round(Math.abs(skewSeconds) / 60)} min. Tor circuits require accurate time.`,
          );
        } else {
          finish(skewSeconds, null);
        }
      },
    );

    req.on("timeout", () => {
      req.destroy();
      finish(null, null);
    });
    req.on("error", () => finish(null, null));
    req.end();
  });
}

export async function checkCaptivePortal(
  url = "http://www.msftconnecttest.com/connecttest.txt",
  timeoutMs = 3000,
): Promise<{ detected: boolean; detail: string | null }> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (detected: boolean, detail: string | null) => {
      if (settled) return;
      settled = true;
      resolve({ detected, detail });
    };

    const req = http.get(url, { timeout: timeoutMs }, (res) => {
      if (
        res.statusCode &&
        res.statusCode >= 300 &&
        res.statusCode < 400
      ) {
        res.resume();
        finish(true, "Network redirected connection check to a sign-in portal.");
        return;
      }
      let body = "";
      res.on("data", (c: Buffer) => {
        if (body.length < 512) body += c.toString("utf8");
      });
      res.on("end", () => {
        if (res.statusCode === 200 && body.trim() === "Microsoft Connect Test") {
          finish(false, null);
        } else {
          finish(true, "Network requires Wi-Fi captive portal sign-in.");
        }
      });
    });

    req.on("timeout", () => {
      req.destroy();
      finish(false, null);
    });
    req.on("error", () => finish(false, null));
  });
}

export function buildDnsAQuery(hostname: string, txId = 0x4242): Buffer {
  const labels = hostname
    .replace(/\.$/, "")
    .split(".")
    .filter(Boolean);
  const qnameParts: Buffer[] = [];
  for (const label of labels) {
    const b = Buffer.from(label, "ascii");
    qnameParts.push(Buffer.from([b.length]), b);
  }
  qnameParts.push(Buffer.from([0]));
  const qname = Buffer.concat(qnameParts);

  const header = Buffer.alloc(12);
  header.writeUInt16BE(txId, 0);
  header.writeUInt16BE(0x0100, 2); // Standard query, RD=1
  header.writeUInt16BE(1, 4); // QDCOUNT=1

  const footer = Buffer.alloc(4);
  footer.writeUInt16BE(1, 0); // QTYPE=A
  footer.writeUInt16BE(1, 2); // QCLASS=IN

  return Buffer.concat([header, qname, footer]);
}

export function parseDnsAResponse(buf: Buffer): string | null {
  if (buf.length < 12) return null;
  const rcode = buf[3] & 0x0f;
  const ancount = buf.readUInt16BE(6);
  if (rcode !== 0 || ancount === 0) return null;

  // Skip question section
  let offset = 12;
  const qdcount = buf.readUInt16BE(4);
  for (let q = 0; q < qdcount; q++) {
    while (offset < buf.length) {
      const len = buf[offset];
      if (len === 0) {
        offset += 1;
        break;
      }
      if ((len & 0xc0) === 0xc0) {
        offset += 2;
        break;
      }
      offset += 1 + len;
    }
    offset += 4;
  }

  // Scan answer records for IPv4 A record (TYPE=1, RDLENGTH=4)
  for (let a = 0; a < ancount && offset + 12 <= buf.length; a++) {
    if ((buf[offset] & 0xc0) === 0xc0) {
      offset += 2;
    } else {
      while (offset < buf.length && buf[offset] !== 0) {
        offset += 1 + buf[offset];
      }
      offset += 1;
    }
    if (offset + 10 > buf.length) break;
    const rrType = buf.readUInt16BE(offset);
    const rdLength = buf.readUInt16BE(offset + 8);
    offset += 10;
    if (rrType === 1 && rdLength === 4 && offset + 4 <= buf.length) {
      return `${buf[offset]}.${buf[offset + 1]}.${buf[offset + 2]}.${buf[offset + 3]}`;
    }
    offset += rdLength;
  }
  return null;
}

export function queryOnionDns(
  dnsPort: number,
  onionHost = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion",
  dnsHost = "127.0.0.1",
  timeoutMs = 4000,
): Promise<string> {
  return new Promise((resolve, reject) => {
    const sock = dgram.createSocket("udp4");
    let settled = false;

    const finishErr = (err: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        sock.close();
      } catch {
        // Ignore
      }
      reject(err);
    };

    const timer = setTimeout(() => {
      finishErr(new Error("Tor DNSPort query timed out."));
    }, timeoutMs);

    sock.once("error", finishErr);
    sock.once("message", (msg) => {
      const ip = parseDnsAResponse(msg);
      if (!ip) {
        finishErr(new Error("Tor DNSPort returned no A record."));
        return;
      }
      settled = true;
      clearTimeout(timer);
      sock.close();
      resolve(ip);
    });

    const query = buildDnsAQuery(onionHost);
    sock.send(query, dnsPort, dnsHost, (err) => {
      if (err) finishErr(err);
    });
  });
}

export function isOnionVirtualIp(ip: string): boolean {
  const parts = ip.split(".").map(Number);
  return parts.length === 4 && parts[0] === 10 && parts[1] >= 192 && parts[1] <= 255;
}

export async function runLeakSelfAudit(params: {
  activeMode: TunnelMode;
  httpPort: number | null;
  dnsPort: number | null;
  torBinaryVerified: boolean;
  killSwitchEngaged: boolean;
  helperActive: boolean;
  dryRun: boolean;
  checkExitIpFn: (httpPort: number) => Promise<ExitIpResult>;
  queryOnionDnsFn?: (dnsPort: number) => Promise<string>;
}): Promise<LeakAuditReport> {
  const checks: AuditCheckItem[] = [];

  if (params.httpPort) {
    try {
      const exit = await params.checkExitIpFn(params.httpPort);
      checks.push({
        id: "tor_exit",
        label: "Tor circuit verification",
        status: exit.isTor ? "pass" : "fail",
        detail: exit.isTor
          ? `Confirmed Tor exit (${exit.ip})`
          : `Traffic exited via non-Tor IP (${exit.ip})`,
      });
    } catch (err) {
      checks.push({
        id: "tor_exit",
        label: "Tor circuit verification",
        status: "fail",
        detail: (err as Error).message,
      });
    }
  } else {
    checks.push({
      id: "tor_exit",
      label: "Tor circuit verification",
      status: "warn",
      detail: "Connect to Tor before running circuit verification.",
    });
  }

  if (params.dnsPort) {
    if (params.dryRun) {
      checks.push({
        id: "onion_dns",
        label: "System .onion DNS mapping",
        status: "pass",
        detail: "Simulated .onion mapping active (10.192.0.1)",
      });
    } else {
      try {
        const fn =
          params.queryOnionDnsFn ?? ((port: number) => queryOnionDns(port));
        const mapped = await fn(params.dnsPort);
        checks.push({
          id: "onion_dns",
          label: "System .onion DNS mapping",
          status: isOnionVirtualIp(mapped) ? "pass" : "fail",
          detail: isOnionVirtualIp(mapped)
            ? `Mapped .onion to ${mapped} via Tor DNSPort`
            : `Unexpected DNS mapping ${mapped}`,
        });
      } catch (err) {
        checks.push({
          id: "onion_dns",
          label: "System .onion DNS mapping",
          status: "fail",
          detail: (err as Error).message,
        });
      }
    }
  } else {
    checks.push({
      id: "onion_dns",
      label: "System .onion DNS mapping",
      status: "warn",
      detail: "Tor DNSPort is inactive while disconnected.",
    });
  }

  checks.push({
    id: "tunnel_isolation",
    label: "OS leak & kill-switch posture",
    status:
      params.activeMode === "full_system" && params.helperActive
        ? "pass"
        : "warn",
    detail:
      params.activeMode === "full_system" && params.helperActive
        ? params.killSwitchEngaged
          ? "WFP Kill Switch active and blocking non-Tor traffic"
          : "Wintun + WFP active (SMHNR DNS block + IPv6/UDP drop enforced)"
        : "Proxy Mode only steers proxy-aware apps; switch to Full tunnel for WFP leak protection.",
  });

  checks.push({
    id: "binary_integrity",
    label: "Bundled binary SHA-256 verification",
    status: params.torBinaryVerified ? "pass" : "warn",
    detail: params.torBinaryVerified
      ? "All bundled Tor & helper binaries match pinned SHA-256 manifest"
      : "Manifest verification incomplete or skipped",
  });

  return {
    timestamp: new Date().toISOString(),
    checks,
  };
}
