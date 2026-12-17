import fs from "node:fs";
import { ActivePorts, BridgeMode } from "../../shared/types";
import {
  sanitizeBridgeLines,
  validateCountryCode,
  validateFingerprint,
} from "../../shared/validation";

export interface UplinkProxyConfig {
  port: number;
  username: string;
  password: string;
}

export interface TorrcOptions {
  ports: ActivePorts;
  dataDirectory: string;
  geoipPath?: string | null;
  geoip6Path?: string | null;
  exitCountry?: string;
  excludedExitFingerprints?: string[];
  bridgeMode?: BridgeMode;
  bridgesEnabled?: boolean;
  bridges?: string[];
  lyrebirdPath?: string | null;
  ptConfigPath?: string | null;
  uplinkProxy?: UplinkProxyConfig | null;
}

function toTorPath(inputPath: string): string {
  return inputPath.replace(/\\/g, "/");
}

function loadBuiltinBridges(
  ptConfigPath: string | null | undefined,
  kind: "snowflake" | "obfs4",
): string[] {
  if (!ptConfigPath || !fs.existsSync(ptConfigPath)) {
    return [];
  }
  try {
    const raw = JSON.parse(fs.readFileSync(ptConfigPath, "utf8")) as {
      bridges?: Record<string, string[]>;
    };
    const entries = raw.bridges?.[kind] ?? [];
    return sanitizeBridgeLines(entries);
  } catch {
    return [];
  }
}

export function buildTorrc(options: TorrcOptions): string {
  const lines: string[] = [
    `SocksPort 127.0.0.1:${options.ports.socks}`,
    `HTTPTunnelPort 127.0.0.1:${options.ports.http}`,
    `ControlPort 127.0.0.1:${options.ports.control}`,
    `DNSPort 127.0.0.1:${options.ports.dns}`,
    `DataDirectory "${toTorPath(options.dataDirectory)}"`,
    "CookieAuthentication 1",
    "AvoidDiskWrites 1",
    // Transparent system-wide .onion hostname mapping via Tor DNSPort
    "AutomapHostsOnResolve 1",
    "VirtualAddrNetworkIPv4 10.192.0.0/10",
  ];

  if (options.uplinkProxy) {
    lines.push(`Socks5Proxy 127.0.0.1:${options.uplinkProxy.port}`);
    if (options.uplinkProxy.username) {
      lines.push(`Socks5ProxyUsername ${options.uplinkProxy.username}`);
    }
    if (options.uplinkProxy.password) {
      lines.push(`Socks5ProxyPassword ${options.uplinkProxy.password}`);
    }
  }

  if (options.geoipPath && fs.existsSync(options.geoipPath)) {
    lines.push(`GeoIPFile "${toTorPath(options.geoipPath)}"`);
  }
  if (options.geoip6Path && fs.existsSync(options.geoip6Path)) {
    lines.push(`GeoIPv6File "${toTorPath(options.geoip6Path)}"`);
  }

  const country = options.exitCountry
    ? validateCountryCode(options.exitCountry)
    : "";
  if (country) {
    lines.push(`ExitNodes {${country}}`);
    lines.push("StrictNodes 1");
  }

  if (
    options.excludedExitFingerprints &&
    options.excludedExitFingerprints.length > 0
  ) {
    const fps = options.excludedExitFingerprints.map(validateFingerprint);
    lines.push(`ExcludeExitNodes ${fps.join(",")}`);
  }

  const effectiveBridgeMode: BridgeMode =
    options.bridgeMode ?? (options.bridgesEnabled ? "custom" : "off");

  if (effectiveBridgeMode === "snowflake") {
    const sfBridges = loadBuiltinBridges(options.ptConfigPath, "snowflake");
    if (sfBridges.length > 0) {
      lines.push("UseBridges 1");
      if (options.lyrebirdPath && fs.existsSync(options.lyrebirdPath)) {
        lines.push(
          `ClientTransportPlugin snowflake exec ${toTorPath(options.lyrebirdPath)}`,
        );
      }
      for (const b of sfBridges) {
        lines.push(`Bridge ${b}`);
      }
    }
  } else if (effectiveBridgeMode === "obfs4_builtin") {
    const obfsBridges = loadBuiltinBridges(options.ptConfigPath, "obfs4");
    if (obfsBridges.length > 0) {
      lines.push("UseBridges 1");
      if (options.lyrebirdPath && fs.existsSync(options.lyrebirdPath)) {
        lines.push(
          `ClientTransportPlugin meek_lite,obfs2,obfs3,obfs4,scramblesuit,webtunnel exec ${toTorPath(options.lyrebirdPath)}`,
        );
      }
      for (const b of obfsBridges) {
        lines.push(`Bridge ${b}`);
      }
    }
  } else if (
    effectiveBridgeMode === "custom" &&
    options.bridges &&
    options.bridges.length > 0
  ) {
    const cleanBridges = sanitizeBridgeLines(options.bridges);
    if (cleanBridges.length > 0) {
      lines.push("UseBridges 1");
      if (options.lyrebirdPath && fs.existsSync(options.lyrebirdPath)) {
        lines.push(
          `ClientTransportPlugin meek_lite,obfs2,obfs3,obfs4,scramblesuit,webtunnel,snowflake exec ${toTorPath(options.lyrebirdPath)}`,
        );
      }
      for (const bridge of cleanBridges) {
        lines.push(`Bridge ${bridge}`);
      }
    }
  }

  return `${lines.join("\n")}\n`;
}
