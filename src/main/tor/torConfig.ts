import fs from "node:fs";
import { ActivePorts } from "../../shared/types";
import { sanitizeBridgeLines, validateCountryCode } from "../../shared/validation";

export interface TorrcOptions {
  ports: ActivePorts;
  dataDirectory: string;
  geoipPath?: string | null;
  geoip6Path?: string | null;
  exitCountry?: string;
  bridgesEnabled?: boolean;
  bridges?: string[];
  lyrebirdPath?: string | null;
}

function toTorPath(inputPath: string): string {
  return inputPath.replace(/\\/g, "/");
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
    "EnforceDistinctSubnets 0",
    "NewCircuitPeriod 15",
  ];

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

  if (options.bridgesEnabled && options.bridges && options.bridges.length > 0) {
    const cleanBridges = sanitizeBridgeLines(options.bridges);
    if (cleanBridges.length > 0) {
      lines.push("UseBridges 1");
      if (options.lyrebirdPath && fs.existsSync(options.lyrebirdPath)) {
        lines.push(
          `ClientTransportPlugin obfs4,webtunnel exec "${toTorPath(options.lyrebirdPath)}"`,
        );
      }
      for (const bridge of cleanBridges) {
        lines.push(`Bridge ${bridge}`);
      }
    }
  }

  return `${lines.join("\n")}\n`;
}
