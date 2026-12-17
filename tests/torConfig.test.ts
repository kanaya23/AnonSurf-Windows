import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { buildTorrc } from "../src/main/tor/torConfig";

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("buildTorrc", () => {
  it("generates core ports, forward-slash data directory, and cookie auth", () => {
    const torrc = buildTorrc({
      ports: { socks: 10080, control: 10081, dns: 10082, http: 10083 },
      dataDirectory: "C:\\Users\\Test\\anonsurf-data\\tor-state",
    });

    expect(torrc).toContain("SocksPort 127.0.0.1:10080");
    expect(torrc).toContain("HTTPTunnelPort 127.0.0.1:10083");
    expect(torrc).toContain("ControlPort 127.0.0.1:10081");
    expect(torrc).toContain("DNSPort 127.0.0.1:10082");
    expect(torrc).toContain('DataDirectory "C:/Users/Test/anonsurf-data/tor-state"');
    expect(torrc).toContain("CookieAuthentication 1");
    expect(torrc).toContain("AvoidDiskWrites 1");
    expect(torrc).toContain("AutomapHostsOnResolve 1");
    expect(torrc).toContain("VirtualAddrNetworkIPv4 10.192.0.0/10");
    expect(torrc).not.toContain("NewCircuitPeriod 15");
    expect(torrc).not.toContain("EnforceDistinctSubnets 0");
  });

  it("emits Socks5Proxy uplink, ExcludeExitNodes, and built-in Snowflake bridges", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "anonsurf-sf-"));
    tempDirs.push(dir);
    const ptJson = path.join(dir, "pt_config.json");
    const lyrebird = path.join(dir, "lyrebird.exe");
    fs.writeFileSync(lyrebird, "dummy", "utf8");
    fs.writeFileSync(
      ptJson,
      JSON.stringify({
        bridges: {
          snowflake: [
            "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://example.org/",
          ],
        },
      }),
      "utf8",
    );

    const torrc = buildTorrc({
      ports: { socks: 10080, control: 10081, dns: 10082, http: 10083 },
      dataDirectory: dir,
      uplinkProxy: { port: 55123, username: "u1", password: "p1" },
      excludedExitFingerprints: ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
      bridgeMode: "snowflake",
      ptConfigPath: ptJson,
      lyrebirdPath: lyrebird,
    });

    expect(torrc).toContain("Socks5Proxy 127.0.0.1:55123");
    expect(torrc).toContain("Socks5ProxyUsername u1");
    expect(torrc).toContain("Socks5ProxyPassword p1");
    expect(torrc).toContain("ExcludeExitNodes $AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    expect(torrc).toContain("UseBridges 1");
    expect(torrc).toContain(`ClientTransportPlugin snowflake exec ${lyrebird.replace(/\\/g, "/")}`);
    expect(torrc).toContain("Bridge snowflake 192.0.2.3:80");
  });

  it("includes GeoIPFile and GeoIPv6File only when files exist on disk", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "anonsurf-torrc-"));
    tempDirs.push(dir);
    const geoip = path.join(dir, "geoip");
    fs.writeFileSync(geoip, "dummy", "utf8");

    const torrc = buildTorrc({
      ports: { socks: 10080, control: 10081, dns: 10082, http: 10083 },
      dataDirectory: dir,
      geoipPath: geoip,
      geoip6Path: path.join(dir, "missing-geoip6"),
    });

    expect(torrc).toContain(`GeoIPFile "${geoip.replace(/\\/g, "/")}"`);
    expect(torrc).not.toContain("GeoIPv6File");
  });

  it("adds ExitNodes and StrictNodes when exitCountry is provided", () => {
    const torrc = buildTorrc({
      ports: { socks: 10080, control: 10081, dns: 10082, http: 10083 },
      dataDirectory: "/tmp/tor",
      exitCountry: "DE",
    });

    expect(torrc).toContain("ExitNodes {de}");
    expect(torrc).toContain("StrictNodes 1");
  });

  it("rejects invalid country codes and torrc injection in bridge lines", () => {
    expect(() =>
      buildTorrc({
        ports: { socks: 10080, control: 10081, dns: 10082, http: 10083 },
        dataDirectory: "/tmp/tor",
        exitCountry: "de}\nSocksPort 0.0.0.0:9999",
      }),
    ).toThrow();

    expect(() =>
      buildTorrc({
        ports: { socks: 10080, control: 10081, dns: 10082, http: 10083 },
        dataDirectory: "/tmp/tor",
        bridgesEnabled: true,
        bridges: ['obfs4 1.2.3.4:443 ABCDEF "bad-quote"'],
      }),
    ).toThrow();
  });

  it("includes UseBridges, lyrebird transport, and sanitized bridges when enabled", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "anonsurf-bridge-"));
    tempDirs.push(dir);
    const lyrebird = path.join(dir, "lyrebird.exe");
    fs.writeFileSync(lyrebird, "dummy", "utf8");

    const torrc = buildTorrc({
      ports: { socks: 10080, control: 10081, dns: 10082, http: 10083 },
      dataDirectory: dir,
      bridgesEnabled: true,
      bridges: ["Bridge obfs4 192.0.2.1:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=xyz iat-mode=0"],
      lyrebirdPath: lyrebird,
    });

    expect(torrc).toContain("UseBridges 1");
    expect(torrc).toContain(`ClientTransportPlugin meek_lite,obfs2,obfs3,obfs4,scramblesuit,webtunnel,snowflake exec ${lyrebird.replace(/\\/g, "/")}`);
    expect(torrc).toContain("Bridge obfs4 192.0.2.1:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=xyz iat-mode=0");
  });
});
