import net from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { checkExitIpViaTorHttpTunnel } from "../src/main/network/ipCheckService";

const cleanups: Array<() => Promise<void> | void> = [];

afterEach(async () => {
  while (cleanups.length > 0) {
    await cleanups.pop()!();
  }
});

describe("ipCheckService", () => {
  it("tunnels HTTP CONNECT and parses check.torproject.org JSON payload", async () => {
    const server = net.createServer((sock) => {
      let buf = "";
      let connected = false;
      sock.on("data", (chunk) => {
        buf += chunk.toString("latin1");
        if (!connected && buf.includes("\r\n\r\n")) {
          connected = true;
          buf = "";
          sock.write("HTTP/1.1 200 Connection established\r\n\r\n");
          return;
        }
        if (connected && buf.includes("\r\n\r\n")) {
          const body = JSON.stringify({ IsTor: true, IP: "185.220.101.42" });
          sock.end(
            `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`,
          );
        }
      });
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as net.AddressInfo).port;
    cleanups.push(() => new Promise<void>((r) => server.close(() => r())));

    const res = await checkExitIpViaTorHttpTunnel({
      httpProxyPort: port,
      useTls: false,
      timeoutMs: 3000,
    });
    expect(res).toEqual({ ip: "185.220.101.42", isTor: true });
  });

  it("rejects cleanly when proxy rejects CONNECT", async () => {
    const server = net.createServer((sock) => {
      sock.once("data", () => {
        sock.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
      });
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as net.AddressInfo).port;
    cleanups.push(() => new Promise<void>((r) => server.close(() => r())));

    await expect(
      checkExitIpViaTorHttpTunnel({
        httpProxyPort: port,
        useTls: false,
        timeoutMs: 3000,
      }),
    ).rejects.toThrow(/502/);
  });
});
