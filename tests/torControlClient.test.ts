import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { TorControlClient } from "../src/main/tor/torControlClient";

const cleanups: Array<() => Promise<void> | void> = [];

afterEach(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop()!;
    await fn();
  }
});

describe("TorControlClient", () => {
  it("authenticates, parses multi-line GETINFO, handles interleaved 650 BW events, and sends NEWNYM/SHUTDOWN", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "anonsurf-ctrl-"));
    const cookiePath = path.join(tmpDir, "control_auth_cookie");
    const cookieBytes = Buffer.from("0123456789abcdef0123456789abcdef");
    fs.writeFileSync(cookiePath, cookieBytes);
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

    let activeSocket: net.Socket | null = null;
    const recordedCmds: string[] = [];
    const server = net.createServer((sock) => {
      activeSocket = sock;
      let buf = "";
      sock.on("data", (chunk) => {
        buf += chunk.toString("utf8");
        while (buf.includes("\r\n")) {
          const idx = buf.indexOf("\r\n");
          const cmd = buf.slice(0, idx);
          buf = buf.slice(idx + 2);

          if (cmd.startsWith("AUTHENTICATE ")) {
            const expected = cookieBytes.toString("hex").toUpperCase();
            if (cmd === `AUTHENTICATE ${expected}`) {
              sock.write("250 OK\r\n");
            } else {
              sock.write("515 Bad authentication\r\n");
            }
          } else if (cmd === "SETEVENTS BW") {
            sock.write("250 OK\r\n");
            sock.write("650 BW 1024 512\r\n");
          } else if (cmd === "GETINFO traffic/read traffic/written") {
            // Interleave an async 650 event mid-response
            sock.write("250-traffic/read=4096\r\n");
            sock.write("650 BW 256 128\r\n");
            sock.write("250-traffic/written=2048\r\n");
            sock.write("250 OK\r\n");
          } else if (cmd === "GETINFO circuit-status") {
            sock.write("250+circuit-status=\r\n");
            sock.write("7 BUILT $AAAA~GuardOne,$BBBB~MiddleTwo,$CCCC~ExitThree PURPOSE=GENERAL\r\n");
            sock.write("8 LAUNCHED $DDDD~Other PURPOSE=GENERAL\r\n");
            sock.write(".\r\n");
            sock.write("250 OK\r\n");
          } else if (cmd === "GETINFO ip-to-country/185.220.101.42") {
            sock.write("250-ip-to-country/185.220.101.42=de\r\n");
            sock.write("250 OK\r\n");
          } else if (cmd === "SIGNAL NEWNYM") {
            sock.write("250 OK\r\n");
          } else if (cmd === "SIGNAL SHUTDOWN") {
            sock.write("250 OK\r\n");
          } else if (cmd.startsWith("SETCONF ") || cmd.startsWith("RESETCONF ") || cmd.startsWith("CLOSECIRCUIT ")) {
            recordedCmds.push(cmd);
            sock.write("250 OK\r\n");
          } else {
            sock.write("510 Unrecognized command\r\n");
          }
        }
      });
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as net.AddressInfo).port;
    cleanups.push(
      () =>
        new Promise<void>((resolve) => {
          activeSocket?.destroy();
          server.close(() => resolve());
        }),
    );

    const client = new TorControlClient(port);
    cleanups.push(() => client.close());

    const bwEvents: Array<{ bytesRead: number; bytesWritten: number }> = [];
    client.on("bw", (ev) => bwEvents.push(ev));

    await client.connect();
    await client.authenticate(cookiePath);
    await client.subscribeBandwidth();

    const totals = await client.getTrafficTotals();
    expect(totals).toEqual({ bytesRead: 4096, bytesWritten: 2048 });
    expect(bwEvents.length).toBeGreaterThanOrEqual(2);

    const circuits = await client.getCircuits();
    expect(circuits).toEqual([
      {
        id: "7",
        status: "BUILT",
        relays: ["GuardOne", "MiddleTwo", "ExitThree"],
        exitFingerprint: null,
      },
    ]);

    const cc = await client.getCountryForIp("185.220.101.42");
    expect(cc).toBe("de");

    await client.setExitCountry("de");
    await client.setExitCountry("");
    await client.setExcludedExits(["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]);
    await client.setExcludedExits([]);
    const closedCount = await client.closeBuiltCircuits();
    expect(closedCount).toBe(1);
    expect(recordedCmds).toEqual([
      "SETCONF ExitNodes={de} StrictNodes=1",
      "RESETCONF ExitNodes StrictNodes",
      "SETCONF ExcludeExitNodes=$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      "RESETCONF ExcludeExitNodes",
      "CLOSECIRCUIT 7",
    ]);

    await expect(client.newNym()).resolves.toBeUndefined();
    await expect(client.shutdown()).resolves.toBeUndefined();
  });
});
