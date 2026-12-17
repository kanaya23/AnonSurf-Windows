import { EventEmitter } from "node:events";
import fs from "node:fs";
import net from "node:net";
import { CircuitInfo } from "../../shared/types";
import { validateCountryCode, validateFingerprint } from "../../shared/validation";

interface PendingCommand {
  resolve: (lines: string[]) => void;
  reject: (err: Error) => void;
  lines: string[];
  inDataBlock: boolean;
}

export class TorControlClient extends EventEmitter {
  private readonly host: string;
  private readonly port: number;
  private socket: net.Socket | null = null;
  private buffer = "";
  private readonly queue: PendingCommand[] = [];
  private closed = false;

  constructor(port: number, host = "127.0.0.1") {
    super();
    this.port = port;
    this.host = host;
  }

  connect(timeoutMs = 5000): Promise<void> {
    if (this.socket && !this.socket.destroyed) {
      return Promise.resolve();
    }
    this.closed = false;

    return new Promise((resolve, reject) => {
      const sock = net.createConnection({ host: this.host, port: this.port });
      let settled = false;

      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          sock.destroy();
          reject(new Error(`Timed out connecting to Tor ControlPort ${this.port}`));
        }
      }, timeoutMs);

      sock.once("connect", () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          this.socket = sock;
          resolve();
        }
      });

      sock.on("data", (chunk) => {
        this.buffer += chunk.toString("utf8");
        this.processBuffer();
      });

      sock.on("error", (err) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(err);
        } else {
          this.rejectAll(err);
        }
      });

      sock.on("close", () => {
        this.closed = true;
        this.rejectAll(new Error("Tor ControlPort connection closed"));
        this.emit("close");
      });
    });
  }

  private rejectAll(err: Error): void {
    while (this.queue.length > 0) {
      const cmd = this.queue.shift();
      cmd?.reject(err);
    }
  }

  private processBuffer(): void {
    while (true) {
      const idx = this.buffer.indexOf("\n");
      if (idx === -1) break;
      const line = this.buffer.slice(0, idx).replace(/\r$/, "");
      this.buffer = this.buffer.slice(idx + 1);
      this.handleLine(line);
    }
  }

  private handleLine(line: string): void {
    // Route asynchronous 650 events immediately if not inside a 250+ data block
    const active = this.queue[0];
    if (line.startsWith("650") && (!active || !active.inDataBlock)) {
      this.emitAsyncEvent(line);
      return;
    }

    if (!active) {
      return;
    }

    if (active.inDataBlock) {
      if (line === ".") {
        active.inDataBlock = false;
        return;
      }
      // Unescape leading double dot per Tor control-spec
      active.lines.push(line.startsWith("..") ? line.slice(1) : line);
      return;
    }

    const match = /^(\d{3})([ +\-])(.*)$/.exec(line);
    if (!match) {
      active.lines.push(line);
      return;
    }

    const [, code, sep, rest] = match;
    const status = Number(code);

    if (sep === "+") {
      active.lines.push(rest);
      active.inDataBlock = true;
      return;
    }

    if (sep === "-") {
      active.lines.push(rest);
      return;
    }

    // sep === " ": final line of response
    active.lines.push(rest);
    this.queue.shift();
    if (status >= 200 && status < 300) {
      active.resolve(active.lines);
    } else {
      active.reject(new Error(`Tor control error ${code}: ${rest}`));
    }
  }

  private emitAsyncEvent(line: string): void {
    const bwMatch = /^650 BW (\d+) (\d+)$/.exec(line);
    if (bwMatch) {
      this.emit("bw", {
        bytesRead: Number(bwMatch[1]),
        bytesWritten: Number(bwMatch[2]),
      });
      return;
    }
    this.emit("event", line);
  }

  sendCommand(command: string, timeoutMs = 5000): Promise<string[]> {
    if (this.closed || !this.socket || this.socket.destroyed) {
      return Promise.reject(new Error("Tor ControlPort is not connected"));
    }

    return new Promise((resolve, reject) => {
      let timer: NodeJS.Timeout;
      const entry: PendingCommand = {
        resolve: (lines) => {
          clearTimeout(timer);
          resolve(lines);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
        lines: [],
        inDataBlock: false,
      };
      timer = setTimeout(() => {
        const idx = this.queue.indexOf(entry);
        if (idx !== -1) {
          this.queue.splice(idx, 1);
          reject(new Error(`ControlPort command timed out: ${command.split(" ")[0]}`));
        }
      }, timeoutMs);

      this.queue.push(entry);
      this.socket!.write(`${command}\r\n`, "utf8");
    });
  }

  async authenticate(cookiePath: string): Promise<void> {
    const cookie = fs.readFileSync(cookiePath);
    const hex = cookie.toString("hex").toUpperCase();
    await this.sendCommand(`AUTHENTICATE ${hex}`);
  }

  async subscribeBandwidth(): Promise<void> {
    await this.sendCommand("SETEVENTS BW");
  }

  async newNym(): Promise<void> {
    await this.sendCommand("SIGNAL NEWNYM");
  }

  async shutdown(): Promise<void> {
    await this.sendCommand("SIGNAL SHUTDOWN", 2500);
  }

  async getVersion(): Promise<string> {
    const lines = await this.sendCommand("GETINFO version");
    for (const line of lines) {
      if (line.startsWith("version=")) {
        return line.slice("version=".length).trim();
      }
    }
    return "unknown";
  }

  async getTrafficTotals(): Promise<{ bytesRead: number; bytesWritten: number }> {
    const lines = await this.sendCommand("GETINFO traffic/read traffic/written");
    let bytesRead = 0;
    let bytesWritten = 0;
    for (const line of lines) {
      if (line.startsWith("traffic/read=")) {
        bytesRead = Number(line.slice("traffic/read=".length)) || 0;
      } else if (line.startsWith("traffic/written=")) {
        bytesWritten = Number(line.slice("traffic/written=".length)) || 0;
      }
    }
    return { bytesRead, bytesWritten };
  }

  async getCountryForIp(ip: string): Promise<string | null> {
    const lines = await this.sendCommand(`GETINFO ip-to-country/${ip}`);
    const prefix = `ip-to-country/${ip}=`;
    for (const line of lines) {
      if (line.startsWith(prefix)) {
        const code = line.slice(prefix.length).trim().toLowerCase();
        return code && code !== "??" ? code : null;
      }
    }
    return null;
  }

  async getCircuits(limit = 8): Promise<CircuitInfo[]> {
    const lines = await this.sendCommand("GETINFO circuit-status");
    const circuits: CircuitInfo[] = [];
    for (const line of lines) {
      if (!line || line === "OK" || line.startsWith("circuit-status=")) {
        continue;
      }
      // Example: 1 BUILT $FP1~Nick1,$FP2~Nick2,$FP3~Nick3 BUILD_FLAGS=...
      const match = /^(\S+)\s+(\S+)(?:\s+(\S+))?/.exec(line);
      if (!match) continue;
      const [, id, status, pathPart] = match;
      if (status !== "BUILT") continue;
      let exitFingerprint: string | null = null;
      const hops =
        pathPart && !pathPart.includes("=") ? pathPart.split(",") : [];
      if (hops.length > 0) {
        const lastHop = hops[hops.length - 1];
        const fpMatch = /^\$([0-9A-Fa-f]{40})/.exec(lastHop);
        if (fpMatch) {
          exitFingerprint = `$${fpMatch[1].toUpperCase()}`;
        }
      }
      const relays = hops.map((hop) => {
        const tildeIdx = hop.indexOf("~");
        if (tildeIdx !== -1) {
          return hop.slice(tildeIdx + 1);
        }
        return hop.replace(/^\$/, "").slice(0, 8);
      });
      if (relays.length > 0) {
        circuits.push({ id, status, relays, exitFingerprint });
      }
    }
    return limit > 0 ? circuits.slice(0, limit) : circuits;
  }

  async setExcludedExits(fingerprints: string[]): Promise<void> {
    if (fingerprints.length === 0) {
      await this.sendCommand("RESETCONF ExcludeExitNodes");
      return;
    }
    const clean = fingerprints.map(validateFingerprint);
    await this.sendCommand(`SETCONF ExcludeExitNodes=${clean.join(",")}`);
  }

  async setExitCountry(countryCode: string): Promise<void> {
    const code = validateCountryCode(countryCode);
    if (code) {
      await this.sendCommand(`SETCONF ExitNodes={${code}} StrictNodes=1`);
    } else {
      await this.sendCommand("RESETCONF ExitNodes StrictNodes");
    }
  }

  async closeBuiltCircuits(): Promise<number> {
    const circuits = await this.getCircuits(0);
    let closedCount = 0;
    for (const circuit of circuits) {
      try {
        await this.sendCommand(`CLOSECIRCUIT ${circuit.id}`);
        closedCount += 1;
      } catch {
        // Circuit may have closed naturally before CLOSECIRCUIT arrived
      }
    }
    return closedCount;
  }

  close(): void {
    this.closed = true;
    if (this.socket && !this.socket.destroyed) {
      this.socket.destroy();
    }
    this.socket = null;
  }
}
