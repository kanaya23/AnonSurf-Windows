import { ChildProcess, spawn } from "node:child_process";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { ActivePorts, BridgeMode } from "../../shared/types";
import { buildTorrc, UplinkProxyConfig } from "./torConfig";
import { TorControlClient } from "./torControlClient";

export interface TorStartOptions {
  binaryPath: string;
  dataDirectory: string;
  basePort: number;
  useAutoPorts: boolean;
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
  bootstrapTimeoutMs?: number;
}

const BOOTSTRAP_RE = /Bootstrapped (\d+)% \(([^)]+)\): (.+)/;

export function checkPortFree(port: number, host = "127.0.0.1"): Promise<boolean> {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.unref();
    server.once("error", () => resolve(false));
    server.listen({ host, port, exclusive: true }, () => {
      server.close(() => resolve(true));
    });
  });
}

export async function allocateTorPorts(
  basePort: number,
  useAutoPorts: boolean,
): Promise<ActivePorts> {
  const maxAttempts = useAutoPorts ? 30 : 1;
  for (let offset = 0; offset < maxAttempts; offset++) {
    const base = basePort + offset * 4;
    if (base + 3 > 65535) break;
    const checks = await Promise.all([
      checkPortFree(base),
      checkPortFree(base + 1),
      checkPortFree(base + 2),
      checkPortFree(base + 3),
    ]);
    if (checks.every(Boolean)) {
      return {
        socks: base,
        control: base + 1,
        dns: base + 2,
        http: base + 3,
      };
    }
  }
  throw new Error(
    useAutoPorts
      ? `No free 4-port block found starting at ${basePort}.`
      : `Port block ${basePort}-${basePort + 3} is already in use.`,
  );
}

export function parseBootstrapLine(
  line: string,
): { percent: number; tag: string; summary: string } | null {
  const m = BOOTSTRAP_RE.exec(line);
  if (!m) return null;
  return {
    percent: Math.min(100, Math.max(0, Number(m[1]))),
    tag: m[2].trim(),
    summary: m[3].trim(),
  };
}

export class TorController extends EventEmitter {
  private readonly spawnFn: typeof spawn;
  private proc: ChildProcess | null = null;
  private activePorts: ActivePorts | null = null;
  private cookiePath: string | null = null;
  private aborted = false;

  constructor(spawnFn: typeof spawn = spawn) {
    super();
    this.spawnFn = spawnFn;
  }

  get ports(): ActivePorts | null {
    return this.activePorts ? { ...this.activePorts } : null;
  }

  get pid(): number | null {
    return this.proc?.pid ?? null;
  }

  get authCookiePath(): string | null {
    return this.cookiePath;
  }

  isRunning(): boolean {
    return this.proc !== null && this.proc.exitCode === null && !this.proc.killed;
  }

  async start(options: TorStartOptions): Promise<ActivePorts> {
    if (this.isRunning()) {
      throw new Error("Tor process is already running.");
    }
    if (!fs.existsSync(options.binaryPath)) {
      throw new Error(`Tor binary not found at: ${options.binaryPath}`);
    }

    this.aborted = false;
    fs.mkdirSync(options.dataDirectory, { recursive: true });

    const ports = await allocateTorPorts(
      options.basePort,
      options.useAutoPorts,
    );
    this.activePorts = ports;
    this.cookiePath = path.join(options.dataDirectory, "control_auth_cookie");

    const torrc = buildTorrc({
      ports,
      dataDirectory: options.dataDirectory,
      geoipPath: options.geoipPath,
      geoip6Path: options.geoip6Path,
      exitCountry: options.exitCountry,
      excludedExitFingerprints: options.excludedExitFingerprints,
      bridgeMode: options.bridgeMode,
      bridgesEnabled: options.bridgesEnabled,
      bridges: options.bridges,
      lyrebirdPath: options.lyrebirdPath,
      ptConfigPath: options.ptConfigPath,
      uplinkProxy: options.uplinkProxy,
    });

    const args = [
      "__OwningControllerProcess",
      String(process.pid),
      "-f",
      "-",
    ];

    const proc = this.spawnFn(options.binaryPath, args, {
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });
    this.proc = proc;

    const recentErrors: string[] = [];
    const timeoutMs = options.bootstrapTimeoutMs ?? 90_000;

    return new Promise<ActivePorts>((resolve, reject) => {
      let settled = false;
      let stdoutBuf = "";
      let stderrBuf = "";

      const finishError = (err: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(bootstrapTimer);
        this.forceKillProcess(proc);
        if (this.proc === proc) {
          this.proc = null;
          this.activePorts = null;
        }
        reject(err);
      };

      const finishSuccess = () => {
        if (settled) return;
        settled = true;
        clearTimeout(bootstrapTimer);
        resolve(ports);
      };

      const bootstrapTimer = setTimeout(() => {
        finishError(
          new Error(
            `Tor timed out after ${Math.round(timeoutMs / 1000)}s while bootstrapping.`,
          ),
        );
      }, timeoutMs);

      const handleLine = (rawLine: string, stream: "stdout" | "stderr") => {
        const line = rawLine.trim();
        if (!line) return;

        const level =
          stream === "stderr" || line.includes("[err]")
            ? "error"
            : line.includes("[warn]")
              ? "warn"
              : "info";

        if (level === "error" || level === "warn") {
          recentErrors.push(line);
          if (recentErrors.length > 10) recentErrors.shift();
        }

        this.emit("log", { level, message: line });

        if (!settled && line.includes("Managed proxy") && line.includes("failed at launch")) {
          finishError(
            new Error(`Pluggable transport failed to launch: ${line}`),
          );
          return;
        }

        const parsed = parseBootstrapLine(line);
        if (parsed) {
          this.emit("bootstrap", parsed);
          if (parsed.percent >= 100) {
            finishSuccess();
          }
        }
      };

      // Continuously drain stdout and stderr for the entire process lifetime
      proc.stdout?.on("data", (chunk: Buffer) => {
        stdoutBuf += chunk.toString("utf8");
        let idx: number;
        while ((idx = stdoutBuf.indexOf("\n")) !== -1) {
          const line = stdoutBuf.slice(0, idx);
          stdoutBuf = stdoutBuf.slice(idx + 1);
          handleLine(line, "stdout");
        }
      });

      proc.stderr?.on("data", (chunk: Buffer) => {
        stderrBuf += chunk.toString("utf8");
        let idx: number;
        while ((idx = stderrBuf.indexOf("\n")) !== -1) {
          const line = stderrBuf.slice(0, idx);
          stderrBuf = stderrBuf.slice(idx + 1);
          handleLine(line, "stderr");
        }
      });

      proc.once("error", (err) => {
        finishError(new Error(`Failed to launch Tor: ${err.message}`));
      });

      proc.once("exit", (code, signal) => {
        if (stdoutBuf.trim()) handleLine(stdoutBuf, "stdout");
        if (stderrBuf.trim()) handleLine(stderrBuf, "stderr");

        if (!settled) {
          if (this.aborted) {
            finishError(new Error("Connection cancelled by user."));
          } else {
            const detail =
              recentErrors.length > 0
                ? ` (${recentErrors[recentErrors.length - 1]})`
                : "";
            finishError(
              new Error(
                `Tor exited unexpectedly (code ${code ?? "null"}, signal ${signal ?? "none"})${detail}`,
              ),
            );
          }
        } else {
          if (this.proc === proc) {
            this.proc = null;
            this.activePorts = null;
          }
          this.emit("exit", { code, signal });
        }
      });

      try {
        proc.stdin?.write(torrc, "utf8");
        proc.stdin?.end();
      } catch (err) {
        finishError(
          new Error(
            `Failed to write Tor configuration: ${(err as Error).message}`,
          ),
        );
      }
    });
  }

  private forceKillProcess(proc: ChildProcess | null): void {
    if (!proc) return;
    try {
      if (proc.exitCode === null && !proc.killed) {
        proc.kill("SIGKILL");
      }
    } catch {
      // Ignore kill errors on already-exited process
    }
  }

  async stop(controlClient?: TorControlClient | null): Promise<void> {
    this.aborted = true;
    const proc = this.proc;
    if (!proc) {
      this.activePorts = null;
      return;
    }

    if (proc.exitCode !== null) {
      this.proc = null;
      this.activePorts = null;
      return;
    }

    const waitExit = new Promise<void>((resolve) => {
      proc.once("exit", () => resolve());
    });

    if (controlClient) {
      try {
        await controlClient.shutdown();
      } catch {
        // Fallback to process termination below
      }
    }

    try {
      if (proc.exitCode === null) {
        proc.kill("SIGTERM");
      }
    } catch {
      // Ignore if process already closed
    }

    const exitedCleanly = await Promise.race([
      waitExit.then(() => true),
      new Promise<boolean>((resolve) => setTimeout(() => resolve(false), 3500)),
    ]);

    if (!exitedCleanly) {
      this.forceKillProcess(proc);
      await Promise.race([
        waitExit,
        new Promise<void>((resolve) => setTimeout(resolve, 1500)),
      ]);
    }

    if (this.proc === proc) {
      this.proc = null;
      this.activePorts = null;
    }
  }
}
