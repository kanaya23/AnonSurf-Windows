import net from "node:net";
import tls from "node:tls";

export interface ExitIpResult {
  ip: string;
  isTor: boolean;
}

export interface IpCheckOptions {
  httpProxyHost?: string;
  httpProxyPort: number;
  targetHost?: string;
  targetPort?: number;
  targetPath?: string;
  timeoutMs?: number;
  /** Allows plain HTTP after CONNECT in loopback unit tests */
  useTls?: boolean;
}

export function checkExitIpViaTorHttpTunnel(
  options: IpCheckOptions,
): Promise<ExitIpResult> {
  const proxyHost = options.httpProxyHost ?? "127.0.0.1";
  const proxyPort = options.httpProxyPort;
  const targetHost = options.targetHost ?? "check.torproject.org";
  const targetPort = options.targetPort ?? 443;
  const targetPath = options.targetPath ?? "/api/ip";
  const timeoutMs = options.timeoutMs ?? 15_000;
  const useTls = options.useTls ?? true;

  return new Promise<ExitIpResult>((resolve, reject) => {
    const rawSocket = net.createConnection({ host: proxyHost, port: proxyPort });
    let activeSocket: net.Socket | tls.TLSSocket = rawSocket;
    let settled = false;

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      activeSocket.destroy();
      rawSocket.destroy();
      reject(err);
    };

    const timer = setTimeout(() => {
      fail(new Error("Exit IP verification timed out."));
    }, timeoutMs);

    rawSocket.once("error", (err) => fail(err));

    rawSocket.once("connect", () => {
      const connectReq =
        `CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\n` +
        `Host: ${targetHost}:${targetPort}\r\n` +
        `Connection: close\r\n\r\n`;
      rawSocket.write(connectReq);

      let connectBuf = "";
      const onConnectData = (chunk: Buffer) => {
        connectBuf += chunk.toString("latin1");
        const headerEnd = connectBuf.indexOf("\r\n\r\n");
        if (headerEnd === -1) {
          if (connectBuf.length > 8192) {
            fail(new Error("Proxy CONNECT response header too large."));
          }
          return;
        }

        rawSocket.off("data", onConnectData);
        const statusLine = connectBuf.slice(0, connectBuf.indexOf("\r\n"));
        if (!/^HTTP\/1\.[01] 200\b/.test(statusLine)) {
          fail(new Error(`Tor HTTP tunnel rejected CONNECT: ${statusLine}`));
          return;
        }

        const sendHttpGet = (sock: net.Socket | tls.TLSSocket) => {
          activeSocket = sock;
          let responseBuf = Buffer.alloc(0);

          sock.on("data", (d: Buffer) => {
            responseBuf = Buffer.concat([responseBuf, d]);
          });

          sock.once("error", (err) => fail(err));
          sock.once("end", () => {
            if (settled) return;
            try {
              const rawText = responseBuf.toString("utf8");
              const splitIdx = rawText.indexOf("\r\n\r\n");
              if (splitIdx === -1) {
                throw new Error("Malformed HTTP response from exit IP check.");
              }
              const headerPart = rawText.slice(0, splitIdx).toLowerCase();
              let bodyPart = rawText.slice(splitIdx + 4);
              if (headerPart.includes("transfer-encoding: chunked")) {
                bodyPart = decodeChunkedBody(bodyPart);
              }
              const parsed = JSON.parse(bodyPart.trim()) as {
                IP?: string;
                IsTor?: boolean;
              };
              if (!parsed.IP || typeof parsed.IsTor !== "boolean") {
                throw new Error("Unexpected exit IP payload format.");
              }
              settled = true;
              clearTimeout(timer);
              sock.destroy();
              resolve({ ip: parsed.IP, isTor: parsed.IsTor });
            } catch (err) {
              fail(err as Error);
            }
          });

          const req =
            `GET ${targetPath} HTTP/1.1\r\n` +
            `Host: ${targetHost}\r\n` +
            `Accept: application/json\r\n` +
            `Connection: close\r\n\r\n`;
          sock.write(req);
        };

        if (useTls) {
          const tlsSock = tls.connect({
            socket: rawSocket,
            servername: targetHost,
          });
          tlsSock.once("error", (err) => fail(err));
          tlsSock.once("secureConnect", () => sendHttpGet(tlsSock));
        } else {
          sendHttpGet(rawSocket);
        }
      };

      rawSocket.on("data", onConnectData);
    });
  });
}

function decodeChunkedBody(raw: string): string {
  let cursor = 0;
  let out = "";
  while (cursor < raw.length) {
    const lineEnd = raw.indexOf("\r\n", cursor);
    if (lineEnd === -1) break;
    const sizeHex = raw.slice(cursor, lineEnd).split(";")[0].trim();
    const size = parseInt(sizeHex, 16);
    if (!Number.isFinite(size) || size <= 0) break;
    const start = lineEnd + 2;
    out += raw.slice(start, start + size);
    cursor = start + size + 2;
  }
  return out;
}
