import { build } from "esbuild";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const outDir = fs.mkdtempSync(path.join(os.tmpdir(), "anonsurf-live-bundle-"));
const outfile = path.join(outDir, "test-live-tor.cjs");

try {
  await build({
    entryPoints: [path.join(rootDir, "scripts/test-live-tor.ts")],
    outfile,
    bundle: true,
    platform: "node",
    target: "node20",
    format: "cjs",
  });

  const res = spawnSync(process.execPath, [outfile], {
    cwd: rootDir,
    stdio: "inherit",
  });
  process.exitCode = res.status ?? 1;
} finally {
  fs.rmSync(outDir, { recursive: true, force: true });
}
