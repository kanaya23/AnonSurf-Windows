import { build } from "esbuild";
import path from "node:path";
import fs from "node:fs";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");

async function main() {
  fs.mkdirSync(path.join(rootDir, "dist/main"), { recursive: true });
  fs.mkdirSync(path.join(rootDir, "dist/preload"), { recursive: true });

  await Promise.all([
    build({
      entryPoints: [path.join(rootDir, "src/main/index.ts")],
      outfile: path.join(rootDir, "dist/main/index.js"),
      bundle: true,
      platform: "node",
      target: "node20",
      format: "cjs",
      external: ["electron"],
      sourcemap: false,
    }),
    build({
      entryPoints: [path.join(rootDir, "src/preload/index.ts")],
      outfile: path.join(rootDir, "dist/preload/index.js"),
      bundle: true,
      platform: "node",
      target: "node20",
      format: "cjs",
      external: ["electron"],
      sourcemap: false,
    }),
  ]);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
