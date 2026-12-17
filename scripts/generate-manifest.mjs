import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const resourcesDir = path.join(rootDir, "resources");

const TARGET_FILES = [
  "tor/win32/tor.exe",
  "tor/win32/pluggable_transports/lyrebird.exe",
  "helper/win32/wintun.dll",
  "helper/win32/anonsurf-helper.exe",
];

function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  hash.update(fs.readFileSync(filePath));
  return hash.digest("hex");
}

function main() {
  const files = {};
  for (const rel of TARGET_FILES) {
    const abs = path.join(resourcesDir, rel);
    if (!fs.existsSync(abs)) {
      throw new Error(`Missing resource for manifest: ${abs}`);
    }
    files[rel] = {
      sha256: sha256File(abs),
      size: fs.statSync(abs).size,
    };
  }

  const outPath = path.join(resourcesDir, "manifest.sha256.json");
  fs.writeFileSync(
    outPath,
    JSON.stringify({ generatedAt: new Date().toISOString(), files }, null, 2),
    "utf8",
  );
  console.log(`Generated ${outPath} (${Object.keys(files).length} entries)`);
}

main();
