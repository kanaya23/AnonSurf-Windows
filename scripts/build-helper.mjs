import { execSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");

const args = process.argv.slice(2);
const runTests = args.includes("--test");

function resolveRustLld() {
  const sysroot = execSync("rustc --print sysroot", { encoding: "utf8" }).trim();
  const candidate = path.join(
    sysroot,
    "lib",
    "rustlib",
    "x86_64-pc-windows-gnu",
    "bin",
    "rust-lld.exe",
  );
  if (!fs.existsSync(candidate)) {
    throw new Error(`rust-lld.exe not found at: ${candidate}`);
  }
  return candidate;
}

function main() {
  const rustLld = resolveRustLld();
  const env = {
    ...process.env,
    RUSTFLAGS: `-C link-self-contained=yes -C linker-flavor=ld.lld -C linker=${rustLld}`,
  };

  if (runTests) {
    const testRes = spawnSync(
      "cargo",
      ["test", "--manifest-path", path.join(rootDir, "helper/Cargo.toml")],
      { cwd: rootDir, env, stdio: "inherit" },
    );
    if (testRes.status !== 0) {
      process.exit(testRes.status ?? 1);
    }
  }

  const buildRes = spawnSync(
    "cargo",
    [
      "build",
      "--release",
      "--manifest-path",
      path.join(rootDir, "helper/Cargo.toml"),
    ],
    { cwd: rootDir, env, stdio: "inherit" },
  );
  if (buildRes.status !== 0) {
    process.exit(buildRes.status ?? 1);
  }

  const builtExe = path.join(
    rootDir,
    "helper/target/release/anonsurf-helper.exe",
  );
  const destDir = path.join(rootDir, "resources/helper/win32");
  fs.mkdirSync(destDir, { recursive: true });
  const destExe = path.join(destDir, "anonsurf-helper.exe");
  fs.copyFileSync(builtExe, destExe);
  console.log(`Staged ${destExe}`);
}

main();
