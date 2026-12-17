import fs from "node:fs";
import path from "node:path";

export interface TorResourcePaths {
  torBinaryPath: string;
  lyrebirdPath: string | null;
  geoipPath: string | null;
  geoip6Path: string | null;
  ptConfigPath: string | null;
}

export interface HelperResourcePaths {
  helperBinaryPath: string;
  wintunDllPath: string;
  manifestPath: string;
}

function isDirWritable(dirPath: string): boolean {
  try {
    fs.mkdirSync(dirPath, { recursive: true });
    const probeFile = path.join(dirPath, `.write-test-${process.pid}`);
    fs.writeFileSync(probeFile, "ok", "utf8");
    fs.unlinkSync(probeFile);
    return true;
  } catch {
    return false;
  }
}

export function resolveDataDir(
  getUserDataFallback?: () => string,
  env: NodeJS.ProcessEnv = process.env,
): string {
  const explicitDir = env.ANONSURF_DATA_DIR?.trim();
  if (explicitDir) {
    fs.mkdirSync(explicitDir, { recursive: true });
    return path.resolve(explicitDir);
  }

  const portableDir = env.PORTABLE_EXECUTABLE_DIR?.trim();
  if (portableDir) {
    const candidate = path.join(portableDir, "anonsurf-data");
    if (isDirWritable(candidate)) {
      return candidate;
    }
  }

  const fallback = getUserDataFallback
    ? getUserDataFallback()
    : path.join(process.cwd(), "anonsurf-data");
  fs.mkdirSync(fallback, { recursive: true });
  return path.resolve(fallback);
}

export function resolveResourcesBaseDir(isPackaged: boolean): string {
  if (isPackaged && process.resourcesPath) {
    return process.resourcesPath;
  }
  return path.resolve(process.cwd(), "resources");
}

export function resolveTorPaths(
  isPackaged: boolean,
  platform: NodeJS.Platform = process.platform,
): TorResourcePaths {
  const baseDir = resolveResourcesBaseDir(isPackaged);
  const folder = platform === "win32" ? "win32" : "linux";
  const torDir = path.join(baseDir, "tor", folder);
  const torBinName = platform === "win32" ? "tor.exe" : "tor";
  const torBinaryPath = path.join(torDir, torBinName);

  const lyrebirdName = platform === "win32" ? "lyrebird.exe" : "lyrebird";
  const lyrebirdCandidate = path.join(
    torDir,
    "pluggable_transports",
    lyrebirdName,
  );
  const ptConfigCandidate = path.join(
    torDir,
    "pluggable_transports",
    "pt_config.json",
  );
  const geoipCandidate = path.join(torDir, "geoip");
  const geoip6Candidate = path.join(torDir, "geoip6");

  return {
    torBinaryPath,
    lyrebirdPath: fs.existsSync(lyrebirdCandidate) ? lyrebirdCandidate : null,
    geoipPath: fs.existsSync(geoipCandidate) ? geoipCandidate : null,
    geoip6Path: fs.existsSync(geoip6Candidate) ? geoip6Candidate : null,
    ptConfigPath: fs.existsSync(ptConfigCandidate) ? ptConfigCandidate : null,
  };
}

export function resolveHelperPaths(isPackaged: boolean): HelperResourcePaths {
  const baseDir = resolveResourcesBaseDir(isPackaged);
  const helperDir = path.join(baseDir, "helper", "win32");
  return {
    helperBinaryPath: path.join(helperDir, "anonsurf-helper.exe"),
    wintunDllPath: path.join(helperDir, "wintun.dll"),
    manifestPath: path.join(baseDir, "manifest.sha256.json"),
  };
}

export function resolveIconPath(isPackaged: boolean): string | null {
  const baseDir = resolveResourcesBaseDir(isPackaged);
  const iconPath = path.join(baseDir, "icons", "app.ico");
  return fs.existsSync(iconPath) ? iconPath : null;
}
