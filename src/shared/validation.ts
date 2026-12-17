import {
  AppSettings,
  AutoRotateMinutes,
  ColorSeed,
  ThemeMode,
} from "./types";

export const DEFAULT_PROXY_BYPASS =
  "<local>;localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;169.254.*;100.64.*;[::1]";

export const DEFAULT_BASE_PORT = 10080;

export const DEFAULT_SETTINGS: AppSettings = {
  theme: "system",
  colorSeed: "teal",
  exitCountry: "",
  proxyBypassList: DEFAULT_PROXY_BYPASS,
  autoRotateMinutes: 0,
  minimizeToTray: true,
  useAutoPorts: true,
  basePort: DEFAULT_BASE_PORT,
  bridgesEnabled: false,
  bridges: [],
};

const VALID_THEMES = new Set<ThemeMode>(["system", "light", "dark"]);
const VALID_SEEDS = new Set<ColorSeed>(["teal", "indigo", "terracotta", "plum"]);
const VALID_ROTATES = new Set<AutoRotateMinutes>([0, 10, 30]);

export function validatePort(port: unknown): number {
  const num = typeof port === "number" ? port : Number(port);
  if (!Number.isInteger(num) || num < 1024 || num > 65530) {
    throw new Error("Base port must be an integer between 1024 and 65530.");
  }
  return num;
}

export function validateCountryCode(code: unknown): string {
  if (typeof code !== "string") {
    throw new Error("Exit country must be a string.");
  }
  const trimmed = code.trim().toLowerCase();
  if (trimmed === "") return "";
  if (!/^[a-z]{2}$/.test(trimmed)) {
    throw new Error("Exit country code must be a 2-letter ISO code or empty.");
  }
  return trimmed;
}

export function sanitizeBypassList(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new Error("Proxy bypass list must be a string.");
  }
  const trimmed = raw.trim();
  if (trimmed.length > 4096) {
    throw new Error("Proxy bypass list is too long (max 4096 characters).");
  }
  // Allow hostnames, wildcards, IPv6 brackets, colons, dots, dashes, underscores, semicolons, slashes, and <local>
  if (/[\r\n"'`$;&|]/.test(trimmed.replace(/;/g, ""))) {
    throw new Error("Proxy bypass list contains invalid control or shell characters.");
  }
  if (!/^[a-zA-Z0-9.*:;[\]<>/_\-\s]*$/.test(trimmed)) {
    throw new Error("Proxy bypass list contains unsupported characters.");
  }
  const entries = trimmed
    .split(";")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  return entries.join(";");
}

const BRIDGE_LINE_PATTERN =
  /^(obfs4|webtunnel|snowflake|meek_lite|scramblesuit|[0-9]{1,3}(?:\.[0-9]{1,3}){3}:[0-9]{1,5}|\[[0-9a-fA-F:]+\]:[0-9]{1,5})\s+\S+/;

export function sanitizeBridgeLines(lines: unknown): string[] {
  if (!Array.isArray(lines)) {
    throw new Error("Bridges must be an array of strings.");
  }
  const result: string[] = [];
  for (const item of lines) {
    if (typeof item !== "string") continue;
    let clean = item.replace(/[\r\n\0\t]/g, " ").trim();
    if (!clean) continue;
    if (clean.toLowerCase().startsWith("bridge ")) {
      clean = clean.slice(7).trim();
    }
    if (clean.length > 512) {
      throw new Error("Bridge line exceeds maximum length.");
    }
    if (!BRIDGE_LINE_PATTERN.test(clean)) {
      throw new Error(`Invalid bridge line format: "${clean.slice(0, 40)}"`);
    }
    // Reject obvious torrc directive smuggling or quotes
    if (/["\\`$;|]/.test(clean)) {
      throw new Error("Bridge line contains disallowed characters.");
    }
    result.push(clean);
  }
  if (result.length > 32) {
    throw new Error("Maximum of 32 bridge lines supported.");
  }
  return result;
}

export function validateSettingsPatch(
  current: AppSettings,
  patch: Partial<AppSettings>,
): AppSettings {
  const next: AppSettings = { ...current };

  if (patch.theme !== undefined) {
    if (!VALID_THEMES.has(patch.theme)) {
      throw new Error("Invalid theme mode.");
    }
    next.theme = patch.theme;
  }

  if (patch.colorSeed !== undefined) {
    if (!VALID_SEEDS.has(patch.colorSeed)) {
      throw new Error("Invalid color seed.");
    }
    next.colorSeed = patch.colorSeed;
  }

  if (patch.exitCountry !== undefined) {
    next.exitCountry = validateCountryCode(patch.exitCountry);
  }

  if (patch.proxyBypassList !== undefined) {
    next.proxyBypassList = sanitizeBypassList(patch.proxyBypassList);
  }

  if (patch.autoRotateMinutes !== undefined) {
    if (!VALID_ROTATES.has(patch.autoRotateMinutes)) {
      throw new Error("Auto-rotate interval must be 0, 10, or 30 minutes.");
    }
    next.autoRotateMinutes = patch.autoRotateMinutes;
  }

  if (patch.minimizeToTray !== undefined) {
    if (typeof patch.minimizeToTray !== "boolean") {
      throw new Error("minimizeToTray must be a boolean.");
    }
    next.minimizeToTray = patch.minimizeToTray;
  }

  if (patch.useAutoPorts !== undefined) {
    if (typeof patch.useAutoPorts !== "boolean") {
      throw new Error("useAutoPorts must be a boolean.");
    }
    next.useAutoPorts = patch.useAutoPorts;
  }

  if (patch.basePort !== undefined) {
    next.basePort = validatePort(patch.basePort);
  }

  if (patch.bridgesEnabled !== undefined) {
    if (typeof patch.bridgesEnabled !== "boolean") {
      throw new Error("bridgesEnabled must be a boolean.");
    }
    next.bridgesEnabled = patch.bridgesEnabled;
  }

  if (patch.bridges !== undefined) {
    next.bridges = sanitizeBridgeLines(patch.bridges);
  }

  return next;
}

export function coerceSettings(raw: unknown): AppSettings {
  if (!raw || typeof raw !== "object") {
    return { ...DEFAULT_SETTINGS };
  }
  const obj = raw as Record<string, unknown>;
  const safe: AppSettings = { ...DEFAULT_SETTINGS };

  if (typeof obj.theme === "string" && VALID_THEMES.has(obj.theme as ThemeMode)) {
    safe.theme = obj.theme as ThemeMode;
  }
  if (
    typeof obj.colorSeed === "string" &&
    VALID_SEEDS.has(obj.colorSeed as ColorSeed)
  ) {
    safe.colorSeed = obj.colorSeed as ColorSeed;
  }
  try {
    if (typeof obj.exitCountry === "string") {
      safe.exitCountry = validateCountryCode(obj.exitCountry);
    }
  } catch {
    safe.exitCountry = DEFAULT_SETTINGS.exitCountry;
  }
  try {
    if (typeof obj.proxyBypassList === "string") {
      safe.proxyBypassList = sanitizeBypassList(obj.proxyBypassList);
    }
  } catch {
    safe.proxyBypassList = DEFAULT_SETTINGS.proxyBypassList;
  }
  if (
    typeof obj.autoRotateMinutes === "number" &&
    VALID_ROTATES.has(obj.autoRotateMinutes as AutoRotateMinutes)
  ) {
    safe.autoRotateMinutes = obj.autoRotateMinutes as AutoRotateMinutes;
  }
  if (typeof obj.minimizeToTray === "boolean") {
    safe.minimizeToTray = obj.minimizeToTray;
  }
  if (typeof obj.useAutoPorts === "boolean") {
    safe.useAutoPorts = obj.useAutoPorts;
  }
  try {
    if (obj.basePort !== undefined) {
      safe.basePort = validatePort(obj.basePort);
    }
  } catch {
    safe.basePort = DEFAULT_SETTINGS.basePort;
  }
  if (typeof obj.bridgesEnabled === "boolean") {
    safe.bridgesEnabled = obj.bridgesEnabled;
  }
  try {
    if (Array.isArray(obj.bridges)) {
      safe.bridges = sanitizeBridgeLines(obj.bridges);
    }
  } catch {
    safe.bridges = [];
  }

  return safe;
}
