export type ConnectionPhase =
  | "disconnected"
  | "bootstrapping"
  | "connected"
  | "rotating"
  | "disconnecting"
  | "error";

export type ThemeMode = "system" | "light" | "dark";
export type ColorSeed = "teal" | "indigo" | "terracotta" | "plum";
export type AutoRotateMinutes = 0 | 10 | 30;
export type TunnelMode = "proxy" | "full_system";
export type BridgeMode = "off" | "snowflake" | "obfs4_builtin" | "custom";
export type SplitTunnelMode = "off" | "exclude" | "include";
export type HelperStatus = "idle" | "running" | "kill_switch" | "error";

export interface SplitTunnelConfig {
  mode: SplitTunnelMode;
  apps: string[];
}

export interface ActivePorts {
  socks: number;
  http: number;
  control: number;
  dns: number;
}

export interface CircuitInfo {
  id: string;
  status: string;
  relays: string[];
  exitFingerprint?: string | null;
}

export interface LeakCounters {
  dnsIntercepted: number;
  udpDropped: number;
  ipv6Blocked: number;
  tcpTorStreams: number;
  tcpDirectStreams: number;
}

export interface AuditCheckItem {
  id: string;
  label: string;
  status: "pass" | "warn" | "fail";
  detail: string;
}

export interface LeakAuditReport {
  timestamp: string;
  checks: AuditCheckItem[];
}

export interface ConnectionErrorInfo {
  code: string;
  message: string;
  recoveryAction: "retry" | "reset_proxy" | "check_ports";
}

export interface AppSettings {
  theme: ThemeMode;
  colorSeed: ColorSeed;
  exitCountry: string;
  proxyBypassList: string;
  autoRotateMinutes: AutoRotateMinutes;
  minimizeToTray: boolean;
  useAutoPorts: boolean;
  basePort: number;
  bridgesEnabled: boolean;
  bridges: string[];
  tunnelMode: TunnelMode;
  allowLan: boolean;
  allowTailscale: boolean;
  splitTunnelMode: SplitTunnelMode;
  splitTunnelApps: string[];
  bridgeMode: BridgeMode;
  ephemeralMode: boolean;
}

export interface ConnectionSnapshot {
  phase: ConnectionPhase;
  bootstrapPercent: number;
  bootstrapSummary: string;
  exitIp: string | null;
  exitCountryCode: string | null;
  exitCountryName: string | null;
  isTorVerified: boolean;
  connectedAt: number | null;
  bytesRead: number;
  bytesWritten: number;
  activePorts: ActivePorts | null;
  torVersion: string | null;
  circuits: CircuitInfo[];
  error: ConnectionErrorInfo | null;
  newNymCooldownSec: number;
  dryRun: boolean;
  activeMode: TunnelMode;
  killSwitchEngaged: boolean;
  clockSkewWarning: string | null;
  captivePortalDetected: boolean;
  torBinaryVerified: boolean;
  excludedExitsCount: number;
  currentExitFingerprint: string | null;
  leakCounters: LeakCounters;
  helperStatus: HelperStatus;
}

export interface DiagnosticLogEntry {
  timestamp: string;
  level: "info" | "warn" | "error";
  source: "tor" | "proxy" | "control" | "helper" | "app";
  message: string;
}

export interface ToastPayload {
  message: string;
  tone?: "neutral" | "error";
}

export interface CountryOption {
  code: string;
  name: string;
}

export const EXIT_COUNTRIES: CountryOption[] = [
  { code: "", name: "Automatic (Fastest)" },
  { code: "at", name: "Austria" },
  { code: "be", name: "Belgium" },
  { code: "ca", name: "Canada" },
  { code: "ch", name: "Switzerland" },
  { code: "cz", name: "Czechia" },
  { code: "de", name: "Germany" },
  { code: "dk", name: "Denmark" },
  { code: "es", name: "Spain" },
  { code: "fi", name: "Finland" },
  { code: "fr", name: "France" },
  { code: "gb", name: "United Kingdom" },
  { code: "is", name: "Iceland" },
  { code: "jp", name: "Japan" },
  { code: "lu", name: "Luxembourg" },
  { code: "nl", name: "Netherlands" },
  { code: "no", name: "Norway" },
  { code: "pl", name: "Poland" },
  { code: "ro", name: "Romania" },
  { code: "se", name: "Sweden" },
  { code: "sg", name: "Singapore" },
  { code: "us", name: "United States" },
];

export function getCountryName(code: string | null | undefined): string | null {
  if (!code) return null;
  const normalized = code.trim().toLowerCase();
  const match = EXIT_COUNTRIES.find((c) => c.code === normalized);
  if (match && match.code) return match.name;
  return normalized.toUpperCase();
}
