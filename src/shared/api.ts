import {
  AppSettings,
  ConnectionSnapshot,
  DiagnosticLogEntry,
  LeakAuditReport,
  ToastPayload,
} from "./types";

export interface AnonSurfApi {
  getState: () => Promise<ConnectionSnapshot>;
  getSettings: () => Promise<AppSettings>;
  updateSettings: (patch: Partial<AppSettings>) => Promise<AppSettings>;
  connect: () => Promise<ConnectionSnapshot>;
  disconnect: () => Promise<ConnectionSnapshot>;
  cancel: () => Promise<ConnectionSnapshot>;
  newIdentity: () => Promise<ConnectionSnapshot>;
  skipCurrentExit: () => Promise<ConnectionSnapshot>;
  refreshIp: () => Promise<ConnectionSnapshot>;
  emergencyReset: () => Promise<ConnectionSnapshot>;
  pauseCaptivePortal: () => Promise<ConnectionSnapshot>;
  resumeCaptivePortal: () => Promise<ConnectionSnapshot>;
  runLeakAudit: () => Promise<LeakAuditReport>;
  getLogs: () => Promise<DiagnosticLogEntry[]>;
  clearLogs: () => Promise<void>;
  copyText: (text: string) => Promise<boolean>;
  windowMinimize: () => Promise<void>;
  windowClose: () => Promise<void>;
  onStateChanged: (cb: (snapshot: ConnectionSnapshot) => void) => () => void;
  onLogEntry: (cb: (entry: DiagnosticLogEntry) => void) => () => void;
  onToast: (cb: (payload: ToastPayload) => void) => () => void;
}
