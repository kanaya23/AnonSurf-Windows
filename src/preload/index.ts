import { contextBridge, ipcRenderer } from "electron";
import { AnonSurfApi } from "../shared/api";
import {
  AppSettings,
  ConnectionSnapshot,
  DiagnosticLogEntry,
  LeakAuditReport,
  ToastPayload,
} from "../shared/types";

const api: AnonSurfApi = {
  getState: () => ipcRenderer.invoke("anonsurf:getState"),
  getSettings: () => ipcRenderer.invoke("anonsurf:getSettings"),
  updateSettings: (patch: Partial<AppSettings>) =>
    ipcRenderer.invoke("anonsurf:updateSettings", patch),
  connect: () => ipcRenderer.invoke("anonsurf:connect"),
  disconnect: () => ipcRenderer.invoke("anonsurf:disconnect"),
  cancel: () => ipcRenderer.invoke("anonsurf:cancel"),
  newIdentity: () => ipcRenderer.invoke("anonsurf:newIdentity"),
  skipCurrentExit: () => ipcRenderer.invoke("anonsurf:skipCurrentExit"),
  refreshIp: () => ipcRenderer.invoke("anonsurf:refreshIp"),
  emergencyReset: () => ipcRenderer.invoke("anonsurf:emergencyReset"),
  pauseCaptivePortal: () => ipcRenderer.invoke("anonsurf:pauseCaptivePortal"),
  resumeCaptivePortal: () => ipcRenderer.invoke("anonsurf:resumeCaptivePortal"),
  runLeakAudit: (): Promise<LeakAuditReport> =>
    ipcRenderer.invoke("anonsurf:runLeakAudit"),
  getLogs: () => ipcRenderer.invoke("anonsurf:getLogs"),
  clearLogs: () => ipcRenderer.invoke("anonsurf:clearLogs"),
  copyText: (text: string) => ipcRenderer.invoke("anonsurf:copyText", text),
  windowMinimize: () => ipcRenderer.invoke("anonsurf:windowMinimize"),
  windowClose: () => ipcRenderer.invoke("anonsurf:windowClose"),

  onStateChanged: (cb) => {
    const handler = (_ev: unknown, snapshot: ConnectionSnapshot) => cb(snapshot);
    ipcRenderer.on("anonsurf:stateChanged", handler);
    return () => ipcRenderer.removeListener("anonsurf:stateChanged", handler);
  },

  onLogEntry: (cb) => {
    const handler = (_ev: unknown, entry: DiagnosticLogEntry) => cb(entry);
    ipcRenderer.on("anonsurf:logEntry", handler);
    return () => ipcRenderer.removeListener("anonsurf:logEntry", handler);
  },

  onToast: (cb) => {
    const handler = (_ev: unknown, payload: ToastPayload) => cb(payload);
    ipcRenderer.on("anonsurf:toast", handler);
    return () => ipcRenderer.removeListener("anonsurf:toast", handler);
  },
};

contextBridge.exposeInMainWorld("anonsurf", api);
