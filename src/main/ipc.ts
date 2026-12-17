import { BrowserWindow, clipboard, ipcMain } from "electron";
import { AppSettings } from "../shared/types";
import { ConnectionManager } from "./core/connectionManager";

export function registerIpcHandlers(
  manager: ConnectionManager,
  getWindow: () => BrowserWindow | null,
  onWindowCloseRequest: () => void,
): void {
  ipcMain.handle("anonsurf:getState", () => manager.getSnapshot());
  ipcMain.handle("anonsurf:getSettings", () => manager.getSettings());
  ipcMain.handle("anonsurf:updateSettings", (_ev, patch: Partial<AppSettings>) => {
    if (!patch || typeof patch !== "object" || Array.isArray(patch)) {
      throw new Error("Invalid settings payload.");
    }
    return manager.updateSettings(patch);
  });

  ipcMain.handle("anonsurf:connect", () => manager.connect());
  ipcMain.handle("anonsurf:disconnect", () => manager.disconnect());
  ipcMain.handle("anonsurf:cancel", () => manager.cancelConnect());
  ipcMain.handle("anonsurf:newIdentity", () => manager.rotateIdentity());
  ipcMain.handle("anonsurf:skipCurrentExit", () => manager.skipCurrentExit());
  ipcMain.handle("anonsurf:refreshIp", () => manager.refreshExitIp());
  ipcMain.handle("anonsurf:emergencyReset", () => manager.emergencyResetProxy());
  ipcMain.handle("anonsurf:pauseCaptivePortal", () => manager.pauseCaptivePortal());
  ipcMain.handle("anonsurf:resumeCaptivePortal", () => manager.resumeCaptivePortal());
  ipcMain.handle("anonsurf:runLeakAudit", () => manager.runLeakAudit());
  ipcMain.handle("anonsurf:getLogs", () => manager.getLogs());
  ipcMain.handle("anonsurf:clearLogs", () => {
    manager.clearLogs();
  });

  ipcMain.handle("anonsurf:copyText", (_ev, text: unknown) => {
    if (typeof text !== "string" || text.length > 65536) {
      return false;
    }
    clipboard.writeText(text);
    return true;
  });

  ipcMain.handle("anonsurf:windowMinimize", () => {
    getWindow()?.minimize();
  });

  ipcMain.handle("anonsurf:windowClose", () => {
    onWindowCloseRequest();
  });

  manager.on("state", (snapshot) => {
    const win = getWindow();
    if (win && !win.isDestroyed()) {
      win.webContents.send("anonsurf:stateChanged", snapshot);
    }
  });

  manager.on("log", (entry) => {
    const win = getWindow();
    if (win && !win.isDestroyed()) {
      win.webContents.send("anonsurf:logEntry", entry);
    }
  });
}
