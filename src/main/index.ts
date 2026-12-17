import { app, BrowserWindow, globalShortcut, powerMonitor } from "electron";
import path from "node:path";
import {
  resolveDataDir,
  resolveHelperPaths,
  resolveIconPath,
  resolveTorPaths,
} from "./config/paths";
import { SettingsStore } from "./config/settingsStore";
import { ConnectionManager } from "./core/connectionManager";
import {
  DryRunTorControlClient,
  DryRunTorController,
} from "./core/dryRunRuntime";
import { DryRunHelperClient } from "./helper/helperClient";
import { registerIpcHandlers } from "./ipc";
import { DryRunProxyAdapter } from "./proxy/proxyAdapter";
import {
  ProxyBackupStore,
  WindowsWinInetAdapter,
} from "./proxy/windowsProxyManager";
import { AppTray } from "./tray";

const isDryRun = process.env.ANONSURF_DRY_RUN === "1";
const isTestHidden = process.env.ANONSURF_TEST_HIDDEN === "1";

let mainWindow: BrowserWindow | null = null;
let manager: ConnectionManager | null = null;
let appTray: AppTray | null = null;
let isQuitting = false;
let isDisposing = false;

const gotSingleInstanceLock = isTestHidden
  ? true
  : app.requestSingleInstanceLock();

if (!gotSingleInstanceLock) {
  app.quit();
} else {
  app.on("second-instance", () => {
    if (mainWindow) {
      if (!mainWindow.isVisible()) mainWindow.show();
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.focus();
    }
  });
}

function createMainWindow(iconPath: string | null): BrowserWindow {
  const win = new BrowserWindow({
    width: 420,
    height: 640,
    minWidth: 380,
    minHeight: 560,
    frame: false,
    resizable: true,
    show: !isTestHidden,
    backgroundColor: "#101413",
    icon: iconPath ?? undefined,
    webPreferences: {
      preload: path.join(__dirname, "../preload/index.js"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  win.setMenuBarVisibility(false);

  const devUrl = process.env.VITE_DEV_SERVER_URL;
  if (devUrl) {
    void win.loadURL(devUrl);
  } else {
    void win.loadFile(path.join(__dirname, "../renderer/index.html"));
  }

  win.on("close", (ev) => {
    if (!isQuitting && !isTestHidden && manager?.getSettings().minimizeToTray) {
      ev.preventDefault();
      win.hide();
    }
  });

  win.on("closed", () => {
    mainWindow = null;
  });

  return win;
}

async function shutdownCleanly(): Promise<void> {
  if (isDisposing) return;
  isDisposing = true;
  if (!isTestHidden) {
    globalShortcut.unregisterAll();
  }
  if (manager) {
    try {
      await manager.dispose();
    } catch {
      // Best-effort cleanup
    }
  }
  appTray?.destroy();
}

app.whenReady().then(async () => {
  if (!gotSingleInstanceLock) return;

  const dataDir = resolveDataDir(() => app.getPath("userData"));
  const torPaths = resolveTorPaths(app.isPackaged);
  const helperPaths = resolveHelperPaths(app.isPackaged);
  const iconPath = resolveIconPath(app.isPackaged);

  const settingsStore = new SettingsStore(dataDir);
  const proxyBackupStore = new ProxyBackupStore(dataDir);
  const proxyAdapter = isDryRun
    ? new DryRunProxyAdapter()
    : new WindowsWinInetAdapter();

  let dryControl: DryRunTorControlClient | null = null;

  manager = new ConnectionManager({
    dataDir,
    torPaths,
    helperPaths,
    isPackaged: app.isPackaged,
    settingsStore,
    proxyAdapter,
    proxyBackupStore,
    dryRun: isDryRun,
    ...(isDryRun
      ? {
          createController: () => new DryRunTorController(),
          createControlClient: () => {
            dryControl = new DryRunTorControlClient();
            return dryControl;
          },
          createHelperClient: () => new DryRunHelperClient(),
          checkExitIp: async () =>
            dryControl
              ? dryControl.currentExit(settingsStore.get().exitCountry)
              : { ip: "185.220.101.42", isTor: true },
        }
      : {}),
  });

  await manager.recoverDirtyProxyOnStartup();

  mainWindow = createMainWindow(iconPath);

  const handleCloseButton = () => {
    if (!isTestHidden && manager?.getSettings().minimizeToTray) {
      mainWindow?.hide();
    } else {
      isQuitting = true;
      app.quit();
    }
  };

  registerIpcHandlers(manager, () => mainWindow, handleCloseButton);

  if (!isTestHidden) {
    powerMonitor.on("resume", () => {
      void manager?.onSystemResume();
    });

    appTray = new AppTray({
      iconPath,
      manager,
      onShowWindow: () => {
        if (!mainWindow) {
          mainWindow = createMainWindow(iconPath);
        }
        mainWindow.show();
        mainWindow.focus();
      },
      onQuitApp: () => {
        isQuitting = true;
        app.quit();
      },
    });
    appTray.init();
    manager.on("state", (snapshot) => {
      appTray?.update(snapshot);
      if (snapshot.phase === "connected" || snapshot.phase === "bootstrapping") {
        if (!globalShortcut.isRegistered("CommandOrControl+Shift+X")) {
          globalShortcut.register("CommandOrControl+Shift+X", () => {
            void manager?.panicDisconnect();
          });
        }
      } else if (globalShortcut.isRegistered("CommandOrControl+Shift+X")) {
        globalShortcut.unregister("CommandOrControl+Shift+X");
      }
    });
  }
});

app.on("before-quit", (ev) => {
  if (!isDisposing) {
    ev.preventDefault();
    isQuitting = true;
    void shutdownCleanly().finally(() => {
      app.exit(0);
    });
  }
});

app.on("window-all-closed", () => {
  if (isTestHidden || !manager?.getSettings().minimizeToTray) {
    isQuitting = true;
    app.quit();
  }
});

for (const sig of ["SIGINT", "SIGTERM"] as const) {
  process.on(sig, () => {
    isQuitting = true;
    void shutdownCleanly().finally(() => process.exit(0));
  });
}
