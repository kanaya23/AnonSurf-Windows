import { Menu, Tray, nativeImage } from "electron";
import { ConnectionSnapshot } from "../shared/types";
import { ConnectionManager } from "./core/connectionManager";

export class AppTray {
  private tray: Tray | null = null;
  private readonly iconPath: string | null;
  private readonly manager: ConnectionManager;
  private readonly onShowWindow: () => void;
  private readonly onQuitApp: () => void;

  constructor(options: {
    iconPath: string | null;
    manager: ConnectionManager;
    onShowWindow: () => void;
    onQuitApp: () => void;
  }) {
    this.iconPath = options.iconPath;
    this.manager = options.manager;
    this.onShowWindow = options.onShowWindow;
    this.onQuitApp = options.onQuitApp;
  }

  init(): void {
    if (this.tray) return;
    const icon = this.iconPath
      ? nativeImage.createFromPath(this.iconPath)
      : nativeImage.createEmpty();
    this.tray = new Tray(icon);
    this.tray.setToolTip("AnonSurf");
    this.tray.on("click", () => this.onShowWindow());
    this.update(this.manager.getSnapshot());
  }

  update(snapshot: ConnectionSnapshot): void {
    if (!this.tray) return;

    const statusLabel =
      snapshot.phase === "connected"
        ? `Protected via Tor${snapshot.exitIp ? ` (${snapshot.exitIp})` : ""}`
        : snapshot.phase === "bootstrapping"
          ? `Connecting (${snapshot.bootstrapPercent}%)`
          : "Disconnected";

    this.tray.setToolTip(`AnonSurf: ${statusLabel}`);

    const menu = Menu.buildFromTemplate([
      {
        label: "Show AnonSurf",
        click: () => this.onShowWindow(),
      },
      { type: "separator" },
      snapshot.phase === "connected" || snapshot.phase === "rotating"
        ? {
            label: "Disconnect",
            click: () => void this.manager.disconnect(),
          }
        : snapshot.phase === "bootstrapping"
          ? {
              label: "Cancel connection",
              click: () => void this.manager.cancelConnect(),
            }
          : {
              label: "Connect to Tor",
              click: () => void this.manager.connect(),
            },
      {
        label: "New identity",
        enabled: snapshot.phase === "connected" && snapshot.newNymCooldownSec === 0,
        click: () => void this.manager.rotateIdentity(),
      },
      {
        label: "Panic disconnect",
        enabled: snapshot.phase === "connected" || snapshot.phase === "bootstrapping",
        click: () => void this.manager.panicDisconnect(),
      },
      { type: "separator" },
      {
        label: "Quit & Disconnect",
        click: () => this.onQuitApp(),
      },
    ]);

    this.tray.setContextMenu(menu);
  }

  destroy(): void {
    if (this.tray) {
      this.tray.destroy();
      this.tray = null;
    }
  }
}
