import React, { useCallback, useEffect, useState } from "react";
import {
  AppSettings,
  ConnectionSnapshot,
  DiagnosticLogEntry,
  ToastPayload,
  TunnelMode,
} from "../shared/types";
import { DEFAULT_SETTINGS } from "../shared/validation";
import { ConnectionView } from "./components/ConnectionView";
import { DiagnosticsSheet } from "./components/DiagnosticsSheet";
import { RegionPicker } from "./components/RegionPicker";
import { SettingsSheet } from "./components/SettingsSheet";
import { Snackbar } from "./components/Snackbar";
import { ActiveSheet, TopAppBar } from "./components/TopAppBar";

const INITIAL_SNAPSHOT: ConnectionSnapshot = {
  phase: "disconnected",
  bootstrapPercent: 0,
  bootstrapSummary: "",
  exitIp: null,
  exitCountryCode: null,
  exitCountryName: null,
  isTorVerified: false,
  connectedAt: null,
  bytesRead: 0,
  bytesWritten: 0,
  activePorts: null,
  torVersion: null,
  circuits: [],
  error: null,
  newNymCooldownSec: 0,
  dryRun: false,
  activeMode: "proxy",
  killSwitchEngaged: false,
  clockSkewWarning: null,
  captivePortalDetected: false,
  torBinaryVerified: true,
  excludedExitsCount: 0,
  currentExitFingerprint: null,
  leakCounters: {
    dnsIntercepted: 0,
    udpDropped: 0,
    ipv6Blocked: 0,
    tcpTorStreams: 0,
    tcpDirectStreams: 0,
  },
  helperStatus: "idle",
};

function resolveEffectiveTheme(mode: AppSettings["theme"]): "light" | "dark" {
  if (mode === "light" || mode === "dark") return mode;
  return window.matchMedia("(prefers-color-scheme: dark)").matches
    ? "dark"
    : "light";
}

export const App: React.FC = () => {
  const [snapshot, setSnapshot] = useState<ConnectionSnapshot>(INITIAL_SNAPSHOT);
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS);
  const [logs, setLogs] = useState<DiagnosticLogEntry[]>([]);
  const [activeSheet, setActiveSheet] = useState<ActiveSheet>("main");
  const [regionPickerOpen, setRegionPickerOpen] = useState(false);
  const [toast, setToast] = useState<ToastPayload | null>(null);

  const showToast = useCallback(
    (message: string, tone: "neutral" | "error" = "neutral") => {
      setToast({ message, tone });
    },
    [],
  );

  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(null), 3500);
    return () => clearTimeout(timer);
  }, [toast]);

  useEffect(() => {
    const applyThemeAttrs = () => {
      const resolved = resolveEffectiveTheme(settings.theme);
      document.documentElement.setAttribute("data-theme", resolved);
      document.documentElement.setAttribute("data-seed", settings.colorSeed);
    };
    applyThemeAttrs();

    if (settings.theme !== "system") return;
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    media.addEventListener("change", applyThemeAttrs);
    return () => media.removeEventListener("change", applyThemeAttrs);
  }, [settings.theme, settings.colorSeed]);

  useEffect(() => {
    let mounted = true;

    Promise.all([
      window.anonsurf.getState(),
      window.anonsurf.getSettings(),
      window.anonsurf.getLogs(),
    ])
      .then(([initialState, initialSettings, initialLogs]) => {
        if (!mounted) return;
        setSnapshot(initialState);
        setSettings(initialSettings);
        setLogs(initialLogs);
      })
      .catch((err) => {
        if (mounted) showToast((err as Error).message, "error");
      });

    const unsubState = window.anonsurf.onStateChanged((next) => {
      if (mounted) setSnapshot(next);
    });
    const unsubLog = window.anonsurf.onLogEntry((entry) => {
      if (mounted) {
        setLogs((prev) => [...prev.slice(-299), entry]);
      }
    });
    const unsubToast = window.anonsurf.onToast((payload) => {
      if (mounted) setToast(payload);
    });

    return () => {
      mounted = false;
      unsubState();
      unsubLog();
      unsubToast();
    };
  }, [showToast]);

  const handleUpdateSettings = async (patch: Partial<AppSettings>) => {
    try {
      const next = await window.anonsurf.updateSettings(patch);
      setSettings(next);
    } catch (err) {
      showToast((err as Error).message, "error");
    }
  };

  const handleCopyIp = async (ip: string) => {
    await window.anonsurf.copyText(ip);
    showToast(`Copied ${ip}`);
  };

  const handleCopyReport = async () => {
    const lines = [
      `Phase: ${snapshot.phase}`,
      `Mode: ${snapshot.activeMode}`,
      `Helper: ${snapshot.helperStatus}`,
      `Tor Version: ${snapshot.torVersion ?? "Not running"}`,
      `Ports: ${snapshot.activePorts ? JSON.stringify(snapshot.activePorts) : "Inactive"}`,
      "--- Logs ---",
      ...logs.map((l) => `[${l.timestamp}] [${l.source}] [${l.level}] ${l.message}`),
    ];
    await window.anonsurf.copyText(lines.join("\n"));
    showToast("Copied diagnostics report");
  };

  const handleClearLogs = async () => {
    await window.anonsurf.clearLogs();
    setLogs([]);
    showToast("Cleared event logs");
  };

  const handleEmergencyReset = async () => {
    const next = await window.anonsurf.emergencyReset();
    setSnapshot(next);
    showToast("Windows system proxy reset to direct connection");
  };

  const handleRegionSelect = async (code: string) => {
    await handleUpdateSettings({ exitCountry: code });
    if (snapshot.phase === "connected" || snapshot.phase === "rotating") {
      showToast("Switching exit region...");
    }
  };

  const handleModeChange = async (mode: TunnelMode) => {
    await handleUpdateSettings({ tunnelMode: mode });
  };

  return (
    <div className="app-shell">
      <TopAppBar
        activeSheet={activeSheet}
        onNavigate={setActiveSheet}
        onMinimize={() => void window.anonsurf.windowMinimize()}
        onClose={() => void window.anonsurf.windowClose()}
      />

      <main className="main-content">
        {activeSheet === "main" && (
          <ConnectionView
            snapshot={snapshot}
            settings={settings}
            onConnect={() => void window.anonsurf.connect()}
            onCancel={() => void window.anonsurf.cancel()}
            onDisconnect={() => void window.anonsurf.disconnect()}
            onNewIdentity={() => void window.anonsurf.newIdentity()}
            onSkipExit={() => void window.anonsurf.skipCurrentExit()}
            onCopyIp={(ip) => void handleCopyIp(ip)}
            onEmergencyReset={() => void handleEmergencyReset()}
            onPauseCaptivePortal={() => void window.anonsurf.pauseCaptivePortal()}
            onResumeCaptivePortal={() => void window.anonsurf.resumeCaptivePortal()}
            onChangeMode={(mode) => void handleModeChange(mode)}
            onOpenRegionPicker={() => setRegionPickerOpen(true)}
          />
        )}

        {activeSheet === "settings" && (
          <SettingsSheet
            settings={settings}
            onUpdateSettings={handleUpdateSettings}
            onOpenRegionPicker={() => setRegionPickerOpen(true)}
            onEmergencyReset={handleEmergencyReset}
          />
        )}

        {activeSheet === "diagnostics" && (
          <DiagnosticsSheet
            snapshot={snapshot}
            logs={logs}
            onCopyReport={() => void handleCopyReport()}
            onClearLogs={() => void handleClearLogs()}
            onRunLeakAudit={() => window.anonsurf.runLeakAudit()}
          />
        )}
      </main>

      <RegionPicker
        open={regionPickerOpen}
        selectedCode={settings.exitCountry}
        onSelect={(code) => void handleRegionSelect(code)}
        onClose={() => setRegionPickerOpen(false)}
      />

      <Snackbar toast={toast} />
    </div>
  );
};
