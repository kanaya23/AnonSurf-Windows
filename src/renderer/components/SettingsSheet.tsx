import React, { useEffect, useState } from "react";
import {
  AppSettings,
  AutoRotateMinutes,
  BridgeMode,
  ColorSeed,
  EXIT_COUNTRIES,
  SplitTunnelMode,
  ThemeMode,
} from "../../shared/types";
import {
  DEFAULT_PROXY_BYPASS,
  sanitizeBridgeLines,
  sanitizeBypassList,
  sanitizeSplitTunnelApps,
  validatePort,
} from "../../shared/validation";
import { CheckIcon, ChevronRightIcon } from "./Icons";

interface SettingsSheetProps {
  settings: AppSettings;
  onUpdateSettings: (patch: Partial<AppSettings>) => Promise<void>;
  onOpenRegionPicker: () => void;
  onEmergencyReset: () => Promise<void>;
}

const SEED_OPTIONS: Array<{ id: ColorSeed; label: string; swatch: string }> = [
  { id: "teal", label: "Teal", swatch: "#006A60" },
  { id: "indigo", label: "Indigo", swatch: "#3B5BA9" },
  { id: "terracotta", label: "Terracotta", swatch: "#8E4A32" },
  { id: "plum", label: "Plum", swatch: "#7A4A6E" },
];

export const SettingsSheet: React.FC<SettingsSheetProps> = ({
  settings,
  onUpdateSettings,
  onOpenRegionPicker,
  onEmergencyReset,
}) => {
  const [bypassDraft, setBypassDraft] = useState(settings.proxyBypassList);
  const [bypassError, setBypassError] = useState<string | null>(null);
  const [portDraft, setPortDraft] = useState(String(settings.basePort));
  const [portError, setPortError] = useState<string | null>(null);
  const [bridgesDraft, setBridgesDraft] = useState(settings.bridges.join("\n"));
  const [bridgesError, setBridgesError] = useState<string | null>(null);
  const [splitAppsDraft, setSplitAppsDraft] = useState(
    settings.splitTunnelApps.join(", "),
  );
  const [splitAppsError, setSplitAppsError] = useState<string | null>(null);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [resetConfirmOpen, setResetConfirmOpen] = useState(false);

  useEffect(() => {
    setBypassDraft(settings.proxyBypassList);
    setPortDraft(String(settings.basePort));
    setBridgesDraft(settings.bridges.join("\n"));
    setSplitAppsDraft(settings.splitTunnelApps.join(", "));
  }, [
    settings.proxyBypassList,
    settings.basePort,
    settings.bridges,
    settings.splitTunnelApps,
  ]);

  useEffect(() => {
    if (!resetConfirmOpen) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        setResetConfirmOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [resetConfirmOpen]);

  const activeRegionLabel =
    EXIT_COUNTRIES.find((c) => c.code === settings.exitCountry)?.name ??
    settings.exitCountry.toUpperCase();

  const commitBypass = async (value: string) => {
    try {
      const clean = sanitizeBypassList(value);
      setBypassError(null);
      await onUpdateSettings({ proxyBypassList: clean });
    } catch (err) {
      setBypassError((err as Error).message);
    }
  };

  const commitPort = async (value: string) => {
    try {
      const port = validatePort(Number(value));
      setPortError(null);
      await onUpdateSettings({ basePort: port });
    } catch (err) {
      setPortError((err as Error).message);
    }
  };

  const commitBridges = async (value: string) => {
    try {
      const lines = value.split("\n");
      const clean = sanitizeBridgeLines(lines);
      setBridgesError(null);
      await onUpdateSettings({ bridges: clean });
    } catch (err) {
      setBridgesError((err as Error).message);
    }
  };

  const commitSplitApps = async (value: string) => {
    try {
      const parts = value
        .split(/[,\n]/)
        .map((s) => s.trim())
        .filter(Boolean);
      const clean = sanitizeSplitTunnelApps(parts);
      setSplitAppsError(null);
      await onUpdateSettings({ splitTunnelApps: clean });
    } catch (err) {
      setSplitAppsError((err as Error).message);
    }
  };

  return (
    <div className="sheet-container">
      <section className="sheet-section" aria-label="Appearance">
        <h2 className="section-heading">Appearance</h2>

        <div className="segmented-group" role="group" aria-label="Theme mode">
          {(["system", "light", "dark"] as ThemeMode[]).map((mode) => (
            <button
              key={mode}
              type="button"
              className={`segmented-btn${settings.theme === mode ? " active" : ""}`}
              aria-pressed={settings.theme === mode}
              onClick={() => void onUpdateSettings({ theme: mode })}
            >
              {mode === "system" ? "System" : mode === "light" ? "Light" : "Dark"}
            </button>
          ))}
        </div>

        <div className="seed-row">
          <span className="row-title">Accent palette</span>
          <div className="seed-swatches" role="group" aria-label="Accent color">
            {SEED_OPTIONS.map((seed) => {
              const active = settings.colorSeed === seed.id;
              return (
                <button
                  key={seed.id}
                  type="button"
                  className={`seed-swatch${active ? " active" : ""}`}
                  style={{ backgroundColor: seed.swatch }}
                  aria-label={`Use ${seed.label} palette`}
                  aria-pressed={active}
                  onClick={() => void onUpdateSettings({ colorSeed: seed.id })}
                >
                  {active && <CheckIcon size={14} />}
                </button>
              );
            })}
          </div>
        </div>
      </section>

      <section className="sheet-section" aria-label="Routing">
        <h2 className="section-heading">Routing &amp; tunnel</h2>

        <button
          type="button"
          className="surface-row-btn"
          onClick={onOpenRegionPicker}
        >
          <span className="row-label-group">
            <span className="row-title">Exit region</span>
            <span className="row-value">{activeRegionLabel}</span>
          </span>
          <ChevronRightIcon />
        </button>

        <div className="field-block">
          <span className="row-title">Auto-rotate identity</span>
          <div
            className="segmented-group"
            role="group"
            aria-label="Auto-rotate interval"
          >
            {([0, 10, 30] as AutoRotateMinutes[]).map((mins) => (
              <button
                key={mins}
                type="button"
                className={`segmented-btn${settings.autoRotateMinutes === mins ? " active" : ""}`}
                aria-pressed={settings.autoRotateMinutes === mins}
                onClick={() => void onUpdateSettings({ autoRotateMinutes: mins })}
              >
                {mins === 0 ? "Off" : `${mins}m`}
              </button>
            ))}
          </div>
        </div>

        <div className="field-block">
          <span className="row-title">Bridge transport</span>
          <div
            className="segmented-group cols-4"
            role="group"
            aria-label="Bridge transport"
          >
            {(
              [
                { id: "off", label: "Off" },
                { id: "snowflake", label: "Snowflake" },
                { id: "obfs4_builtin", label: "obfs4" },
                { id: "custom", label: "Custom" },
              ] as Array<{ id: BridgeMode; label: string }>
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                className={`segmented-btn${settings.bridgeMode === opt.id ? " active" : ""}`}
                aria-pressed={settings.bridgeMode === opt.id}
                onClick={() => void onUpdateSettings({ bridgeMode: opt.id })}
              >
                {opt.label}
              </button>
            ))}
          </div>
          {settings.bridgeMode === "custom" && (
            <>
              <textarea
                id="bridges-textarea"
                aria-label="Custom bridge lines"
                className="m3-textarea"
                placeholder="obfs4 <ip>:<port> <fingerprint> cert=... iat-mode=0"
                value={bridgesDraft}
                onChange={(ev) => setBridgesDraft(ev.target.value)}
                onBlur={() => void commitBridges(bridgesDraft)}
              />
              {bridgesError && (
                <span className="field-error">{bridgesError}</span>
              )}
            </>
          )}
        </div>

        <div className="field-block">
          <span className="row-title">Split tunneling (Full tunnel)</span>
          <div
            className="segmented-group"
            role="group"
            aria-label="Split tunnel mode"
          >
            {(
              [
                { id: "off", label: "Off" },
                { id: "exclude", label: "Exclude" },
                { id: "include", label: "Include" },
              ] as Array<{ id: SplitTunnelMode; label: string }>
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                className={`segmented-btn${settings.splitTunnelMode === opt.id ? " active" : ""}`}
                aria-pressed={settings.splitTunnelMode === opt.id}
                onClick={() => void onUpdateSettings({ splitTunnelMode: opt.id })}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {settings.splitTunnelMode !== "off" && (
            <>
              <input
                id="split-apps-input"
                type="text"
                aria-label="Split tunnel applications"
                className="m3-input mono-data"
                placeholder="discord.exe, curl.exe"
                value={splitAppsDraft}
                onChange={(ev) => setSplitAppsDraft(ev.target.value)}
                onBlur={() => void commitSplitApps(splitAppsDraft)}
              />
              {splitAppsError ? (
                <span className="field-error">{splitAppsError}</span>
              ) : (
                <span className="field-hint">
                  Comma-separated `.exe` process names.
                </span>
              )}
            </>
          )}
        </div>

        <div className="switch-row">
          <span className="row-label-group">
            <span className="row-title">Allow local network (LAN)</span>
            <span className="row-value">
              Permit RFC 1918 local devices while blocking router DNS leaks
            </span>
          </span>
          <button
            type="button"
            role="switch"
            aria-checked={settings.allowLan}
            aria-label="Allow local network (LAN)"
            className="m3-switch"
            onClick={() =>
              void onUpdateSettings({ allowLan: !settings.allowLan })
            }
          >
            <span className="m3-switch-thumb" />
          </button>
        </div>

        <div className="switch-row">
          <span className="row-label-group">
            <span className="row-title">Keep Tailscale reachable</span>
            <span className="row-value">
              Exempt Tailscale remote access from the WFP Kill Switch
            </span>
          </span>
          <button
            type="button"
            role="switch"
            aria-checked={settings.allowTailscale}
            aria-label="Keep Tailscale reachable"
            className="m3-switch"
            onClick={() =>
              void onUpdateSettings({ allowTailscale: !settings.allowTailscale })
            }
          >
            <span className="m3-switch-thumb" />
          </button>
        </div>

        <div className="field-block">
          <div className="field-header">
            <label htmlFor="bypass-textarea" className="row-title">
              Proxy bypass list
            </label>
            <button
              type="button"
              className="btn-text"
              onClick={() => {
                setBypassDraft(DEFAULT_PROXY_BYPASS);
                void commitBypass(DEFAULT_PROXY_BYPASS);
              }}
            >
              Restore defaults
            </button>
          </div>
          <textarea
            id="bypass-textarea"
            className="m3-textarea"
            value={bypassDraft}
            onChange={(ev) => setBypassDraft(ev.target.value)}
            onBlur={() => void commitBypass(bypassDraft)}
          />
          {bypassError ? (
            <span className="field-error">{bypassError}</span>
          ) : (
            <span className="field-hint">
              Semicolon-separated hosts that bypass Proxy mode.
            </span>
          )}
        </div>
      </section>

      <section className="sheet-section" aria-label="Behavior">
        <h2 className="section-heading">Behavior</h2>
        <div className="switch-row">
          <span className="row-label-group">
            <span className="row-title">Minimize to tray on close</span>
            <span className="row-value">
              Keep Tor running in the system tray when closing the window
            </span>
          </span>
          <button
            type="button"
            role="switch"
            aria-checked={settings.minimizeToTray}
            aria-label="Minimize to tray on close"
            className="m3-switch"
            onClick={() =>
              void onUpdateSettings({ minimizeToTray: !settings.minimizeToTray })
            }
          >
            <span className="m3-switch-thumb" />
          </button>
        </div>

        <div className="switch-row">
          <span className="row-label-group">
            <span className="row-title">Ephemeral session</span>
            <span className="row-value">
              Wipe temporary Tor state and flush OS DNS cache on disconnect
            </span>
          </span>
          <button
            type="button"
            role="switch"
            aria-checked={settings.ephemeralMode}
            aria-label="Ephemeral session"
            className="m3-switch"
            onClick={() =>
              void onUpdateSettings({ ephemeralMode: !settings.ephemeralMode })
            }
          >
            <span className="m3-switch-thumb" />
          </button>
        </div>
      </section>

      <section className="sheet-section" aria-label="Advanced">
        <button
          type="button"
          className="disclosure-trigger"
          aria-expanded={advancedOpen}
          onClick={() => setAdvancedOpen((v) => !v)}
        >
          <span>Advanced ports &amp; recovery</span>
          <span
            style={{
              transform: advancedOpen ? "rotate(90deg)" : "none",
              display: "inline-flex",
            }}
          >
            <ChevronRightIcon />
          </span>
        </button>

        {advancedOpen && (
          <div className="disclosure-body">
            <div className="switch-row">
              <span className="row-label-group">
                <span className="row-title">Automatic local ports</span>
                <span className="row-value">
                  Find free ports automatically if 10080 to 10083 are busy
                </span>
              </span>
              <button
                type="button"
                role="switch"
                aria-checked={settings.useAutoPorts}
                aria-label="Automatic local ports"
                className="m3-switch"
                onClick={() =>
                  void onUpdateSettings({ useAutoPorts: !settings.useAutoPorts })
                }
              >
                <span className="m3-switch-thumb" />
              </button>
            </div>

            {!settings.useAutoPorts && (
              <div className="field-block">
                <label htmlFor="base-port-input" className="row-title">
                  Base local port
                </label>
                <input
                  id="base-port-input"
                  type="number"
                  min={1024}
                  max={65530}
                  className="m3-input mono-data"
                  value={portDraft}
                  onChange={(ev) => setPortDraft(ev.target.value)}
                  onBlur={() => void commitPort(portDraft)}
                />
                {portError ? (
                  <span className="field-error">{portError}</span>
                ) : (
                  <span className="field-hint">
                    Uses 4 consecutive ports (1024 to 65530).
                  </span>
                )}
              </div>
            )}

            <button
              type="button"
              className="btn-danger-outline"
              onClick={() => setResetConfirmOpen(true)}
            >
              Emergency proxy reset
            </button>
          </div>
        )}
      </section>

      <p className="privacy-note">
        System routing hides your IP, but browser cookies and WebRTC can still
        identify you. Use Tor Browser for maximum anonymity.
      </p>

      {resetConfirmOpen && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="reset-dialog-title"
          onClick={(ev) => {
            if (ev.target === ev.currentTarget) setResetConfirmOpen(false);
          }}
        >
          <div className="modal-card">
            <h2 id="reset-dialog-title" className="modal-title">
              Reset Windows system proxy?
            </h2>
            <p className="modal-body-text">
              This immediately sets Windows Internet Settings to a direct
              connection and disconnects Tor if active.
            </p>
            <div className="modal-actions">
              <button
                type="button"
                className="btn-text"
                onClick={() => setResetConfirmOpen(false)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn-danger-outline"
                onClick={() => {
                  setResetConfirmOpen(false);
                  void onEmergencyReset();
                }}
              >
                Reset system proxy
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
