import React, { useEffect, useState } from "react";
import {
  AppSettings,
  ConnectionSnapshot,
  EXIT_COUNTRIES,
  TunnelMode,
} from "../../shared/types";
import {
  ChevronRightIcon,
  CopyIcon,
  OnionShieldIcon,
  RefreshIcon,
} from "./Icons";

interface ConnectionViewProps {
  snapshot: ConnectionSnapshot;
  settings: AppSettings;
  onConnect: () => void;
  onCancel: () => void;
  onDisconnect: () => void;
  onNewIdentity: () => void;
  onSkipExit: () => void;
  onCopyIp: (ip: string) => void;
  onEmergencyReset: () => void;
  onPauseCaptivePortal: () => void;
  onResumeCaptivePortal: () => void;
  onChangeMode: (mode: TunnelMode) => void;
  onOpenRegionPicker: () => void;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function formatDuration(connectedAt: number | null, nowMs: number): string {
  if (!connectedAt) return "00:00";
  const sec = Math.max(0, Math.floor((nowMs - connectedAt) / 1000));
  const mins = Math.floor(sec / 60);
  const remSec = sec % 60;
  const hrs = Math.floor(mins / 60);
  const remMins = mins % 60;
  if (hrs > 0) {
    return `${String(hrs).padStart(2, "0")}:${String(remMins).padStart(2, "0")}:${String(remSec).padStart(2, "0")}`;
  }
  return `${String(remMins).padStart(2, "0")}:${String(remSec).padStart(2, "0")}`;
}

export const ConnectionView: React.FC<ConnectionViewProps> = ({
  snapshot,
  settings,
  onConnect,
  onCancel,
  onDisconnect,
  onNewIdentity,
  onSkipExit,
  onCopyIp,
  onEmergencyReset,
  onPauseCaptivePortal,
  onResumeCaptivePortal,
  onChangeMode,
  onOpenRegionPicker,
}) => {
  const [nowMs, setNowMs] = useState(() => Date.now());

  useEffect(() => {
    if (snapshot.phase !== "connected" && snapshot.phase !== "rotating") {
      return;
    }
    setNowMs(Date.now());
    const id = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(id);
  }, [snapshot.phase]);

  const isBootstrapping = snapshot.phase === "bootstrapping";
  const isConnected =
    snapshot.phase === "connected" || snapshot.phase === "rotating";
  const isDisconnecting = snapshot.phase === "disconnecting";
  const isError = snapshot.phase === "error";
  const modeLocked = isBootstrapping || isConnected || isDisconnecting;

  const radius = 50;
  const circumference = 2 * Math.PI * radius;
  const progressRatio = isBootstrapping
    ? Math.max(0.05, Math.min(1, snapshot.bootstrapPercent / 100))
    : isConnected
      ? 1
      : 0;
  const dashOffset = circumference * (1 - progressRatio);

  const headline = isConnected
    ? "Protected via Tor"
    : isBootstrapping
      ? "Connecting to Tor"
      : isDisconnecting
        ? "Disconnecting"
        : isError
          ? snapshot.killSwitchEngaged
            ? "Kill switch active"
            : "Connection failed"
          : "Not protected";

  const activeRegionLabel =
    EXIT_COUNTRIES.find((c) => c.code === settings.exitCountry)?.name ??
    settings.exitCountry.toUpperCase();

  const subtitle = isBootstrapping
    ? `${snapshot.bootstrapSummary || "Establishing circuits"} (${snapshot.bootstrapPercent}%)`
    : snapshot.phase === "rotating"
      ? "Switching Tor circuit..."
      : isConnected
        ? snapshot.exitIp
          ? null
          : "Verifying exit address..."
        : isDisconnecting
          ? "Restoring network settings..."
          : isError
            ? null
            : settings.tunnelMode === "full_system"
              ? "Full-system Wintun tunnel selected (requires Administrator)."
              : "Your traffic connects directly.";

  const badgeModifier = isConnected
    ? "connected"
    : isBootstrapping
      ? "bootstrapping"
      : isError
        ? "error"
        : "";

  const handlePrimaryClick = () => {
    if (isBootstrapping) {
      onCancel();
    } else if (isConnected) {
      onDisconnect();
    } else {
      onConnect();
    }
  };

  const primaryLabel = isBootstrapping
    ? "Cancel connection"
    : isConnected
      ? "Disconnect"
      : isDisconnecting
        ? "Disconnecting..."
        : "Connect to Tor";

  return (
    <section className="connection-view" aria-label="Tor Connection">
      <div className="hero-zone">
        <div className="shield-ring-wrap">
          <svg
            className="progress-ring-svg"
            viewBox="0 0 112 112"
            aria-hidden="true"
          >
            <circle className="progress-ring-track" cx="56" cy="56" r={radius} />
            {(isBootstrapping || isConnected) && (
              <circle
                className="progress-ring-fill"
                cx="56"
                cy="56"
                r={radius}
                strokeDasharray={circumference}
                strokeDashoffset={dashOffset}
              />
            )}
          </svg>
          <div className={`shield-badge ${badgeModifier}`}>
            <OnionShieldIcon size={36} />
          </div>
        </div>

        <h2 className="status-headline">{headline}</h2>

        {subtitle && <p className="status-subtitle">{subtitle}</p>}

        {isConnected && snapshot.exitIp && (
          <button
            type="button"
            className="exit-ip-pill"
            onClick={() => onCopyIp(snapshot.exitIp!)}
            aria-label={`Copy exit IP ${snapshot.exitIp}`}
          >
            <span className="mono-data">{snapshot.exitIp}</span>
            {snapshot.exitCountryName && (
              <span>· {snapshot.exitCountryName}</span>
            )}
            <CopyIcon />
          </button>
        )}

        {snapshot.clockSkewWarning && (
          <div className="inline-banner" role="status">
            <span>{snapshot.clockSkewWarning}</span>
          </div>
        )}

        {snapshot.captivePortalDetected && (
          <div className="inline-banner" role="status">
            <span>Wi-Fi sign-in may be required before connecting.</span>
            {isConnected && snapshot.activeMode === "full_system" && (
              <div className="error-recovery-row">
                <button
                  type="button"
                  className="btn-text"
                  onClick={onPauseCaptivePortal}
                >
                  Pause for sign-in
                </button>
                <button
                  type="button"
                  className="btn-text"
                  onClick={onResumeCaptivePortal}
                >
                  Resume
                </button>
              </div>
            )}
          </div>
        )}

        {isError && snapshot.error && (
          <div className="error-banner" role="alert">
            <div>{snapshot.error.message}</div>
            {(snapshot.error.recoveryAction === "reset_proxy" ||
              snapshot.killSwitchEngaged) && (
              <div className="error-recovery-row">
                <button
                  type="button"
                  className="btn-text"
                  onClick={
                    snapshot.killSwitchEngaged ? onDisconnect : onEmergencyReset
                  }
                >
                  {snapshot.killSwitchEngaged
                    ? "Disconnect & unlock"
                    : "Reset system proxy"}
                </button>
              </div>
            )}
          </div>
        )}

        <div className="cta-zone">
          <button
            type="button"
            className={`btn-primary-cta${isConnected ? " tonal-disconnect" : ""}`}
            disabled={isDisconnecting}
            onClick={handlePrimaryClick}
          >
            {primaryLabel}
          </button>
        </div>
      </div>

      <div className="context-panel">
        {isConnected && (
          <div className="connected-actions-row">
            <div className="session-metrics">
              <span className="mono-data">
                {formatDuration(snapshot.connectedAt, nowMs)}
              </span>
              <span className="mono-data">
                Down {formatBytes(snapshot.bytesRead)}
              </span>
              <span className="mono-data">
                Up {formatBytes(snapshot.bytesWritten)}
              </span>
            </div>
            <div className="connected-btn-pair">
              <button
                type="button"
                className="btn-tonal"
                disabled={
                  snapshot.phase === "rotating" || snapshot.newNymCooldownSec > 0
                }
                onClick={onNewIdentity}
              >
                <RefreshIcon />
                {snapshot.phase === "rotating"
                  ? "Rotating..."
                  : snapshot.newNymCooldownSec > 0
                    ? `Wait ${snapshot.newNymCooldownSec}s`
                    : "New identity"}
              </button>
              <button
                type="button"
                className="btn-tonal"
                disabled={snapshot.phase === "rotating"}
                onClick={onSkipExit}
              >
                Skip exit
              </button>
            </div>
          </div>
        )}

        <div
          className="segmented-group cols-2"
          role="group"
          aria-label="Tunnel mode"
        >
          <button
            type="button"
            disabled={modeLocked}
            aria-pressed={settings.tunnelMode === "proxy"}
            className={`segmented-btn${settings.tunnelMode === "proxy" ? " active" : ""}`}
            onClick={() => onChangeMode("proxy")}
          >
            Proxy
          </button>
          <button
            type="button"
            disabled={modeLocked}
            aria-pressed={settings.tunnelMode === "full_system"}
            className={`segmented-btn${settings.tunnelMode === "full_system" ? " active" : ""}`}
            onClick={() => onChangeMode("full_system")}
          >
            Full tunnel
          </button>
        </div>

        <button
          type="button"
          className="surface-row-btn"
          onClick={onOpenRegionPicker}
          aria-label="Select exit region"
        >
          <span className="row-label-group">
            <span className="row-title">Exit region</span>
            <span className="row-value">{activeRegionLabel}</span>
          </span>
          <ChevronRightIcon />
        </button>
      </div>
    </section>
  );
};
