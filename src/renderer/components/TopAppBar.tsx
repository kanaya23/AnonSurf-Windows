import React from "react";
import {
  BackIcon,
  CloseIcon,
  DiagnosticsIcon,
  MinimizeIcon,
  SettingsIcon,
} from "./Icons";

export type ActiveSheet = "main" | "settings" | "diagnostics";

interface TopAppBarProps {
  activeSheet: ActiveSheet;
  onNavigate: (sheet: ActiveSheet) => void;
  onMinimize: () => void;
  onClose: () => void;
}

export const TopAppBar: React.FC<TopAppBarProps> = ({
  activeSheet,
  onNavigate,
  onMinimize,
  onClose,
}) => {
  const title =
    activeSheet === "settings"
      ? "Settings"
      : activeSheet === "diagnostics"
        ? "Diagnostics"
        : "AnonSurf";

  return (
    <header className="top-bar">
      <div className="top-bar-left">
        {activeSheet !== "main" && (
          <button
            type="button"
            className="icon-btn"
            aria-label="Back to connection"
            onClick={() => onNavigate("main")}
          >
            <BackIcon />
          </button>
        )}
        <h1 className="top-bar-title">{title}</h1>
      </div>

      <div className="top-bar-actions">
        {activeSheet === "main" && (
          <>
            <button
              type="button"
              className="icon-btn"
              aria-label="Open diagnostics"
              onClick={() => onNavigate("diagnostics")}
            >
              <DiagnosticsIcon />
            </button>
            <button
              type="button"
              className="icon-btn"
              aria-label="Open settings"
              onClick={() => onNavigate("settings")}
            >
              <SettingsIcon />
            </button>
          </>
        )}
        <button
          type="button"
          className="icon-btn"
          aria-label="Minimize window"
          onClick={onMinimize}
        >
          <MinimizeIcon />
        </button>
        <button
          type="button"
          className="icon-btn icon-btn-danger"
          aria-label="Close window"
          onClick={onClose}
        >
          <CloseIcon />
        </button>
      </div>
    </header>
  );
};
