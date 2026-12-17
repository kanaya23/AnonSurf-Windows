import React from "react";
import { ConnectionSnapshot, DiagnosticLogEntry } from "../../shared/types";
import { CopyIcon } from "./Icons";

interface DiagnosticsSheetProps {
  snapshot: ConnectionSnapshot;
  logs: DiagnosticLogEntry[];
  onCopyReport: () => void;
  onClearLogs: () => void;
}

export const DiagnosticsSheet: React.FC<DiagnosticsSheetProps> = ({
  snapshot,
  logs,
  onCopyReport,
  onClearLogs,
}) => {
  const portsText = snapshot.activePorts
    ? `SOCKS ${snapshot.activePorts.socks} · HTTP ${snapshot.activePorts.http} · Ctrl ${snapshot.activePorts.control} · DNS ${snapshot.activePorts.dns}`
    : "Inactive";

  return (
    <div className="sheet-container">
      <section className="sheet-section" aria-label="Runtime summary">
        <h2 className="section-heading">Runtime summary</h2>
        <div className="diag-kv-list">
          <div className="diag-kv-row">
            <span className="row-title">Tor version</span>
            <span className="row-value mono-data">
              {snapshot.torVersion ?? "Not running"}
            </span>
          </div>
          <div className="diag-kv-row">
            <span className="row-title">Local ports</span>
            <span className="row-value mono-data">{portsText}</span>
          </div>
          {snapshot.dryRun && (
            <div className="diag-kv-row">
              <span className="row-title">Execution mode</span>
              <span className="row-value">Dry-run simulation</span>
            </div>
          )}
        </div>
      </section>

      <section className="sheet-section" aria-label="Active circuits">
        <h2 className="section-heading">Active circuits</h2>
        {snapshot.circuits.length === 0 ? (
          <div className="empty-state">
            No active circuits. Connect to Tor to inspect relay paths.
          </div>
        ) : (
          <div className="diag-kv-list">
            {snapshot.circuits.map((circuit) => (
              <div key={circuit.id} className="diag-kv-row">
                <span className="row-title mono-data">#{circuit.id}</span>
                <span className="row-value mono-data">
                  {circuit.relays.join(" > ")}
                </span>
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="sheet-section" aria-label="Event log">
        <div className="field-header">
          <h2 className="section-heading">Event log</h2>
          <div style={{ display: "flex", gap: "4px" }}>
            <button type="button" className="btn-text" onClick={onCopyReport}>
              <CopyIcon />
              Copy report
            </button>
            <button type="button" className="btn-text" onClick={onClearLogs}>
              Clear
            </button>
          </div>
        </div>

        {logs.length === 0 ? (
          <div className="empty-state">No log entries yet.</div>
        ) : (
          <div className="log-box" role="log" aria-label="Tor event log">
            {logs.map((entry, idx) => (
              <div
                key={`${entry.timestamp}-${idx}`}
                className={`log-line${entry.level === "error" ? " error" : ""}`}
              >
                [{entry.timestamp.slice(11, 19)}] [{entry.source}]{" "}
                {entry.message}
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
};
