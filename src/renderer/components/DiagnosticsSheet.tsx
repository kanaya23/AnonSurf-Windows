import React, { useState } from "react";
import {
  ConnectionSnapshot,
  DiagnosticLogEntry,
  LeakAuditReport,
} from "../../shared/types";
import { CopyIcon } from "./Icons";

interface DiagnosticsSheetProps {
  snapshot: ConnectionSnapshot;
  logs: DiagnosticLogEntry[];
  onCopyReport: () => void;
  onClearLogs: () => void;
  onRunLeakAudit: () => Promise<LeakAuditReport>;
}

export const DiagnosticsSheet: React.FC<DiagnosticsSheetProps> = ({
  snapshot,
  logs,
  onCopyReport,
  onClearLogs,
  onRunLeakAudit,
}) => {
  const [auditReport, setAuditReport] = useState<LeakAuditReport | null>(null);
  const [auditing, setAuditing] = useState(false);

  const portsText = snapshot.activePorts
    ? `SOCKS ${snapshot.activePorts.socks} · HTTP ${snapshot.activePorts.http} · Ctrl ${snapshot.activePorts.control} · DNS ${snapshot.activePorts.dns}`
    : "Inactive";

  const helperLabel =
    snapshot.helperStatus === "kill_switch"
      ? "Kill switch engaged"
      : snapshot.helperStatus === "running"
        ? "Wintun + WFP active"
        : snapshot.helperStatus === "error"
          ? "Error"
          : "Idle";

  const handleAudit = async () => {
    setAuditing(true);
    try {
      const report = await onRunLeakAudit();
      setAuditReport(report);
    } finally {
      setAuditing(false);
    }
  };

  return (
    <div className="sheet-container">
      <section className="sheet-section" aria-label="Runtime summary">
        <h2 className="section-heading">Runtime summary</h2>
        <div className="diag-kv-list">
          <div className="diag-kv-row">
            <span className="row-title">Tunnel mode</span>
            <span className="row-value">
              {snapshot.activeMode === "full_system"
                ? "Full tunnel (Wintun + WFP)"
                : "Proxy mode"}
            </span>
          </div>
          <div className="diag-kv-row">
            <span className="row-title">Helper &amp; WFP</span>
            <span className="row-value">{helperLabel}</span>
          </div>
          <div className="diag-kv-row">
            <span className="row-title">Binary integrity</span>
            <span className="row-value">
              {snapshot.torBinaryVerified ? "Verified (SHA-256)" : "Unverified"}
            </span>
          </div>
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
          {snapshot.excludedExitsCount > 0 && (
            <div className="diag-kv-row">
              <span className="row-title">Skipped exits</span>
              <span className="row-value mono-data">
                {snapshot.excludedExitsCount}
              </span>
            </div>
          )}
          {snapshot.dryRun && (
            <div className="diag-kv-row">
              <span className="row-title">Execution mode</span>
              <span className="row-value">Dry-run simulation</span>
            </div>
          )}
        </div>
      </section>

      {snapshot.activeMode === "full_system" && (
        <section className="sheet-section" aria-label="Leak counters">
          <h2 className="section-heading">Blocked leak counters</h2>
          <div className="diag-kv-list">
            <div className="diag-kv-row">
              <span className="row-title">DNS redirected to Tor</span>
              <span className="row-value mono-data">
                {snapshot.leakCounters.dnsIntercepted}
              </span>
            </div>
            <div className="diag-kv-row">
              <span className="row-title">Non-Tor UDP dropped</span>
              <span className="row-value mono-data">
                {snapshot.leakCounters.udpDropped}
              </span>
            </div>
            <div className="diag-kv-row">
              <span className="row-title">IPv6 attempts blocked</span>
              <span className="row-value mono-data">
                {snapshot.leakCounters.ipv6Blocked}
              </span>
            </div>
            <div className="diag-kv-row">
              <span className="row-title">TCP streams (Tor / Direct)</span>
              <span className="row-value mono-data">
                {snapshot.leakCounters.tcpTorStreams} /{" "}
                {snapshot.leakCounters.tcpDirectStreams}
              </span>
            </div>
          </div>
        </section>
      )}

      <section className="sheet-section" aria-label="Leak self-audit">
        <div className="field-header">
          <h2 className="section-heading">Leak self-audit</h2>
          <button
            type="button"
            className="btn-tonal"
            disabled={auditing}
            onClick={() => void handleAudit()}
          >
            {auditing ? "Running..." : "Run leak self-audit"}
          </button>
        </div>

        {!auditReport ? (
          <div className="empty-state">
            Run an audit to verify Tor routing, .onion DNS, and leak posture.
          </div>
        ) : (
          <div className="diag-kv-list">
            {auditReport.checks.map((chk) => (
              <div key={chk.id} className="diag-kv-row">
                <div className="row-label-group">
                  <span className="row-title">{chk.label}</span>
                  <span className="row-value">{chk.detail}</span>
                </div>
                <span className={`audit-badge ${chk.status}`}>
                  {chk.status}
                </span>
              </div>
            ))}
          </div>
        )}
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
