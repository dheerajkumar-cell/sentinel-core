"use client";

import { useEffect, useState } from "react";
import {
  getStoredToken,
  getVulnerabilityAttackSurface,
  type AttackPath,
  type AttackSurfaceAnalysis,
} from "@/lib/api";

const TERMINAL = new Set(["completed", "partial", "failed", "cancelled"]);
const PRIORITY_PREVIEW = 6;

function levelClass(level: string): string {
  switch (level) {
    case "critical":
    case "high":
      return "badge status-failed";
    case "medium":
      return "badge status-queued";
    default:
      return "badge status-completed";
  }
}

function PathSteps({
  path,
  findingTitle,
  onSelectFinding,
}: {
  path: AttackPath;
  findingTitle: (id: string) => string | undefined;
  onSelectFinding?: (id: string) => void;
}) {
  return (
    <ol className="attack-path-steps">
      {path.steps.map((step) => (
        <li key={step.order}>
          <div>
            <strong>{step.tactic}</strong>
            {step.technique_id ? (
              <span className="muted small">
                {" · "}
                <a
                  href={`https://attack.mitre.org/techniques/${step.technique_id.replace(".", "/")}/`}
                  target="_blank"
                  rel="noreferrer"
                >
                  {step.technique_id}
                </a>
                {step.technique_name ? ` ${step.technique_name}` : ""}
              </span>
            ) : null}
          </div>
          <div>{step.description}</div>
          {step.evidence.length ? (
            <div className="muted small mono">{step.evidence.join(" · ")}</div>
          ) : null}
          {step.finding_ids.length ? (
            <div className="attack-path-findings">
              {step.finding_ids.map((id) => (
                <button
                  key={id}
                  type="button"
                  className="btn-ghost btn-small"
                  onClick={() => onSelectFinding?.(id)}
                  disabled={!onSelectFinding}
                >
                  {findingTitle(id) || id.slice(0, 8)}
                </button>
              ))}
            </div>
          ) : null}
        </li>
      ))}
    </ol>
  );
}

export function AttackSurfacePanel({
  scanId,
  status,
  inline,
  findingTitle,
  onSelectFinding,
}: {
  scanId: string;
  status: string;
  inline?: AttackSurfaceAnalysis | null;
  findingTitle: (id: string) => string | undefined;
  onSelectFinding?: (id: string) => void;
}) {
  const [fetched, setFetched] = useState<AttackSurfaceAnalysis | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [showAllPriorities, setShowAllPriorities] = useState(false);
  const terminal = TERMINAL.has(status);

  useEffect(() => {
    setFetched(null);
    setError(null);
  }, [scanId]);

  useEffect(() => {
    if (inline || !terminal) return;
    const token = getStoredToken();
    if (!token) return;
    let cancelled = false;
    getVulnerabilityAttackSurface(token, scanId)
      .then((analysis) => {
        if (!cancelled) setFetched(analysis);
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Failed to load attack surface");
        }
      });
    return () => {
      cancelled = true;
    };
  }, [inline, scanId, terminal]);

  const analysis = inline || fetched;
  if (!terminal && !analysis) return null;
  if (error && !analysis) {
    return (
      <>
        <h3 className="section-title compact-title">Attack surface</h3>
        <p className="muted">{error}</p>
      </>
    );
  }
  if (!analysis) {
    return (
      <>
        <h3 className="section-title compact-title">Attack surface</h3>
        <p className="muted">Building attack-surface analysis…</p>
      </>
    );
  }

  const { summary } = analysis;
  const priorities = showAllPriorities
    ? analysis.priorities
    : analysis.priorities.slice(0, PRIORITY_PREVIEW);

  return (
    <div className="attack-surface" data-testid="attack-surface">
      <h3 className="section-title compact-title">Attack surface</h3>
      <p className="muted small">
        Deterministic analysis of the {summary.assets} asset
        {summary.assets === 1 ? "" : "s"} in this scan. Every path cites the
        findings or discovered services it depends on.
      </p>

      <div className="coverage-strip">
        <div className="stat-card">
          <div className="label">Exposure</div>
          <div className="value" style={{ fontSize: "1.1rem" }}>
            {summary.overall_exposure_score}{" "}
            <span className={levelClass(summary.overall_exposure_level)}>
              {summary.overall_exposure_level}
            </span>
          </div>
        </div>
        <div className="stat-card">
          <div className="label">KEV CVEs</div>
          <div className="value" style={{ fontSize: "1.1rem" }}>
            {summary.kev_findings}
            {summary.version_inferred_kev ? (
              <span className="muted small"> ({summary.version_inferred_kev} by version)</span>
            ) : null}
          </div>
        </div>
        <div className="stat-card">
          <div className="label">Attack paths</div>
          <div className="value" style={{ fontSize: "1.1rem" }}>
            {summary.attack_paths}
            {summary.critical_paths ? (
              <span className="muted small"> ({summary.critical_paths} critical)</span>
            ) : null}
          </div>
        </div>
        <div className="stat-card">
          <div className="label">Exposed services</div>
          <div className="value" style={{ fontSize: "1.1rem" }}>
            {summary.exposed_services}
          </div>
        </div>
        <div className="stat-card">
          <div className="label">Admin / data / containers</div>
          <div className="value" style={{ fontSize: "1.1rem" }}>
            {summary.remote_admin_exposures} / {summary.database_exposures} /{" "}
            {summary.container_mgmt_exposures}
          </div>
        </div>
      </div>

      {analysis.priorities.length ? (
        <>
          <h4 className="attack-surface-subtitle">Fix first</h4>
          <ol className="attack-priorities">
            {priorities.map((p) => (
              <li key={`${p.rank}-${p.action}`}>
                <strong>{p.action}</strong>
                <div className="muted small">{p.reason}</div>
              </li>
            ))}
          </ol>
          {analysis.priorities.length > PRIORITY_PREVIEW ? (
            <button
              type="button"
              className="btn-ghost btn-small"
              onClick={() => setShowAllPriorities((v) => !v)}
            >
              {showAllPriorities
                ? "Show fewer"
                : `Show all ${analysis.priorities.length}`}
            </button>
          ) : null}
        </>
      ) : null}

      <h4 className="attack-surface-subtitle">
        Attack paths ({analysis.attack_paths.length})
      </h4>
      {analysis.attack_paths.length === 0 ? (
        <p className="muted">
          No attack path preconditions were observed in this scan.
        </p>
      ) : (
        analysis.attack_paths.map((path, index) => (
          <details
            key={path.path_id}
            className="disclosure attack-path"
            open={index === 0}
          >
            <summary>
              <span className={levelClass(path.severity)}>{path.severity}</span>{" "}
              {path.title}
              <span className="muted small">
                {" "}
                · likelihood {path.likelihood}
                {path.scanner_verified ? "" : " · version match only"}
              </span>
            </summary>
            <p className="muted small disclosure-copy">{path.rationale}</p>
            <PathSteps
              path={path}
              findingTitle={findingTitle}
              onSelectFinding={onSelectFinding}
            />
          </details>
        ))
      )}

      {analysis.assets.length ? (
        <details className="disclosure">
          <summary>
            Asset exposure
            <span className="muted small">{analysis.assets.length} assets</span>
          </summary>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Asset</th>
                  <th>Exposure</th>
                  <th>Services</th>
                  <th>KEV</th>
                  <th>Top risk</th>
                </tr>
              </thead>
              <tbody>
                {analysis.assets
                  .slice()
                  .sort((a, b) => b.exposure_score - a.exposure_score)
                  .map((a) => (
                    <tr key={a.asset_id}>
                      <td>
                        <div className="mono small">{a.label}</div>
                        {a.ips.length ? (
                          <div className="muted small">{a.ips.join(", ")}</div>
                        ) : null}
                      </td>
                      <td title={a.score_factors.join("\n")}>
                        <span className={levelClass(a.exposure_level)}>
                          {a.exposure_score}
                        </span>
                      </td>
                      <td className="muted small">
                        {a.services.length
                          ? a.services
                              .map(
                                (s) =>
                                  `${s.port}/${s.protocol} ${s.exposure_class}${
                                    s.cleartext ? " (cleartext)" : ""
                                  }`
                              )
                              .join(", ")
                          : "—"}
                      </td>
                      <td>{a.kev_findings || "—"}</td>
                      <td className="mono">{a.max_risk_score || "—"}</td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        </details>
      ) : null}

      {analysis.limitations.length ? (
        <ul className="muted small attack-limitations">
          {analysis.limitations.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}
