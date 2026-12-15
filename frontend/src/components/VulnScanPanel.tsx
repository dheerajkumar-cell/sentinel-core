"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import { AttackSurfacePanel } from "@/components/AttackSurfacePanel";
import {
  FindingDetailCard,
  KevCell,
  epssLabel,
  priorityClass,
  riskPriority,
  riskScoreLabel,
} from "@/components/FindingDetailCard";
import type {
  VulnFinding,
  VulnScanAsset,
  VulnScanResults,
  VulnScanStatus,
} from "@/lib/api";

function scannerLabel(name: string): string {
  if (name === "nessus") return "Nessus";
  if (name === "openvas") return "OpenVAS";
  return name;
}

function severityClass(sev: string): string {
  switch (sev) {
    case "critical":
    case "high":
      return "badge status-failed";
    case "medium":
      return "badge status-queued";
    default:
      return "badge status-completed";
  }
}

function cveText(f: VulnFinding): string {
  const extras = (f.enrichment?.cves || []).filter((c) => c && c !== f.cve);
  if (f.cve && extras.length) return `${f.cve} (+${extras.length})`;
  if (f.cve) return f.cve;
  if (extras.length) return extras.join(", ");
  return "—";
}

function cweText(f: VulnFinding): string {
  const extras = (f.enrichment?.cwes || []).filter((c) => c && c !== f.cwe);
  if (f.cwe && extras.length) return `${f.cwe} (+${extras.length})`;
  if (f.cwe) return f.cwe;
  if (extras.length) return extras.join(", ");
  return "";
}

export function VulnScanPanel({
  scan,
  results,
  assets,
  exporting,
  onExport,
  detailHref,
}: {
  scan: VulnScanStatus;
  results: VulnScanResults | null;
  assets: VulnScanAsset[];
  exporting: "csv" | "pdf" | null;
  onExport: (format: "csv" | "pdf") => void;
  detailHref?: string;
}) {
  const [severityFilter, setSeverityFilter] = useState("all");
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);

  const allFindings: VulnFinding[] = useMemo(
    () => results?.findings || scan.result?.findings || [],
    [results, scan]
  );

  const findings: VulnFinding[] = useMemo(() => {
    if (severityFilter === "all") return allFindings;
    return allFindings.filter((f) => f.severity === severityFilter);
  }, [allFindings, severityFilter]);

  const selectedFinding =
    allFindings.find((f) => f.finding_id === selectedFindingId) || null;

  const findingTitleById = useMemo(() => {
    const map = new Map<string, string>();
    for (const f of allFindings) map.set(f.finding_id, f.title);
    return map;
  }, [allFindings]);

  const inlineAttackSurface =
    results?.vulnerability_intelligence?.attack_surface ||
    scan.result?.attack_surface ||
    null;

  const assetLabelById = useMemo(() => {
    const map = new Map<string, string>();
    for (const a of assets) {
      map.set(
        a.asset_id,
        a.hostname || a.ip_addresses[0] || a.asset_id.slice(0, 8)
      );
    }
    return map;
  }, [assets]);

  const coverage = results?.coverage || scan.result?.coverage;
  const stats = results?.statistics || scan.result?.scanner_statistics || [];
  const canExport =
    !!scan.scan_id &&
    (scan.status === "completed" ||
      scan.status === "failed" ||
      scan.status === "partial" ||
      !!scan.result ||
      !!results);

  return (
    <section className="card" style={{ marginBottom: "1.5rem" }}>
      <div className="scan-summary">
        <div>
          <span className={`badge status-${scan.status}`}>{scan.status}</span>
          <span
            className={scan.active_scan ? "badge status-active" : "badge"}
            title={
              scan.active_scan
                ? "Nuclei CVE/vulnerability templates and active probes were allowed"
                : "Passive checks only; CVE exploit templates did not run"
            }
          >
            {scan.active_scan ? "active scan" : "passive scan"}
          </span>
          {scan.scanners?.includes("nessus") ? (
            <span className="badge status-active" title="Nessus was requested for this scan">
              Nessus
            </span>
          ) : null}
          {scan.scanners?.includes("openvas") ? (
            <span className="badge status-active" title="OpenVAS was requested for this scan">
              OpenVAS
            </span>
          ) : null}
          <strong>{Math.round((scan.progress || 0) * 100)}% complete</strong>
        </div>
        <div className="muted small mono">{scan.scan_id}</div>
        {scan.target ? (
          <div className="mono">
            {scan.target}
            {scan.target_kind ? ` · ${scan.target_kind}` : ""}
          </div>
        ) : null}
        {typeof scan.duration_seconds === "number" ? (
          <div className="muted small">{scan.duration_seconds.toFixed(1)}s</div>
        ) : null}
        {detailHref ? (
          <Link href={detailHref}>Open in Vuln Intel</Link>
        ) : null}
      </div>

      {scan.source === "csv" && scan.csv_stats ? (
        <p className="muted">
          CSV: {scan.csv_stats.rows_read} rows read
          {scan.csv_stats.rows_skipped
            ? ` (${scan.csv_stats.rows_skipped} skipped)`
            : ""}{" "}
          · {scan.csv_stats.assets_found} unique assets found
          {typeof scan.assets_scanned === "number" && scan.assets_scanned > 0
            ? ` · ${scan.assets_scanned} scanned`
            : ""}
          {typeof scan.assets_skipped_no_plan === "number" &&
          scan.assets_skipped_no_plan > 0
            ? ` · ${scan.assets_skipped_no_plan} skipped (no scan surface)`
            : ""}
        </p>
      ) : null}

      {scan.source === "infrastructure" ? (
        <p className="muted">
          Source: infrastructure intelligence object
          {typeof scan.assets_scanned === "number" && scan.assets_scanned > 0
            ? ` · ${scan.assets_scanned} scanned`
            : assets.length
              ? ` · ${assets.length} planned`
              : ""}
        </p>
      ) : null}

      {scan.assets_total ? (
        <p className="muted">
          Asset progress: {scan.assets_scanned ?? 0} / {scan.assets_total}
          {scan.status === "running" && !(scan.assets_scanned ?? 0)
            ? " · scanners are active; progress advances when an asset finishes"
            : ""}
        </p>
      ) : null}

      {scan.scanner_tasks_total ? (
        <p className="muted">
          Scanner tasks: {scan.scanner_tasks_completed ?? 0} /{" "}
          {scan.scanner_tasks_total}
        </p>
      ) : null}

      {scan.status === "completed" && scan.ai_status ? (
        <p className="muted">
          AI analysis:{" "}
          {scan.ai_status === "queued"
            ? "queued — scanner results are ready"
            : scan.ai_status === "running"
              ? "running — scanner results are ready"
              : scan.ai_status}
        </p>
      ) : null}

      {assets.length ? (
        <details className="disclosure">
          <summary>
            Assets &amp; scan plan
            <span className="muted small">{assets.length} assets</span>
          </summary>
          <div className="table-wrap" style={{ marginBottom: "1rem" }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Hostname / IP</th>
                  <th>Ports</th>
                  <th>Planned scanners</th>
                </tr>
              </thead>
              <tbody>
                {assets.map((a) => (
                  <tr key={a.asset_id}>
                    <td>
                      <div>{a.hostname || "—"}</div>
                      <div className="muted small">
                        {a.ip_addresses.join(", ") || "—"}
                      </div>
                    </td>
                    <td className="muted small">
                      {a.ports.length
                        ? a.ports
                            .map(
                              (p) =>
                                `${p.port}/${p.protocol || "tcp"}${
                                  p.service ? ` (${p.service})` : ""
                                }`
                            )
                            .join(", ")
                        : "—"}
                    </td>
                    <td>
                      {a.planned_scanners.length
                        ? a.planned_scanners.map(scannerLabel).join(", ")
                        : "none required"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      ) : null}

      {scan.error_message ? (
        <p className="error">{scan.error_message}</p>
      ) : null}

      {coverage ? (
        <>
          <h3 className="section-title compact-title">Coverage</h3>
          <div className="coverage-strip">
            {(
              [
                ["network", coverage.network],
                ["web", coverage.web],
                ["tls", coverage.tls],
                ["api", coverage.api],
                ["authenticated", coverage.authenticated],
              ] as const
            ).map(([k, v]) => (
              <div key={k} className="stat-card">
                <div className="label">{k}</div>
                <div className="value" style={{ fontSize: "1.1rem" }}>
                  {v}
                </div>
              </div>
            ))}
          </div>
        </>
      ) : null}

      {stats.length ||
      scan.running_scanners?.length ||
      scan.completed_scanners?.length ||
      scan.failed_scanners?.length ||
      scan.skipped_scanners?.length ? (
        <details className="disclosure">
          <summary>
            Scanner diagnostics
            <span className="muted small">{stats.length} plugins</span>
          </summary>
          <div className="muted small disclosure-copy">
            {scan.running_scanners?.length ? (
              <div>Running: {scan.running_scanners.map(scannerLabel).join(", ")}</div>
            ) : null}
            {scan.completed_scanners?.length ? (
              <div>Completed: {scan.completed_scanners.map(scannerLabel).join(", ")}</div>
            ) : null}
            {scan.failed_scanners?.length ? (
              <div>Failed: {scan.failed_scanners.map(scannerLabel).join(", ")}</div>
            ) : null}
            {scan.skipped_scanners?.length ? (
              <div>
                Skipped:{" "}
                {scan.skipped_scanners
                  .map((s) => `${scannerLabel(s.scanner)} (${s.reason})`)
                  .join(", ")}
              </div>
            ) : null}
          </div>
          {stats.length ? (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Plugin</th>
                  <th>Type</th>
                  <th>Status</th>
                  <th>Findings</th>
                  <th>ms</th>
                  <th>Note</th>
                </tr>
              </thead>
              <tbody>
                {stats.map((s, i) => (
                  <tr key={`${s.plugin}-${i}`}>
                    <td>{scannerLabel(s.plugin)}</td>
                    <td>{s.scan_type}</td>
                    <td>{s.status}</td>
                    <td>{s.findings_count ?? 0}</td>
                    <td>{s.duration_ms ?? 0}</td>
                    <td className="muted">{s.skipped_reason || s.error || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          ) : null}
        </details>
      ) : null}

      {(results?.recommendations || scan.result?.recommendations)?.length ? (
        <details className="disclosure">
          <summary>Coverage recommendations</summary>
          <ul>
            {(results?.recommendations || scan.result?.recommendations || []).map(
              (r) => (
                <li key={r}>{r}</li>
              )
            )}
          </ul>
        </details>
      ) : null}

      {scan.scan_id ? (
        <AttackSurfacePanel
          scanId={scan.scan_id}
          status={scan.status}
          inline={inlineAttackSurface}
          findingTitle={(id) => findingTitleById.get(id)}
          onSelectFinding={(id) => {
            setSeverityFilter("all");
            setSelectedFindingId(id);
          }}
        />
      ) : null}

      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          gap: "1rem",
          flexWrap: "wrap",
        }}
      >
        <h3 className="section-title" style={{ marginBottom: 0 }}>
          Findings ({findings.length})
        </h3>
        <div
          style={{
            display: "flex",
            gap: "0.5rem",
            flexWrap: "wrap",
            alignItems: "end",
          }}
        >
          <label style={{ marginBottom: 0, minWidth: 140 }}>
            Severity
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              style={{ marginBottom: 0 }}
            >
              <option value="all">all</option>
              <option value="critical">critical</option>
              <option value="high">high</option>
              <option value="medium">medium</option>
              <option value="low">low</option>
              <option value="info">info</option>
            </select>
          </label>
          <button
            type="button"
            className="btn"
            disabled={!canExport || exporting !== null}
            onClick={() => onExport("csv")}
          >
            {exporting === "csv" ? "CSV…" : "Download CSV"}
          </button>
          <button
            type="button"
            className="btn"
            disabled={!canExport || exporting !== null}
            onClick={() => onExport("pdf")}
          >
            {exporting === "pdf" ? "PDF…" : "Download PDF"}
          </button>
        </div>
      </div>

      {findings.length === 0 ? (
        <p className="muted">No findings for this scan yet.</p>
      ) : (
        <div className="table-wrap" style={{ marginTop: "0.75rem" }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>Severity</th>
                {assets.length ? <th>Asset</th> : null}
                <th>Title</th>
                <th>CVE</th>
                <th>Priority</th>
                <th>Risk</th>
                <th>KEV</th>
                <th>EPSS</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => {
                const cwe = cweText(f);
                const prio = riskPriority(f.risk);
                const refs = (f.references || []).filter((r) =>
                  /^https?:\/\//i.test(r)
                );
                return (
                  <tr key={f.finding_id}>
                    <td>
                      <span className={severityClass(f.severity)}>
                        {f.severity}
                      </span>
                    </td>
                    {assets.length ? (
                      <td className="mono small">
                        {assetLabelById.get(f.asset_id) ||
                          f.asset_id.slice(0, 8)}
                      </td>
                    ) : null}
                    <td>
                      <div>{f.title}</div>
                      <div className="muted small">
                        {f.scanner}
                        {f.affected_port != null ? ` · port ${f.affected_port}` : ""}
                        {cwe ? ` · ${cwe}` : ""}
                        {f.cvss != null ? ` · CVSS ${f.cvss}` : ""}
                        {f.version_match ? (
                          <>
                            {" · "}
                            <span
                              className={
                                f.version_match.verified_by_scanner
                                  ? "badge status-failed"
                                  : "badge status-queued"
                              }
                              title={`Fingerprint: ${f.version_match.fingerprint}`}
                            >
                              {f.version_match.verified_by_scanner
                                ? "version match · confirmed"
                                : "version match"}
                            </span>
                          </>
                        ) : null}
                      </div>
                      {refs.length ? (
                        <div className="muted small">
                          {refs.slice(0, 2).map((r) => (
                            <span key={r} style={{ marginRight: "0.75rem" }}>
                              <a href={r} target="_blank" rel="noreferrer">
                                {r.includes("nvd.nist.gov")
                                  ? "NVD"
                                  : r.includes("cwe.mitre.org")
                                    ? "CWE"
                                    : "Ref"}
                              </a>
                            </span>
                          ))}
                        </div>
                      ) : null}
                    </td>
                    <td>{cveText(f)}</td>
                    <td>
                      {prio ? (
                        <span className={priorityClass(prio)}>{prio}</span>
                      ) : (
                        "—"
                      )}
                    </td>
                    <td className="mono">{riskScoreLabel(f.risk)}</td>
                    <td>
                      <KevCell ti={f.threat_intelligence} />
                    </td>
                    <td className="mono">{epssLabel(f.threat_intelligence)}</td>
                    <td>
                      <button
                        type="button"
                        className="btn-ghost btn-small"
                        onClick={() =>
                          setSelectedFindingId(
                            selectedFindingId === f.finding_id ? null : f.finding_id
                          )
                        }
                      >
                        {selectedFindingId === f.finding_id ? "Hide" : "View"}
                      </button>
                      <Link
                        className="btn-ghost btn-small"
                        href={`/security-copilot?finding=${f.finding_id}${
                          f.scan_id ? `&scan=${f.scan_id}` : ""
                        }&q=${encodeURIComponent("Why is this finding high risk?")}`}
                      >
                        Ask Copilot
                      </Link>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {selectedFinding ? (
        <FindingDetailCard
          finding={selectedFinding}
          assetLabel={
            assetLabelById.get(selectedFinding.asset_id) ||
            selectedFinding.asset_id.slice(0, 8)
          }
          onClose={() => setSelectedFindingId(null)}
        />
      ) : null}
    </section>
  );
}
