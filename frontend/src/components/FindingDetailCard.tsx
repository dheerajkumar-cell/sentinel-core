"use client";

import Link from "next/link";
import type { FindingRisk, FindingThreatIntelligence, VulnFinding } from "@/lib/api";

function dash(value: unknown): string {
  if (value == null || value === "") return "—";
  return String(value);
}

function num(value: unknown, digits = 2): string {
  if (typeof value !== "number" || Number.isNaN(value)) return "—";
  return value.toFixed(digits);
}

function kevLabel(ti?: FindingThreatIntelligence | null): string {
  const flag = ti?.cisa_kev?.known_exploited;
  if (flag === true) return "yes";
  if (flag === false) return "no";
  return "—";
}

function epssLabel(ti?: FindingThreatIntelligence | null): string {
  const p = ti?.epss?.probability;
  if (typeof p !== "number" || Number.isNaN(p)) return "—";
  return p.toFixed(3);
}

function riskScoreLabel(risk?: FindingRisk | null): string {
  if (
    risk == null ||
    risk.status === "unavailable" ||
    risk.risk_score == null ||
    Number.isNaN(Number(risk.risk_score))
  ) {
    return "—";
  }
  return String(risk.risk_score);
}

function riskPriority(risk?: FindingRisk | null): string | null {
  if (!risk || risk.status === "unavailable" || !risk.priority) return null;
  return String(risk.priority);
}

function priorityClass(priority?: string | null): string {
  switch (priority) {
    case "critical":
    case "high":
      return "badge status-failed";
    case "medium":
      return "badge status-queued";
    case "low":
    case "informational":
      return "badge status-completed";
    default:
      return "badge";
  }
}

function tiStatusClass(status?: string | null): string {
  switch (status) {
    case "attached":
      return "badge status-completed";
    case "partial":
      return "badge status-queued";
    case "unavailable":
      return "badge status-failed";
    default:
      return "badge";
  }
}

export function KevCell({ ti }: { ti?: FindingThreatIntelligence | null }) {
  const flag = ti?.cisa_kev?.known_exploited;
  if (flag === true) {
    return <span className="badge status-failed">yes</span>;
  }
  if (flag === false) {
    return <span className="badge status-completed">no</span>;
  }
  return <>{kevLabel(ti)}</>;
}

export function FindingDetailCard({
  finding,
  assetLabel,
  onClose,
}: {
  finding: VulnFinding;
  assetLabel?: string;
  onClose: () => void;
}) {
  const risk = finding.risk;
  const ti = finding.threat_intelligence;
  const breakdown = risk?.score_breakdown;
  const techniques = ti?.mitre_attack?.techniques || [];
  const nvdRefs = ti?.nvd?.references || [];
  const abuse = ti?.reputation?.abuseipdb;
  const vt = ti?.reputation?.virustotal;
  const unavailable = ti?.unavailable_sources || [];

  return (
    <div className="card" style={{ marginTop: "1rem", marginBottom: "1.5rem" }}>
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          gap: "1rem",
          alignItems: "center",
        }}
      >
        <h3 className="section-title" style={{ margin: 0 }}>
          Finding · {finding.title}
        </h3>
        <button type="button" className="btn-ghost btn-small" onClick={onClose}>
          Close
        </button>
      </div>
      <p className="muted">
        {assetLabel ? (
          <>
            Asset: <span className="mono">{assetLabel}</span>
            {" · "}
          </>
        ) : null}
        Scanner: {finding.scanner}
        {finding.cve ? (
          <>
            {" · "}
            <span className="mono">{finding.cve}</span>
          </>
        ) : null}
        {finding.affected_port != null ? ` · port ${finding.affected_port}` : ""}
      </p>

      {finding.version_match ? (
        <>
          <h3 className="section-title">Version match</h3>
          <p className="muted">
            {finding.version_match.verified_by_scanner
              ? "A scanner independently confirmed this CVE; the version match corroborates it."
              : "Inferred from the advertised product version only. No exploit check was run; backported patches can make this a false positive."}
          </p>
          <ul className="muted small">
            <li>
              Fingerprint:{" "}
              <span className="mono">{finding.version_match.fingerprint}</span>{" "}
              (from {finding.version_match.source})
            </li>
            <li>
              Detected {finding.version_match.product}{" "}
              <span className="mono">{finding.version_match.detected_version}</span>
              ; affected {finding.version_match.affected_ranges.join(", ")}
            </li>
            {finding.version_match.conditions.map((c) => (
              <li key={c}>Requires: {c}</li>
            ))}
          </ul>
        </>
      ) : null}

      <h3 className="section-title">Risk</h3>
      {!risk || risk.status === "unavailable" ? (
        <>
          <p className="muted">
            {risk?.status === "unavailable"
              ? "Risk analysis unavailable for this finding."
              : "No risk score attached yet."}
          </p>
          {risk?.score_breakdown?.notes?.length ? (
            <ul className="muted small">
              {risk.score_breakdown.notes.map((n, i) => (
                <li key={`${n}-${i}`}>{n}</li>
              ))}
            </ul>
          ) : null}
        </>
      ) : (
        <>
          <div className="grid" style={{ marginBottom: "0.75rem" }}>
            <div className="stat-card">
              <div className="label">Risk score</div>
              <div className="value" style={{ fontSize: "1.1rem" }}>
                {riskScoreLabel(risk)}
              </div>
            </div>
            <div className="stat-card">
              <div className="label">Priority</div>
              <div className="value" style={{ fontSize: "1.1rem" }}>
                {risk.priority ? (
                  <span className={priorityClass(risk.priority)}>
                    {risk.priority}
                  </span>
                ) : (
                  "—"
                )}
              </div>
            </div>
            <div className="stat-card">
              <div className="label">Confidence</div>
              <div className="value" style={{ fontSize: "1.1rem" }}>
                {typeof risk.confidence === "number"
                  ? risk.confidence.toFixed(2)
                  : "—"}
              </div>
            </div>
            <div className="stat-card">
              <div className="label">Scoring version</div>
              <div className="value" style={{ fontSize: "1.1rem" }}>
                {risk.scoring_version || "—"}
              </div>
            </div>
          </div>
          <details open>
            <summary className="muted" style={{ cursor: "pointer" }}>
              Risk Breakdown
            </summary>
            <div className="table-wrap" style={{ marginTop: "0.75rem" }}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Factor</th>
                    <th>Contribution</th>
                  </tr>
                </thead>
                <tbody>
                  {(
                    [
                      ["Severity", breakdown?.severity_contribution],
                      ["EPSS", breakdown?.epss_contribution],
                      ["CISA KEV", breakdown?.kev_contribution],
                      ["Exposure", breakdown?.exposure_contribution],
                      ["Asset criticality", breakdown?.asset_criticality_contribution],
                      [
                        "Evidence / confidence",
                        breakdown?.evidence_confidence_adjustment,
                      ],
                    ] as const
                  ).map(([label, val]) => (
                    <tr key={label}>
                      <td>{label}</td>
                      <td>{num(val, 2)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {breakdown?.factors_used?.length ? (
              <p className="muted small">
                Used: {breakdown.factors_used.join(", ")}
              </p>
            ) : null}
            {breakdown?.factors_missing?.length ? (
              <p className="muted small">
                Missing: {breakdown.factors_missing.join(", ")}
              </p>
            ) : null}
            {breakdown?.notes?.length ? (
              <ul className="muted small">
                {breakdown.notes.map((n, i) => (
                  <li key={`${n}-${i}`}>{n}</li>
                ))}
              </ul>
            ) : null}
          </details>
        </>
      )}

      <h3 className="section-title">Threat Intelligence</h3>
      {!ti ? (
        <p className="muted">No threat intelligence attached to this finding.</p>
      ) : ti.status === "skipped" ? (
        <p className="muted">
          Status: <span className={tiStatusClass(ti.status)}>{ti.status}</span>
          {" · "}
          No threat-intelligence providers were routed for this finding.
        </p>
      ) : (
        <>
          <p className="muted">
            Status:{" "}
            <span className={tiStatusClass(ti.status)}>
              {ti.status || "—"}
            </span>
            {typeof ti.confidence === "number"
              ? ` · TI confidence ${ti.confidence.toFixed(2)}`
              : ""}
            {ti.sources?.length ? ` · sources ${ti.sources.join(", ")}` : ""}
          </p>
          {unavailable.length ? (
            <p className="muted small">
              Unavailable sources: {unavailable.join(", ")}
            </p>
          ) : null}
          <div className="table-wrap">
            <table className="data-table">
              <tbody>
                <tr>
                  <td>CVE</td>
                  <td className="mono">{dash(ti.cve || finding.cve)}</td>
                </tr>
                <tr>
                  <td>CISA KEV</td>
                  <td>
                    <KevCell ti={ti} />
                    {ti.cisa_kev?.date_added
                      ? ` · added ${ti.cisa_kev.date_added}`
                      : ""}
                    {ti.cisa_kev?.ransomware_use
                      ? ` · ransomware ${ti.cisa_kev.ransomware_use}`
                      : ""}
                  </td>
                </tr>
                <tr>
                  <td>EPSS probability</td>
                  <td>{epssLabel(ti)}</td>
                </tr>
                <tr>
                  <td>EPSS percentile</td>
                  <td>{num(ti.epss?.percentile, 3)}</td>
                </tr>
                <tr>
                  <td>NVD CVSS</td>
                  <td>
                    {num(ti.nvd?.cvss, 1)}
                    {ti.nvd?.severity ? ` · ${ti.nvd.severity}` : ""}
                    {ti.nvd?.cvss_vector ? (
                      <>
                        {" · "}
                        <span className="mono">{ti.nvd.cvss_vector}</span>
                      </>
                    ) : null}
                  </td>
                </tr>
                <tr>
                  <td>NVD published</td>
                  <td>{dash(ti.nvd?.published)}</td>
                </tr>
              </tbody>
            </table>
          </div>
          {ti.nvd?.description ? (
            <p className="muted small">{ti.nvd.description}</p>
          ) : null}
          {nvdRefs.length ? (
            <p className="muted small">
              NVD refs:{" "}
              {nvdRefs.slice(0, 3).map((r) => (
                <span key={r} style={{ marginRight: "0.75rem" }}>
                  <a href={r} target="_blank" rel="noreferrer">
                    {r.replace(/^https?:\/\//, "").slice(0, 48)}
                  </a>
                </span>
              ))}
            </p>
          ) : null}

          <h3 className="section-title">MITRE ATT&amp;CK</h3>
          {techniques.length === 0 ? (
            <p className="muted">No mapped ATT&amp;CK techniques.</p>
          ) : (
            <ul>
              {techniques.map((t, i) => (
                <li key={t.id || t.mapped_from || `tech-${i}`}>
                  {t.url ? (
                    <a href={t.url} target="_blank" rel="noreferrer">
                      {t.id || "technique"}
                    </a>
                  ) : (
                    t.id || "technique"
                  )}
                  {t.name ? ` — ${t.name}` : ""}
                  {t.mapped_from ? (
                    <span className="muted"> · from {t.mapped_from}</span>
                  ) : null}
                </li>
              ))}
            </ul>
          )}

          {abuse || vt ? (
            <>
              <h3 className="section-title">Reputation</h3>
              {abuse ? (
                <p className="muted">
                  AbuseIPDB: score {dash(abuse.abuse_confidence_score)} · reports{" "}
                  {dash(abuse.total_reports)}
                  {abuse.country_code ? ` · ${abuse.country_code}` : ""}
                  {abuse.isp ? ` · ${abuse.isp}` : ""}
                </p>
              ) : null}
              {vt ? (
                <p className="muted">
                  VirusTotal: malicious {dash(vt.malicious)} · suspicious{" "}
                  {dash(vt.suspicious)} · harmless {dash(vt.harmless)}
                  {vt.reputation != null ? ` · reputation ${vt.reputation}` : ""}
                </p>
              ) : null}
            </>
          ) : null}
        </>
      )}
      <p>
        <Link
          className="btn-ghost btn-small"
          href={`/security-copilot?finding=${finding.finding_id}${
            finding.scan_id ? `&scan=${finding.scan_id}` : ""
          }&q=${encodeURIComponent("Why is this finding high risk?")}`}
        >
          Ask Copilot about this finding
        </Link>
      </p>
    </div>
  );
}

export { kevLabel, epssLabel, riskScoreLabel, riskPriority, priorityClass };
