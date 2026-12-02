"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { AppHeader } from "@/components/AppHeader";
import { ExposureScatter, type ScatterPoint } from "@/components/charts/ExposureScatter";
import { RadarChart, type RadarAxis } from "@/components/charts/RadarChart";
import { RiskDial } from "@/components/charts/RiskDial";
import { SeverityBars, type BarRow } from "@/components/charts/SeverityBars";
import { Sparkline } from "@/components/charts/Sparkline";
import {
  fetchActivity,
  fetchFindingsBreakdown,
  fetchOverview,
  getStoredToken,
  listVulnerabilityFindings,
  listVulnerabilityScans,
  type ActivityItem,
  type FindingsBreakdown,
  type OverviewResponse,
  type VulnFinding,
  type VulnScanStatus,
} from "@/lib/api";
import { latestScanForOverview } from "@/lib/overviewScans";

/* ------------------------------------------------------------------ */
/* Derivation helpers — pure, so they stay easy to reason about/test.  */
/* ------------------------------------------------------------------ */

const FINDING_SAMPLE = 200;

/** VulnCoverage status strings -> a 0-100 radar axis value. */
const COVERAGE_SCORE: Record<string, number> = {
  completed: 100,
  partial: 60,
  failed: 25,
  not_scanned: 8,
  not_configured: 0,
};

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"] as const;
type SeverityKey = (typeof SEVERITY_ORDER)[number];

const SEVERITY_TONE: Record<SeverityKey, BarRow["tone"]> = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
  info: "info",
};

type PostureBand = {
  label: string;
  tone: "critical" | "high" | "medium" | "low" | "info";
};

function postureFor(score: number): PostureBand {
  if (score >= 80) return { label: "Imminent risk", tone: "critical" };
  if (score >= 60) return { label: "Elevated risk", tone: "high" };
  if (score >= 40) return { label: "Moderate risk", tone: "medium" };
  if (score >= 20) return { label: "Contained", tone: "low" };
  return { label: "Baseline", tone: "info" };
}

function tierFor(finding: VulnFinding): ScatterPoint["tier"] {
  const priority = finding.risk?.priority;
  if (
    priority === "critical" ||
    priority === "high" ||
    priority === "medium" ||
    priority === "low" ||
    priority === "informational"
  ) {
    return priority;
  }
  return finding.severity === "info" ? "informational" : finding.severity;
}

/** Risk score if the P11 engine scored it, else a CVSS-derived stand-in. */
function riskValue(finding: VulnFinding): number {
  const scored = finding.risk?.risk_score;
  if (typeof scored === "number" && Number.isFinite(scored)) return scored;
  if (typeof finding.cvss === "number" && Number.isFinite(finding.cvss)) {
    return Math.round(finding.cvss * 10);
  }
  const fallback: Record<string, number> = {
    critical: 85,
    high: 65,
    medium: 45,
    low: 25,
    info: 8,
  };
  return fallback[finding.severity] ?? 8;
}

/** EPSS percentile is the better x-axis; probability clusters near zero. */
function exploitability(finding: VulnFinding): number {
  const epss = finding.threat_intelligence?.epss;
  if (typeof epss?.percentile === "number") return epss.percentile;
  if (typeof epss?.probability === "number") return epss.probability;
  return 0;
}

function isKev(finding: VulnFinding): boolean {
  return finding.threat_intelligence?.cisa_kev?.known_exploited === true;
}

type ExposureGroup = {
  key: string;
  title: string;
  cve: string | null;
  assets: number;
  peakRisk: number;
  kev: boolean;
  severity: SeverityKey;
};

function groupExposures(findings: VulnFinding[]): ExposureGroup[] {
  const groups = new Map<string, ExposureGroup & { assetIds: Set<string> }>();

  for (const finding of findings) {
    const key = finding.cve ?? finding.title;
    const existing = groups.get(key);
    const severity = (finding.severity === "info" ? "info" : finding.severity) as SeverityKey;

    if (existing) {
      existing.assetIds.add(finding.asset ?? finding.asset_id);
      existing.peakRisk = Math.max(existing.peakRisk, riskValue(finding));
      existing.kev = existing.kev || isKev(finding);
      existing.assets = existing.assetIds.size;
      continue;
    }

    const assetIds = new Set<string>([finding.asset ?? finding.asset_id]);
    groups.set(key, {
      key,
      title: finding.title,
      cve: finding.cve ?? null,
      assets: assetIds.size,
      peakRisk: riskValue(finding),
      kev: isKev(finding),
      severity,
      assetIds,
    });
  }

  return Array.from(groups.values())
    .sort((a, b) => {
      if (a.kev !== b.kev) return a.kev ? -1 : 1;
      if (b.peakRisk !== a.peakRisk) return b.peakRisk - a.peakRisk;
      return b.assets - a.assets;
    })
    .map(({ assetIds: _assetIds, ...group }) => group);
}

function topAssets(findings: VulnFinding[], limit = 5): BarRow[] {
  const byAsset = new Map<string, { total: number; count: number; worst: SeverityKey }>();

  for (const finding of findings) {
    const label = finding.asset ?? finding.asset_id;
    const entry = byAsset.get(label) ?? { total: 0, count: 0, worst: "info" as SeverityKey };
    entry.total += riskValue(finding);
    entry.count += 1;
    const severity = (finding.severity === "info" ? "info" : finding.severity) as SeverityKey;
    if (SEVERITY_ORDER.indexOf(severity) < SEVERITY_ORDER.indexOf(entry.worst)) {
      entry.worst = severity;
    }
    byAsset.set(label, entry);
  }

  return Array.from(byAsset.entries())
    .sort((a, b) => b[1].total - a[1].total)
    .slice(0, limit)
    .map(([label, entry]) => ({
      label,
      value: entry.total,
      note: `${entry.count} finding${entry.count === 1 ? "" : "s"}`,
      tone: SEVERITY_TONE[entry.worst],
    }));
}

function breakdownHasCounts(breakdown: FindingsBreakdown | null): boolean {
  const bySeverity = breakdown?.by_severity;
  if (!bySeverity) return false;
  return Object.values(bySeverity).some((value) => value > 0);
}

function scanTrend(scans: VulnScanStatus[]): number[] {
  const buckets = new Map<string, number>();
  for (const scan of scans) {
    const stamp = scan.created_at ?? scan.start_time;
    if (!stamp) continue;
    const day = stamp.slice(0, 10);
    buckets.set(day, (buckets.get(day) ?? 0) + 1);
  }
  return Array.from(buckets.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([, count]) => count);
}

function formatWhen(value?: string | null): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function statusClass(status?: string | null): string {
  const key = (status ?? "").toLowerCase();
  if (key === "completed") return "status-completed";
  if (key === "running") return "status-running";
  if (key === "failed" || key === "cancelled") return "status-failed";
  return "status-queued";
}

/* ------------------------------------------------------------------ */

export default function DashboardPage() {
  const router = useRouter();
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [breakdown, setBreakdown] = useState<FindingsBreakdown | null>(null);
  const [scans, setScans] = useState<VulnScanStatus[]>([]);
  const [findings, setFindings] = useState<VulnFinding[]>([]);
  const [findingsTotal, setFindingsTotal] = useState(0);
  const [activity, setActivity] = useState<ActivityItem[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshedAt, setRefreshedAt] = useState<string | null>(null);

  const load = useCallback(
    async (token: string) => {
      const [overviewRes, breakdownRes, scansRes, activityRes] =
        await Promise.allSettled([
          fetchOverview(token),
          fetchFindingsBreakdown(token),
          listVulnerabilityScans(token, { limit: 12 }),
          fetchActivity(token, 6),
        ]);

      const listedScans =
        scansRes.status === "fulfilled" ? scansRes.value.items ?? [] : [];
      const focus = latestScanForOverview(listedScans);
      let findingsRes: PromiseSettledResult<{
        items: VulnFinding[];
        total: number;
      }>;
      if (focus) {
        try {
          findingsRes = {
            status: "fulfilled",
            value: await listVulnerabilityFindings(token, {
              scan_id: focus.scan_id,
              limit: FINDING_SAMPLE,
            }),
          };
        } catch (reason) {
          findingsRes = { status: "rejected", reason };
        }
      } else {
        findingsRes = { status: "fulfilled", value: { items: [], total: 0 } };
      }

      if (overviewRes.status === "fulfilled") setOverview(overviewRes.value);
      if (breakdownRes.status === "fulfilled") setBreakdown(breakdownRes.value);
      if (scansRes.status === "fulfilled") setScans(listedScans);
      if (findingsRes.status === "fulfilled") {
        setFindings(findingsRes.value.items ?? []);
        setFindingsTotal(findingsRes.value.total ?? 0);
      } else {
        setFindings([]);
        setFindingsTotal(0);
      }
      if (activityRes.status === "fulfilled") setActivity(activityRes.value.items ?? []);

      // Only surface an error when nothing at all came back — a single
      // degraded service should not blank the whole dashboard.
      const allFailed = [overviewRes, breakdownRes, scansRes, findingsRes].every(
        (result) => result.status === "rejected"
      );
      if (allFailed) {
        const first = overviewRes.status === "rejected" ? overviewRes.reason : null;
        setError(first instanceof Error ? first.message : "Failed to load dashboard");
      } else {
        setError(null);
      }
      setRefreshedAt(new Date().toLocaleTimeString());
    },
    []
  );

  useEffect(() => {
    const token = getStoredToken();
    if (!token) {
      router.replace("/");
      return;
    }

    let cancelled = false;
    (async () => {
      try {
        await load(token);
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [router, load]);

  const latestScored = useMemo(() => latestScanForOverview(scans), [scans]);

  const radarAxes = useMemo<RadarAxis[]>(() => {
    const coverage = latestScored?.result?.coverage;
    const axis = (label: string, status?: string): RadarAxis => ({
      label,
      value: COVERAGE_SCORE[(status ?? "not_scanned").toLowerCase()] ?? 8,
      caption: (status ?? "not scanned").replace(/_/g, " "),
    });
    return [
      axis("Network", coverage?.network),
      axis("Web", coverage?.web),
      axis("TLS", coverage?.tls),
      axis("API", coverage?.api),
      axis("Auth", coverage?.authenticated),
    ];
  }, [latestScored]);

  const peakRisk = useMemo(() => {
    if (findings.length === 0) return 0;
    return Math.max(...findings.map(riskValue));
  }, [findings]);

  const posture = postureFor(peakRisk);

  const kevCount = useMemo(() => findings.filter(isKev).length, [findings]);

  const severityRows = useMemo<BarRow[]>(() => {
    const counts = new Map<SeverityKey, number>();
    for (const key of SEVERITY_ORDER) counts.set(key, 0);

    const fromBreakdown = breakdown?.by_severity ?? null;
    if (breakdownHasCounts(breakdown) && fromBreakdown) {
      for (const [key, value] of Object.entries(fromBreakdown)) {
        const normalized = (key.toLowerCase() === "informational" ? "info" : key.toLowerCase()) as SeverityKey;
        if (counts.has(normalized)) counts.set(normalized, (counts.get(normalized) ?? 0) + value);
      }
    } else {
      for (const finding of findings) {
        const normalized = (finding.severity === "info" ? "info" : finding.severity) as SeverityKey;
        counts.set(normalized, (counts.get(normalized) ?? 0) + 1);
      }
    }

    return SEVERITY_ORDER.map((key) => ({
      label: key === "info" ? "Informational" : key[0].toUpperCase() + key.slice(1),
      value: counts.get(key) ?? 0,
      tone: SEVERITY_TONE[key],
    }));
  }, [breakdown, findings]);

  const scatterPoints = useMemo<ScatterPoint[]>(
    () =>
      findings.slice(0, 120).map((finding) => ({
        id: finding.finding_id,
        x: exploitability(finding),
        y: riskValue(finding),
        tier: tierFor(finding),
        kev: isKev(finding),
        label: finding.cve ?? finding.title,
        sublabel: finding.asset ?? undefined,
      })),
    [findings]
  );

  const exposures = useMemo(() => groupExposures(findings).slice(0, 8), [findings]);
  const assetRows = useMemo(() => topAssets(findings), [findings]);
  const trend = useMemo(() => scanTrend(scans), [scans]);

  const completedScans = overview?.completed ?? 0;
  const runningScans = (overview?.running ?? 0) + (overview?.queued ?? 0);

  return (
    <main className="shell">
      <AppHeader />

      <div className="page-heading ov-heading">
        <div>
          <h1>Overview</h1>
          <p>
            Attack-surface posture for the latest vulnerability scan
            {latestScored?.target ? ` · ${latestScored.target}` : ""}.
          </p>
        </div>
        <div className="ov-heading-meta">
          {refreshedAt ? <span className="muted small">Updated {refreshedAt}</span> : null}
          <span className={`posture-pill tone-${posture.tone}`}>
            <span className="posture-dot" aria-hidden="true" />
            {posture.label}
          </span>
        </div>
      </div>

      {loading ? <p className="loading">Loading posture…</p> : null}
      {error ? <p className="error">{error}</p> : null}

      {!loading ? (
        <div className="ov-grid">
          <section className="card ov-hero" aria-labelledby="ov-coverage">
            <header className="panel-head">
              <h2 className="panel-title" id="ov-coverage">
                Scan coverage
              </h2>
              <span className="muted small">
                {latestScored?.name ?? latestScored?.target ?? "Latest scan"}
              </span>
            </header>
            <RadarChart axes={radarAxes} />
            <p className="muted small ov-hero-note">
              Depth reached per dimension on the most recent scan that reported coverage.
            </p>
          </section>

          <section className="ov-kpis" aria-label="Key metrics">
            <article className="card ov-kpi ov-kpi-dial">
              <RiskDial
                score={peakRisk}
                label="Peak risk"
                tone={`var(--sev-${posture.tone})`}
              />
              <div>
                <div className="kpi-label">Highest scored finding</div>
                <div className="muted small">
                  {findings.length > 0
                    ? `on ${latestScored?.target ?? "the latest scan"}`
                    : "no scored findings yet"}
                </div>
              </div>
            </article>

            <article className="card ov-kpi">
              <div className="kpi-label">Open findings</div>
              <div className="kpi-value">{findingsTotal.toLocaleString()}</div>
              <div className="muted small">
                {severityRows[0]?.value ?? 0} critical · {severityRows[1]?.value ?? 0} high
              </div>
            </article>

            <article className="card ov-kpi">
              <div className="kpi-label">Known exploited</div>
              <div className="kpi-value tone-critical">{kevCount.toLocaleString()}</div>
              <div className="muted small">confirmed in CISA KEV</div>
            </article>

            <article className="card ov-kpi">
              <div className="kpi-label">Scans completed</div>
              <div className="kpi-value">{completedScans.toLocaleString()}</div>
              <div className="kpi-spark">
                <Sparkline values={trend} ariaLabel="Scan volume trend" />
                <span className="muted small">{runningScans} in flight</span>
              </div>
            </article>
          </section>

          <section className="card ov-scatter" aria-labelledby="ov-exploitability">
            <header className="panel-head">
              <h2 className="panel-title" id="ov-exploitability">
                Exploitability vs risk
              </h2>
              <span className="muted small">EPSS percentile · risk score</span>
            </header>
            {scatterPoints.length > 0 ? (
              <ExposureScatter points={scatterPoints} />
            ) : (
              <p className="muted small">
                No scored findings yet — run a vulnerability scan to populate this view.
              </p>
            )}
          </section>

          <aside className="card ov-rail" aria-labelledby="ov-exposures">
            <header className="panel-head">
              <h2 className="panel-title" id="ov-exposures">
                Most critical exposures
              </h2>
            </header>
            {exposures.length > 0 ? (
              <ol className="exposure-list">
                {exposures.map((exposure, index) => (
                  <li key={exposure.key} className="exposure-row" title={exposure.title}>
                    <span className="exposure-rank">{index + 1}</span>
                    <span className="exposure-body">
                      <span className="exposure-title">{exposure.cve ?? exposure.title}</span>
                      <span className="exposure-meta muted small">
                        {exposure.assets} asset{exposure.assets === 1 ? "" : "s"} · risk{" "}
                        {Math.round(exposure.peakRisk)}
                        {exposure.kev ? " · KEV" : ""}
                      </span>
                    </span>
                    <span className={`sev-chip tone-${exposure.severity}`}>
                      {exposure.severity}
                    </span>
                  </li>
                ))}
              </ol>
            ) : (
              <p className="muted small">Nothing scored yet.</p>
            )}

            {activity.length > 0 ? (
              <>
                <header className="panel-head panel-head-sub">
                  <h3 className="panel-title">Recent activity</h3>
                </header>
                <ul className="activity-list">
                  {activity.map((item) => (
                    <li key={`${item.type}-${item.id}`}>
                      <span className={`badge ${statusClass(item.status)}`}>
                        {item.status ?? item.type}
                      </span>
                      <span className="activity-name">{item.name ?? item.target ?? item.id}</span>
                      <span className="muted small">{formatWhen(item.updated_at ?? item.created_at)}</span>
                    </li>
                  ))}
                </ul>
              </>
            ) : null}
          </aside>

          <section className="card ov-severity" aria-labelledby="ov-severity-heading">
            <header className="panel-head">
              <h2 className="panel-title" id="ov-severity-heading">
                Severity mix
              </h2>
            </header>
            <SeverityBars rows={severityRows} emptyLabel="No findings recorded yet" />
          </section>

          <section className="card ov-assets" aria-labelledby="ov-assets-heading">
            <header className="panel-head">
              <h2 className="panel-title" id="ov-assets-heading">
                Most exposed assets
              </h2>
              <span className="muted small">cumulative risk</span>
            </header>
            <SeverityBars rows={assetRows} emptyLabel="No scored assets yet" />
          </section>

          <section className="card ov-table" aria-labelledby="ov-scans-heading">
            <header className="panel-head">
              <h2 className="panel-title" id="ov-scans-heading">
                Recent vulnerability scans
              </h2>
              <span className="muted small">{scans.length} shown</span>
            </header>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Scan</th>
                    <th>Target</th>
                    <th>Status</th>
                    <th>Assets</th>
                    <th>Findings</th>
                    <th>Completed</th>
                  </tr>
                </thead>
                <tbody>
                  {scans.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="muted small">
                        No vulnerability scans yet.
                      </td>
                    </tr>
                  ) : (
                    scans.map((scan) => (
                      <tr key={scan.scan_id}>
                        <td>{scan.name ?? scan.scan_id.slice(0, 8)}</td>
                        <td className="mono small">{scan.target ?? "—"}</td>
                        <td>
                          <span className={`badge ${statusClass(scan.status)}`}>{scan.status}</span>
                        </td>
                        <td>
                          {scan.assets_scanned ?? 0}
                          {scan.assets_total ? ` / ${scan.assets_total}` : ""}
                        </td>
                        <td>{scan.result?.findings?.length ?? 0}</td>
                        <td className="small">{formatWhen(scan.end_time ?? scan.updated_at)}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      ) : null}
    </main>
  );
}
