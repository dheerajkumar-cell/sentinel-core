"use client";

import { useCallback, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { AppHeader } from "@/components/AppHeader";
import {
  AiAnalysisDetail,
  aiClassificationClass,
} from "@/components/AiAnalysisDetail";
import { AiScanSummary } from "@/components/AiScanSummary";
import { AiSecurityInsights } from "@/components/AiSecurityInsights";
import {
  priorityClass,
  riskPriority,
  riskScoreLabel,
} from "@/components/FindingDetailCard";
import {
  getAiAnalysis,
  getAiScanAnalysis,
  getStoredToken,
  listAiAnalyses,
  listAiInsights,
  listVulnerabilityScans,
  type AiAnalysisDetailResponse,
  type AiAnalysisListResponse,
  type AiScanAnalysis,
  type AiSecurityInsight,
  type AnalystFeedback,
  type VulnScanStatus,
} from "@/lib/api";
import { classificationLabel, confidenceLabel, scanOptionLabel } from "@/lib/labels";

type IntelligenceTab = "overview" | "insights" | "findings" | "scan-summary";

function severityClass(value: string): string {
  if (value === "critical" || value === "high") return "badge status-failed";
  if (value === "medium") return "badge status-queued";
  return "badge status-completed";
}

function dateLabel(value?: string | null): string {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? value : date.toLocaleString();
}

export default function AiAnalysisPage() {
  const router = useRouter();
  const [tab, setTab] = useState<IntelligenceTab>("overview");
  const [data, setData] = useState<AiAnalysisListResponse | null>(null);
  const [insights, setInsights] = useState<AiSecurityInsight[]>([]);
  const [insightCategory, setInsightCategory] = useState("");
  const [insightImportance, setInsightImportance] = useState("");
  const [insightValidation, setInsightValidation] = useState("");
  const [insightsLoading, setInsightsLoading] = useState(true);
  const [selectedScanId, setSelectedScanId] = useState("");
  const [recentScans, setRecentScans] = useState<VulnScanStatus[]>([]);
  const [scanAnalysis, setScanAnalysis] = useState<AiScanAnalysis | null>(null);
  const [scanLoading, setScanLoading] = useState(false);
  const [detail, setDetail] = useState<AiAnalysisDetailResponse | null>(null);
  const [classification, setClassification] = useState("");
  const [severity, setSeverity] = useState("");
  const [priority, setPriority] = useState("");
  const [status, setStatus] = useState("");
  const [minConfidence, setMinConfidence] = useState("");
  const [loading, setLoading] = useState(true);
  const [detailLoading, setDetailLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    const token = getStoredToken();
    if (!token) {
      router.replace("/");
      return;
    }
    setLoading(true);
    setError(null);
    try {
      setData(
        await listAiAnalyses(token, {
          classification: classification || undefined,
          severity: severity || undefined,
          priority: priority || undefined,
          status: status || undefined,
          min_confidence: minConfidence
            ? Number(minConfidence)
            : undefined,
        })
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load AI analyses");
    } finally {
      setLoading(false);
    }
  }, [classification, minConfidence, priority, router, severity, status]);

  useEffect(() => {
    void load();
  }, [load]);

  const loadInsights = useCallback(async () => {
    const token = getStoredToken();
    if (!token) return;
    setInsightsLoading(true);
    try {
      const response = await listAiInsights(token, {
        category: insightCategory || undefined,
        importance: insightImportance || undefined,
        requires_validation:
          insightValidation === "" ? undefined : insightValidation === "true",
      });
      setInsights(response.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load AI insights");
    } finally {
      setInsightsLoading(false);
    }
  }, [insightCategory, insightImportance, insightValidation]);

  useEffect(() => {
    void loadInsights();
  }, [loadInsights]);

  useEffect(() => {
    const token = getStoredToken();
    if (!token) return;
    void listVulnerabilityScans(token, { status: "completed", limit: 25 })
      .then((response) => setRecentScans(response.items))
      .catch(() => setRecentScans([]));
  }, []);

  useEffect(() => {
    const findingId = new URLSearchParams(window.location.search).get("finding");
    if (findingId) {
      setTab("findings");
      void openDetail(findingId);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps -- initial deep link only
  }, []);

  async function openDetail(findingId: string) {
    const token = getStoredToken();
    if (!token) return;
    setDetailLoading(true);
    setError(null);
    try {
      setDetail(await getAiAnalysis(token, findingId));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load analysis");
    } finally {
      setDetailLoading(false);
    }
  }

  function addFeedback(feedback: AnalystFeedback) {
    setDetail((current) =>
      current
        ? { ...current, feedback: [feedback, ...current.feedback] }
        : current
    );
  }

  async function openScanSummary(scanId: string) {
    setSelectedScanId(scanId);
    setScanAnalysis(null);
    if (!scanId) return;
    const token = getStoredToken();
    if (!token) return;
    setScanLoading(true);
    setError(null);
    try {
      setScanAnalysis(await getAiScanAnalysis(token, scanId));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load scan summary");
    } finally {
      setScanLoading(false);
    }
  }

  const overview = data?.overview;
  const token = getStoredToken() || "";
  const cards = [
    ["Total analyzed", overview?.total_analyzed ?? 0],
    ["Likely valid", overview?.likely_valid ?? 0],
    ["Needs review", overview?.needs_review ?? 0],
    ["Likely false positive", overview?.likely_false_positive ?? 0],
    ["High-importance insights", overview?.high_importance_insights ?? 0],
    ["Requires validation", overview?.requires_validation ?? 0],
    ["Average confidence", (overview?.average_confidence ?? 0).toFixed(2)],
  ];
  const scanOptions = recentScans.length
    ? recentScans
    : Array.from(
        new Set(
          (data?.items || [])
            .map(({ finding }) => finding.scan_id)
            .filter((value): value is string => Boolean(value))
        )
      ).map((scanId) => ({ scan_id: scanId, status: "completed", progress: 100 }));
  const hasFilters = Boolean(
    classification || severity || priority || status || minConfidence
  );

  function clearFilters() {
    setClassification("");
    setSeverity("");
    setPriority("");
    setStatus("");
    setMinConfidence("");
  }

  return (
    <main className="shell">
      <AppHeader />
      <div className="page-heading">
        <div>
          <h1>AI Intelligence</h1>
          <p className="muted">
            Evidence-grounded finding analysis and scan-level security insights.
            Deterministic scanner, threat-intelligence, and risk data remain unchanged.
          </p>
        </div>
      </div>

      <div className="tabs" aria-label="AI Intelligence sections">
        {(
          [
            ["overview", "Overview"],
            ["insights", "Security Insights"],
            ["findings", "Finding Analysis"],
            ["scan-summary", "Scan Summary"],
          ] as const
        ).map(([value, label]) => (
          <button
            key={value}
            type="button"
            className={tab === value ? "tab active" : "tab"}
            onClick={() => setTab(value)}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === "overview" ? (
      <>
      <div className="summary-grid">
        {cards.map(([label, value]) => (
          <div key={String(label)} className="stat-card">
            <div className="label">{label}</div>
            <div className="value">{value}</div>
          </div>
        ))}
      </div>
      <section className="card" style={{ marginTop: "1.25rem" }}>
        <h2 className="section-title">Priority AI Insights</h2>
        {insightsLoading ? <p className="loading">Loading insights…</p> : null}
        <AiSecurityInsights token={token} insights={insights.slice(0, 3)} />
      </section>
      </>
      ) : null}

      {tab === "insights" ? (
      <section className="card">
        <div className="section-heading">
          <div>
            <h2 className="section-title">Security Insights</h2>
            <p className="muted small">AI-generated from bounded scan aggregates.</p>
          </div>
        </div>
        <div className="filter-bar insight-filters">
          <label>
            Category
            <select value={insightCategory} onChange={(event) => setInsightCategory(event.target.value)}>
              <option value="">all</option>
              <option value="risk_concentration">risk concentration</option>
              <option value="attack_surface">attack surface</option>
              <option value="technology">technology</option>
              <option value="vulnerability_cluster">vulnerability cluster</option>
              <option value="prioritization">prioritization</option>
              <option value="remediation_opportunity">remediation opportunity</option>
              <option value="anomaly">anomaly</option>
            </select>
          </label>
          <label>
            Importance
            <select value={insightImportance} onChange={(event) => setInsightImportance(event.target.value)}>
              <option value="">all</option>
              <option value="critical">critical</option>
              <option value="high">high</option>
              <option value="medium">medium</option>
              <option value="low">low</option>
              <option value="informational">informational</option>
            </select>
          </label>
          <label>
            Validation
            <select value={insightValidation} onChange={(event) => setInsightValidation(event.target.value)}>
              <option value="">all</option>
              <option value="true">required</option>
              <option value="false">not required</option>
            </select>
          </label>
        </div>
        {insightsLoading ? <p className="loading">Loading insights…</p> : null}
        <AiSecurityInsights token={token} insights={insights} />
      </section>
      ) : null}

      {tab === "scan-summary" ? (
      <section className="card">
        <h2 className="section-title">Scan Intelligence Summary</h2>
        <label style={{ maxWidth: 520 }}>
          Vulnerability scan
          <select
            value={selectedScanId}
            onChange={(event) => void openScanSummary(event.target.value)}
          >
            <option value="">Select a scan</option>
            {scanOptions.map((scan) => (
              <option value={scan.scan_id} key={scan.scan_id}>
                {scanOptionLabel(scan)}
              </option>
            ))}
          </select>
        </label>
        {scanLoading ? <p className="loading">Loading scan intelligence…</p> : null}
        <AiScanSummary analysis={scanAnalysis} />
      </section>
      ) : null}

      {tab === "findings" ? (
      <section className="card" style={{ marginTop: "1.25rem" }}>
        <div className="section-heading">
          <div>
            <h2 className="section-title">Analyzed Findings</h2>
            <p className="muted small">
              {data?.total ?? 0} result{data?.total === 1 ? "" : "s"}
            </p>
          </div>
          {hasFilters ? (
            <button
              type="button"
              className="btn-ghost btn-small"
              onClick={clearFilters}
            >
              Clear filters
            </button>
          ) : null}
        </div>
        <div className="filter-bar">
          <label>
            Classification
            <select value={classification} onChange={(e) => setClassification(e.target.value)}>
              <option value="">all</option>
              <option value="likely_valid">likely valid</option>
              <option value="needs_review">needs review</option>
              <option value="likely_false_positive">likely false positive</option>
            </select>
          </label>
          <label>
            Severity
            <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
              <option value="">all</option>
              <option value="critical">critical</option>
              <option value="high">high</option>
              <option value="medium">medium</option>
              <option value="low">low</option>
              <option value="info">info</option>
            </select>
          </label>
          <label>
            Priority
            <select value={priority} onChange={(e) => setPriority(e.target.value)}>
              <option value="">all</option>
              <option value="critical">critical</option>
              <option value="high">high</option>
              <option value="medium">medium</option>
              <option value="low">low</option>
              <option value="informational">informational</option>
            </select>
          </label>
          <label>
            Analysis status
            <select value={status} onChange={(e) => setStatus(e.target.value)}>
              <option value="">all</option>
              <option value="available">available</option>
              <option value="partial">partial</option>
              <option value="unavailable">unavailable</option>
            </select>
          </label>
          <label>
            Minimum confidence
            <select
              value={minConfidence}
              onChange={(e) => setMinConfidence(e.target.value)}
            >
              <option value="">any</option>
              <option value="0.5">0.50</option>
              <option value="0.7">0.70</option>
              <option value="0.9">0.90</option>
            </select>
          </label>
        </div>

        {loading ? <p className="loading">Loading AI analyses…</p> : null}
        {error ? <p className="error">{error}</p> : null}
        {!loading && !error && !data?.items.length ? (
          <p className="muted">
            No AI analyses match these filters. Run a scan with AI enabled to
            populate this page.
          </p>
        ) : null}

        {data?.items.length ? (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Finding</th>
                  <th>Severity</th>
                  <th>Risk</th>
                  <th>Priority</th>
                  <th>AI classification</th>
                  <th>Confidence</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {data.items.map(({ analysis, finding }) => {
                  const riskPriorityValue = riskPriority(finding.risk);
                  return (
                    <tr key={analysis.analysis_id}>
                      <td>
                        <div>{finding.title}</div>
                        <div className="muted small mono">
                          {finding.asset || finding.asset_id.slice(0, 8)}
                        </div>
                      </td>
                      <td>
                        <span className={severityClass(finding.severity)}>
                          {finding.severity}
                        </span>
                      </td>
                      <td>{riskScoreLabel(finding.risk)}</td>
                      <td>
                        {riskPriorityValue ? (
                          <span className={priorityClass(riskPriorityValue)}>
                            {riskPriorityValue}
                          </span>
                        ) : (
                          "—"
                        )}
                      </td>
                      <td>
                        <span className={aiClassificationClass(analysis.classification)}>
                          {classificationLabel(analysis.classification)}
                        </span>
                        <div className="muted small">
                          {analysis.status === "unavailable"
                            ? "Unavailable"
                            : dateLabel(analysis.created_at)}
                        </div>
                      </td>
                      <td>
                        {confidenceLabel(analysis.confidence)}
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn-ghost btn-small"
                          onClick={() => void openDetail(finding.finding_id)}
                        >
                          View
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : null}
        {detailLoading ? <p className="loading">Loading detail…</p> : null}
      </section>
      ) : null}

      {detail ? (
        <AiAnalysisDetail
          token={token}
          detail={detail}
          onClose={() => setDetail(null)}
          onFeedback={addFeedback}
        />
      ) : null}
    </main>
  );
}
