"use client";

import { FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { AppHeader } from "@/components/AppHeader";
import {
  gatherIntelligence,
  getStoredToken,
  listDiscoveryJobs,
  listIntelligenceJobs,
  listWebEnumJobs,
  pollDiscoveryJob,
  pollIntelligenceJob,
  pollWebEnumJob,
  startAssetDiscovery,
  startWebEnum,
  type DiscoveryJob,
  type IntelligenceJob,
  type ScanMode,
  type TargetKind,
  type WebEnumJob,
  type WebEnumResult,
} from "@/lib/api";
import {
  buildCombinedReport,
  downloadCsvReport,
  downloadPdfReport,
  downloadWebEnumCsv,
  type DiscoveryResult,
} from "@/lib/reports";

type PipelineStage =
  | "idle"
  | "discovery"
  | "intelligence"
  | "web"
  | "done"
  | "failed";

function looksLikeDomain(value: string): boolean {
  const v = value.trim().replace(/\.$/, "").toLowerCase();
  if (!v || v.includes(" ") || v.includes("/")) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) return false;
  return /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/i.test(
    v
  );
}

export default function DiscoveryPage() {
  const router = useRouter();
  const [scanMode, setScanMode] = useState<ScanMode>("dns");
  const [kind, setKind] = useState<TargetKind>("domain");
  const [value, setValue] = useState("");
  const [orgName, setOrgName] = useState("");
  const [discoveryJobs, setDiscoveryJobs] = useState<DiscoveryJob[]>([]);
  const [intelligenceJobs, setIntelligenceJobs] = useState<IntelligenceJob[]>(
    []
  );
  const [webJobs, setWebJobs] = useState<WebEnumJob[]>([]);
  const [discoveryJob, setDiscoveryJob] = useState<DiscoveryJob | null>(null);
  const [intelligenceJob, setIntelligenceJob] =
    useState<IntelligenceJob | null>(null);
  const [webJob, setWebJob] = useState<WebEnumJob | null>(null);
  const [stage, setStage] = useState<PipelineStage>("idle");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);

  const refresh = useCallback(async () => {
    const token = getStoredToken();
    if (!token) {
      router.replace("/");
      return;
    }
    const [dJobs, iJobs, wJobs] = await Promise.all([
      listDiscoveryJobs(token),
      listIntelligenceJobs(token),
      listWebEnumJobs(token).catch(() => [] as WebEnumJob[]),
    ]);
    setDiscoveryJobs(dJobs);
    setIntelligenceJobs(iJobs);
    setWebJobs(wJobs);
  }, [router]);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        await refresh();
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Failed to load");
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [refresh]);

  const report = useMemo(
    () => buildCombinedReport(discoveryJob, intelligenceJob),
    [discoveryJob, intelligenceJob]
  );

  const discoveryResult = discoveryJob?.result as
    | DiscoveryResult
    | null
    | undefined;
  const profile = intelligenceJob?.profile;
  const webResult = (webJob?.result || null) as WebEnumResult | null;
  const dnsReportReady = Boolean(discoveryResult || profile);
  const webReportReady = Boolean(webResult);

  async function onSubmitDns(token: string, targetValue: string, org?: string) {
    setStage("discovery");
    const dJob = await startAssetDiscovery(token, {
      value: targetValue,
      kind,
      organization_name: org,
      sync: false,
      use_cache: false,
    });
    setDiscoveryJob(dJob);

    const dDone = await pollDiscoveryJob(token, dJob.id, setDiscoveryJob);
    setDiscoveryJob(dDone);

    if (dDone.status === "failed") {
      setStage("failed");
      setError(dDone.error_message || "Discovery failed");
      await refresh();
      return;
    }

    setStage("intelligence");
    const iJob = await gatherIntelligence(token, {
      value: targetValue,
      kind,
      organization_name: org,
      sync: false,
      use_cache: false,
    });
    setIntelligenceJob(iJob);

    const iDone = await pollIntelligenceJob(
      token,
      iJob.id,
      setIntelligenceJob
    );
    setIntelligenceJob(iDone);

    if (iDone.status === "failed" && !dDone.result) {
      setStage("failed");
      setError(iDone.error_message || "Intelligence failed");
    } else {
      setStage("done");
      if (iDone.status === "failed") {
        setError(
          iDone.error_message ||
            "Intelligence failed; discovery results are still available for export."
        );
      }
    }
  }

  async function onSubmitWeb(token: string, targetValue: string) {
    setStage("web");
    // Prefer last completed discovery job for this target (resolved hosts)
    const linked = discoveryJobs.find(
      (j) =>
        j.target_value === targetValue &&
        j.result &&
        (j.status === "completed" || j.status === "partial")
    );
    const wJob = await startWebEnum(token, {
      value: targetValue,
      hosts: linked ? undefined : [targetValue],
      discovery_job_id: linked?.id,
      sync: false,
    });
    setWebJob(wJob);

    const wDone = await pollWebEnumJob(token, wJob.id, setWebJob);
    setWebJob(wDone);

    if (wDone.status === "failed") {
      setStage("failed");
      setError(wDone.error_message || "Web enumeration failed");
    } else {
      setStage("done");
    }
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    const token = getStoredToken();
    if (!token) {
      router.replace("/");
      return;
    }
    setError(null);
    setSubmitting(true);
    setDiscoveryJob(null);
    setIntelligenceJob(null);
    setWebJob(null);

    const targetValue = value.trim();
    const org = orgName.trim() || undefined;

    try {
      if (scanMode === "web") {
        await onSubmitWeb(token, targetValue);
      } else {
        await onSubmitDns(token, targetValue, org);
      }
      setValue("");
      await refresh();
    } catch (err) {
      setStage("failed");
      setError(err instanceof Error ? err.message : "Scan failed");
    } finally {
      setSubmitting(false);
    }
  }

  function stageLabel(): string {
    switch (stage) {
      case "discovery":
        return "Running discovery…";
      case "intelligence":
        return "Gathering intelligence…";
      case "web":
        return "Running web enumeration…";
      case "done":
        return "Scan complete — report ready";
      case "failed":
        return "Scan failed";
      default:
        return "";
    }
  }

  return (
    <main className="shell">
      <AppHeader />
      <h1 style={{ marginTop: 0, fontFamily: "var(--font-display)" }}>
        Asset Scan
      </h1>
      <p className="muted" style={{ marginTop: "-0.5rem", marginBottom: "1.5rem" }}>
        Choose <strong>DNS discovery</strong> (subdomains + intelligence) or{" "}
        <strong>Web enumeration</strong> (live HTTP + paths). They are separate
        features.
      </p>

      <div className="card" style={{ marginBottom: "1.5rem", maxWidth: 640 }}>
        <form onSubmit={onSubmit}>
          {error ? <p className="error">{error}</p> : null}

          <label htmlFor="scanMode">Scan type</label>
          <select
            id="scanMode"
            value={scanMode}
            onChange={(e) => setScanMode(e.target.value as ScanMode)}
          >
            <option value="dns">DNS discovery</option>
            <option value="web">Web enumeration</option>
          </select>

          {scanMode === "dns" ? (
            <>
              <label htmlFor="kind">Target type</label>
              <select
                id="kind"
                value={kind}
                onChange={(e) => setKind(e.target.value as TargetKind)}
              >
                <option value="domain">Domain</option>
                <option value="organization">Organization</option>
                <option value="ip">IP</option>
                <option value="cidr">CIDR</option>
                <option value="asn">ASN</option>
              </select>
            </>
          ) : (
            <p className="muted" style={{ fontSize: "0.9rem" }}>
              Probes HTTP(S) on the host below. If a completed DNS discovery job
              exists for the same value, resolved subdomains are used
              automatically.
            </p>
          )}

          <label htmlFor="value">Value</label>
          <input
            id="value"
            value={value}
            onChange={(e) => {
              const next = e.target.value;
              setValue(next);
              if (
                scanMode === "dns" &&
                kind === "organization" &&
                looksLikeDomain(next)
              ) {
                setKind("domain");
              }
            }}
            placeholder={
              scanMode === "web"
                ? "example.com"
                : "example.com / AS13335 / 1.2.3.0/24"
            }
            required
          />

          {scanMode === "dns" ? (
            <>
              <label htmlFor="org">Organization name (optional)</label>
              <input
                id="org"
                value={orgName}
                onChange={(e) => setOrgName(e.target.value)}
                placeholder="Acme Corp"
              />
            </>
          ) : null}

          <button type="submit" disabled={submitting}>
            {submitting
              ? stageLabel() || "Scanning…"
              : scanMode === "web"
                ? "Start web enumeration"
                : "Start scan"}
          </button>
        </form>
      </div>

      {stage !== "idle" && scanMode === "dns" ? (
        <div className="card" style={{ marginBottom: "1.5rem" }}>
          <h2 className="section-title">Pipeline</h2>
          <ol className="pipeline-steps">
            <li
              className={
                stage === "discovery" ? "active" : discoveryJob ? "done" : ""
              }
            >
              1. Discovery
              {discoveryJob ? (
                <span className="muted">
                  {" "}
                  · {discoveryJob.status}
                  {typeof discoveryJob.progress === "number"
                    ? ` (${Math.round(discoveryJob.progress * 100)}%)`
                    : ""}
                </span>
              ) : null}
            </li>
            <li
              className={
                stage === "intelligence"
                  ? "active"
                  : intelligenceJob
                    ? "done"
                    : ""
              }
            >
              2. Intelligence
              {intelligenceJob ? (
                <span className="muted"> · {intelligenceJob.status}</span>
              ) : null}
            </li>
            <li className={stage === "done" && dnsReportReady ? "done" : ""}>
              3. Report
              {stage === "done" && dnsReportReady ? (
                <span className="muted"> · ready</span>
              ) : null}
            </li>
          </ol>
        </div>
      ) : null}

      {stage !== "idle" && (scanMode === "web" || webJob) ? (
        <div className="card" style={{ marginBottom: "1.5rem" }}>
          <h2 className="section-title">Web enumeration</h2>
          <p className="muted" style={{ marginTop: 0 }}>
            {webJob ? (
              <>
                Status: <span className="mono">{webJob.status}</span>
                {typeof webJob.progress === "number"
                  ? ` (${Math.round(webJob.progress * 100)}%)`
                  : ""}
              </>
            ) : (
              "Starting…"
            )}
          </p>
        </div>
      ) : null}

      {dnsReportReady ? (
        <div className="card" style={{ marginBottom: "1.5rem" }}>
          <h2 className="section-title">DNS report</h2>
          <p className="muted" style={{ marginTop: 0 }}>
            Combined discovery + intelligence for{" "}
            <span className="mono">{report.target}</span>
          </p>
          <div style={{ display: "flex", gap: "0.75rem", flexWrap: "wrap" }}>
            <button type="button" onClick={() => downloadCsvReport(report)}>
              Download CSV
            </button>
            <button
              type="button"
              className="btn-ghost"
              onClick={() => downloadPdfReport(report)}
            >
              Download PDF
            </button>
          </div>
        </div>
      ) : null}

      {webReportReady && webResult ? (
        <div className="card" style={{ marginBottom: "1.5rem" }}>
          <h2 className="section-title">Web report</h2>
          <p className="muted" style={{ marginTop: 0 }}>
            Live hosts: {(webResult.live_urls || []).length} · Paths:{" "}
            {(webResult.paths || []).length}
          </p>
          <button
            type="button"
            onClick={() =>
              downloadWebEnumCsv({
                target: webJob?.target_value || webResult.target || "unknown",
                generatedAt: new Date().toISOString(),
                jobId: webJob?.id,
                status: webJob?.status,
                liveUrls: webResult.live_urls || [],
                paths: webResult.paths || [],
                pluginsRun: webResult.plugins_run || [],
                pluginsSkipped: webResult.plugins_skipped || [],
              })
            }
          >
            Download web CSV
          </button>
        </div>
      ) : null}

      {dnsReportReady ? (
        <div className="grid" style={{ marginBottom: "1.5rem" }}>
          {[
            ["Subdomains", (discoveryResult?.subdomains || []).length],
            ["Resolved IPs", (discoveryResult?.resolved_ips || []).length],
            ["DNS records", (profile?.dns || []).length],
            ["Certificates", (profile?.certificates || []).length],
            ["ASN entries", (profile?.asn || []).length],
            [
              "Confidence",
              discoveryResult?.confidence?.overall ??
                profile?.confidence_score ??
                "—",
            ],
          ].map(([label, val]) => (
            <div key={String(label)} className="stat-card">
              <div className="label">{label}</div>
              <div className="value">{val}</div>
            </div>
          ))}
        </div>
      ) : null}

      {webReportReady ? (
        <div className="grid" style={{ marginBottom: "1.5rem" }}>
          {[
            ["Live URLs", (webResult?.live_urls || []).length],
            ["Paths found", (webResult?.paths || []).length],
            ["Plugins run", (webResult?.plugins_run || []).join(", ") || "—"],
            [
              "Plugins skipped",
              (webResult?.plugins_skipped || []).join(", ") || "—",
            ],
          ].map(([label, val]) => (
            <div key={String(label)} className="stat-card">
              <div className="label">{label}</div>
              <div className="value">{val}</div>
            </div>
          ))}
        </div>
      ) : null}

      {discoveryResult ? (
        <div className="card" style={{ marginBottom: "1.5rem" }}>
          <h2 className="section-title">Discovery result</h2>
          <pre className="json-block">
            {JSON.stringify(discoveryResult, null, 2)}
          </pre>
        </div>
      ) : null}

      {profile ? (
        <div className="card" style={{ marginBottom: "1.5rem" }}>
          <h2 className="section-title">Intelligence profile</h2>
          <pre className="json-block">{JSON.stringify(profile, null, 2)}</pre>
        </div>
      ) : null}

      {webResult ? (
        <div className="card" style={{ marginBottom: "1.5rem" }}>
          <h2 className="section-title">Web enumeration result</h2>
          <pre className="json-block">{JSON.stringify(webResult, null, 2)}</pre>
        </div>
      ) : null}

      {loading ? <p className="loading">Loading jobs…</p> : null}
      {!loading ? (
        <section>
          <h2 className="section-title">Recent discovery jobs</h2>
          {discoveryJobs.length === 0 ? (
            <p className="muted">No discovery jobs yet.</p>
          ) : (
            <div className="table-wrap" style={{ marginBottom: "1.5rem" }}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Target</th>
                    <th>Kind</th>
                    <th>Status</th>
                    <th>Assets</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {discoveryJobs.map((j) => {
                    const r = j.result as
                      | { subdomains?: unknown[] }
                      | null
                      | undefined;
                    return (
                      <tr key={j.id}>
                        <td className="mono">{j.target_value}</td>
                        <td>{j.target_kind}</td>
                        <td>
                          <span className={`badge status-${j.status}`}>
                            {j.status}
                          </span>
                        </td>
                        <td>{(r?.subdomains || []).length || "—"}</td>
                        <td>
                          <button
                            type="button"
                            className="btn-ghost btn-small"
                            onClick={() => {
                              setDiscoveryJob(j);
                              const match = intelligenceJobs.find(
                                (ij) =>
                                  ij.target_value === j.target_value &&
                                  ij.profile
                              );
                              setIntelligenceJob(match || null);
                              setWebJob(null);
                              setScanMode("dns");
                              setStage("done");
                            }}
                            disabled={!j.result}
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
          )}

          <h2 className="section-title">Recent intelligence jobs</h2>
          {intelligenceJobs.length === 0 ? (
            <p className="muted">No intelligence jobs yet.</p>
          ) : (
            <div className="table-wrap" style={{ marginBottom: "1.5rem" }}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Target</th>
                    <th>Kind</th>
                    <th>Status</th>
                    <th>Confidence</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {intelligenceJobs.map((j) => (
                    <tr key={j.id}>
                      <td className="mono">{j.target_value}</td>
                      <td>{j.target_kind}</td>
                      <td>
                        <span className={`badge status-${j.status}`}>
                          {j.status}
                        </span>
                      </td>
                      <td>{j.profile?.confidence_score ?? "—"}</td>
                      <td>
                        <button
                          type="button"
                          className="btn-ghost btn-small"
                          onClick={() => {
                            setIntelligenceJob(j);
                            const match = discoveryJobs.find(
                              (dj) =>
                                dj.target_value === j.target_value && dj.result
                            );
                            setDiscoveryJob(match || null);
                            setWebJob(null);
                            setScanMode("dns");
                            setStage("done");
                          }}
                          disabled={!j.profile}
                        >
                          View
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <h2 className="section-title">Recent web enumeration jobs</h2>
          {webJobs.length === 0 ? (
            <p className="muted">No web enumeration jobs yet.</p>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Target</th>
                    <th>Status</th>
                    <th>Live</th>
                    <th>Paths</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {webJobs.map((j) => {
                    const r = j.result;
                    return (
                      <tr key={j.id}>
                        <td className="mono">{j.target_value}</td>
                        <td>
                          <span className={`badge status-${j.status}`}>
                            {j.status}
                          </span>
                        </td>
                        <td>{(r?.live_urls || []).length || "—"}</td>
                        <td>{(r?.paths || []).length || "—"}</td>
                        <td>
                          <button
                            type="button"
                            className="btn-ghost btn-small"
                            onClick={() => {
                              setWebJob(j);
                              setDiscoveryJob(null);
                              setIntelligenceJob(null);
                              setScanMode("web");
                              setStage("done");
                            }}
                            disabled={!j.result}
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
          )}
        </section>
      ) : null}
    </main>
  );
}
