"use client";

import { FormEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { AppHeader } from "@/components/AppHeader";
import { InfraAssetDetail } from "@/components/InfraAssetDetail";
import { VulnScanPanel } from "@/components/VulnScanPanel";
import {
  downloadVulnerabilityExport,
  gatherIntelligence,
  getInfrastructureReport,
  getStoredToken,
  getVulnerabilityScanAssets,
  getVulnerabilityScanResults,
  listClassificationJobs,
  listDiscoveryJobs,
  listInfrastructureJobs,
  listIntelligenceJobs,
  listVulnerabilityScans,
  listWebEnumJobs,
  pollClassificationJob,
  pollDiscoveryJob,
  pollInfrastructureJob,
  pollIntelligenceJob,
  pollVulnerabilityScan,
  pollWebEnumJob,
  scannableInfrastructureAssets,
  startAssetClassification,
  startAssetDiscovery,
  startInfrastructureScan,
  startVulnerabilityScanFromInfrastructure,
  startWebEnum,
  type ClassificationJob,
  type ClassifiedAsset,
  type DiscoveryJob,
  type InfraAsset,
  type InfrastructureJob,
  type InfrastructureResult,
  type IntelligenceJob,
  type ScanMode,
  type TargetKind,
  type VulnScanAsset,
  type VulnScanResults,
  type VulnScanStatus,
  type WebEnumJob,
  type WebEnumResult,
} from "@/lib/api";
import {
  latestCompletedJob,
  latestMatchingJob,
  jobTimestamp,
} from "@/lib/pipelineJobs";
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
  | "classification"
  | "infrastructure"
  | "vulnerability"
  | "web"
  | "done"
  | "failed";

type AssetFilter =
  | "all"
  | "external"
  | "internal"
  | "live"
  | "dead"
  | "dangling"
  | "cloud"
  | "cdn";

const CLASSIFIED_FILTERS: Array<{ id: AssetFilter; label: string }> = [
  { id: "all", label: "All assets" },
  { id: "external", label: "Only external" },
  { id: "internal", label: "Only internal" },
  { id: "live", label: "Only live" },
  { id: "dead", label: "Only dead" },
  { id: "dangling", label: "Only dangling" },
  { id: "cloud", label: "Only cloud" },
  { id: "cdn", label: "Only CDN" },
];

type InfraFilter =
  | "all"
  | "port"
  | "http"
  | "https"
  | "tech"
  | "os"
  | "webserver"
  | "framework"
  | "service"
  | "status";

function looksLikeDomain(value: string): boolean {
  const v = value.trim().replace(/\.$/, "").toLowerCase();
  if (!v || v.includes(" ") || v.includes("/")) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) return false;
  return /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/i.test(
    v
  );
}

function filterAssets(
  assets: ClassifiedAsset[],
  filter: AssetFilter
): ClassifiedAsset[] {
  switch (filter) {
    case "external":
      return assets.filter((a) => a.exposure === "External");
    case "internal":
      return assets.filter((a) => a.exposure === "Internal");
    case "live":
      return assets.filter((a) => a.asset_state === "Live");
    case "dead":
      return assets.filter((a) => a.asset_state === "Dead");
    case "dangling":
      return assets.filter((a) => a.dangling_candidate === "Potential Dangling");
    case "cloud":
      return assets.filter((a) => Boolean(a.cloud_provider));
    case "cdn":
      return assets.filter((a) => Boolean(a.cdn));
    default:
      return assets;
  }
}

function filterInfraAssets(
  assets: InfraAsset[],
  filter: InfraFilter,
  query: string
): InfraAsset[] {
  const q = query.trim().toLowerCase();
  let list = assets.filter((a) => !a.skipped);
  switch (filter) {
    case "http":
      list = list.filter((a) => a.http && a.http.https !== true);
      break;
    case "https":
      list = list.filter((a) => a.http?.https);
      break;
    case "port":
      if (q) {
        list = list.filter((a) =>
          (a.ports || []).some((p) => String(p.port) === q || String(p.port).includes(q))
        );
      } else {
        list = list.filter((a) => (a.ports || []).some((p) => p.state === "open"));
      }
      break;
    case "tech":
      list = list.filter((a) =>
        (a.technologies || []).some((t) =>
          !q ? true : t.name.toLowerCase().includes(q)
        )
      );
      break;
    case "os":
      list = list.filter((a) =>
        a.operating_system
          ? !q || a.operating_system.toLowerCase().includes(q)
          : false
      );
      break;
    case "webserver":
      list = list.filter((a) => {
        const server = a.http?.server || "";
        const techHit = (a.technologies || []).some((t) =>
          (t.categories || []).includes("Web Server")
        );
        return Boolean(server || techHit);
      });
      break;
    case "framework":
      list = list.filter((a) =>
        (a.technologies || []).some((t) => {
          const cats = (t.categories || []).map((c) => c.toLowerCase());
          const isFramework = cats.includes("framework") || cats.includes("frameworks");
          return isFramework && (!q || t.name.toLowerCase().includes(q));
        })
      );
      break;
    case "service":
      list = list.filter((a) =>
        (a.ports || []).some(
          (p) => p.service && (!q || p.service.toLowerCase().includes(q))
        )
      );
      break;
    case "status":
      list = list.filter((a) =>
        a.http?.status != null
          ? !q || String(a.http.status).includes(q)
          : false
      );
      break;
    default:
      break;
  }
  if (q && filter === "all") {
    list = list.filter(
      (a) =>
        a.hostname.toLowerCase().includes(q) ||
        (a.operating_system || "").toLowerCase().includes(q) ||
        (a.http?.title || "").toLowerCase().includes(q) ||
        (a.technologies || []).some((t) => t.name.toLowerCase().includes(q)) ||
        (a.ports || []).some(
          (p) =>
            String(p.port).includes(q) ||
            (p.service || "").toLowerCase().includes(q)
        )
    );
  }
  return list;
}

export default function DiscoveryPage() {
  const router = useRouter();
  const [scanMode, setScanMode] = useState<ScanMode>("dns");
  const [kind, setKind] = useState<TargetKind>("domain");
  const [value, setValue] = useState("");
  const [orgName, setOrgName] = useState("");
  const [scanName, setScanName] = useState("");
  const [discoveryJobs, setDiscoveryJobs] = useState<DiscoveryJob[]>([]);
  const [intelligenceJobs, setIntelligenceJobs] = useState<IntelligenceJob[]>(
    []
  );
  const [classificationJobs, setClassificationJobs] = useState<
    ClassificationJob[]
  >([]);
  const [infrastructureJobs, setInfrastructureJobs] = useState<
    InfrastructureJob[]
  >([]);
  const [vulnHistory, setVulnHistory] = useState<VulnScanStatus[]>([]);
  const [webJobs, setWebJobs] = useState<WebEnumJob[]>([]);
  const didRestore = useRef(false);
  const [discoveryJob, setDiscoveryJob] = useState<DiscoveryJob | null>(null);
  const [intelligenceJob, setIntelligenceJob] =
    useState<IntelligenceJob | null>(null);
  const [classificationJob, setClassificationJob] =
    useState<ClassificationJob | null>(null);
  const [infrastructureJob, setInfrastructureJob] =
    useState<InfrastructureJob | null>(null);
  const [vulnScan, setVulnScan] = useState<VulnScanStatus | null>(null);
  const [vulnResults, setVulnResults] = useState<VulnScanResults | null>(null);
  const [vulnAssets, setVulnAssets] = useState<VulnScanAsset[]>([]);
  const [vulnSkipped, setVulnSkipped] = useState<string | null>(null);
  const [exporting, setExporting] = useState<"csv" | "pdf" | null>(null);
  const [webJob, setWebJob] = useState<WebEnumJob | null>(null);
  const [stage, setStage] = useState<PipelineStage>("idle");
  const [filter, setFilter] = useState<AssetFilter>("all");
  const [infraFilter, setInfraFilter] = useState<InfraFilter>("all");
  const [infraQuery, setInfraQuery] = useState("");
  const [selectedInfra, setSelectedInfra] = useState<InfraAsset | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);

  const refresh = useCallback(async () => {
    const token = getStoredToken();
    if (!token) {
      router.replace("/");
      return;
    }
    const [dJobs, iJobs, cJobs, infraJobs, vScans, wJobs] = await Promise.all([
      listDiscoveryJobs(token),
      listIntelligenceJobs(token),
      listClassificationJobs(token).catch(() => [] as ClassificationJob[]),
      listInfrastructureJobs(token).catch(() => [] as InfrastructureJob[]),
      listVulnerabilityScans(token, { limit: 50 })
        .then((body) => body.items)
        .catch(() => [] as VulnScanStatus[]),
      listWebEnumJobs(token).catch(() => [] as WebEnumJob[]),
    ]);
    setDiscoveryJobs(dJobs);
    setIntelligenceJobs(iJobs);
    setClassificationJobs(cJobs);
    setInfrastructureJobs(infraJobs);
    setVulnHistory(vScans);
    setWebJobs(wJobs);
    return { dJobs, iJobs, cJobs, infraJobs, vScans, wJobs };
  }, [router]);

  const loadVulnForTarget = useCallback(
    async (
      token: string,
      target: string,
      scans: VulnScanStatus[]
    ) => {
      const match = latestMatchingJob(
        scans,
        target,
        (item) => item.target || item.name,
        (item) =>
          item.status === "completed" ||
          item.status === "partial" ||
          item.status === "running"
      );
      if (!match) {
        setVulnScan(null);
        setVulnResults(null);
        setVulnAssets([]);
        return;
      }
      setVulnScan(match);
      try {
        const planned = await getVulnerabilityScanAssets(token, match.scan_id);
        setVulnAssets(planned.assets);
      } catch {
        setVulnAssets([]);
      }
      if (match.status === "completed" || match.status === "partial" || match.result) {
        try {
          setVulnResults(await getVulnerabilityScanResults(token, match.scan_id));
        } catch {
          setVulnResults(null);
        }
      } else {
        setVulnResults(null);
      }
    },
    []
  );

  const applyPipelineForTarget = useCallback(
    async (
      target: string,
      lists: {
        dJobs: DiscoveryJob[];
        iJobs: IntelligenceJob[];
        cJobs: ClassificationJob[];
        infraJobs: InfrastructureJob[];
        vScans: VulnScanStatus[];
      },
      preferred?: {
        discovery?: DiscoveryJob | null;
        infrastructure?: InfrastructureJob | null;
      }
    ) => {
      const token = getStoredToken();
      setValue(target);
      setScanMode("dns");
      setDiscoveryJob(
        preferred?.discovery ||
          latestMatchingJob(
            lists.dJobs,
            target,
            (j) => j.target_value,
            (j) => Boolean(j.result)
          )
      );
      setIntelligenceJob(
        latestMatchingJob(
          lists.iJobs,
          target,
          (j) => j.target_value,
          (j) => Boolean(j.profile)
        )
      );
      setClassificationJob(
        latestMatchingJob(
          lists.cJobs,
          target,
          (j) => j.target_value,
          (j) => Boolean(j.result)
        )
      );
      let infra =
        preferred?.infrastructure ||
        latestMatchingJob(
          lists.infraJobs,
          target,
          (j) => j.target_value,
          (j) => Boolean(j.result)
        );
      if (token && infra && !infra.result) {
        try {
          const report = await getInfrastructureReport(token, infra.id);
          infra = { ...infra, result: report };
        } catch {
          /* keep list payload */
        }
      }
      setInfrastructureJob(infra);
      setSelectedInfra(null);
      setVulnSkipped(null);
      setWebJob(null);
      setStage("done");
      if (token) {
        await loadVulnForTarget(token, target, lists.vScans);
      }
    },
    [loadVulnForTarget]
  );

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const lists = await refresh();
        if (cancelled || didRestore.current || !lists) return;
        didRestore.current = true;
        const requestedTarget = new URLSearchParams(window.location.search).get(
          "target"
        );
        if (requestedTarget) {
          await applyPipelineForTarget(requestedTarget, lists);
          return;
        }
        const latestInfra = latestCompletedJob(lists.infraJobs);
        const latestDisco = latestCompletedJob(lists.dJobs);
        const newest =
          latestInfra && latestDisco
            ? jobTimestamp(latestInfra) >= jobTimestamp(latestDisco)
              ? { kind: "infra" as const, job: latestInfra }
              : { kind: "disco" as const, job: latestDisco }
            : latestInfra
              ? { kind: "infra" as const, job: latestInfra }
              : latestDisco
                ? { kind: "disco" as const, job: latestDisco }
                : null;
        if (newest) {
          await applyPipelineForTarget(
            newest.job.target_value,
            lists,
            newest.kind === "infra"
              ? { infrastructure: newest.job }
              : { discovery: newest.job }
          );
        }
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
  }, [refresh, applyPipelineForTarget]);

  const report = useMemo(
    () =>
      buildCombinedReport(
        discoveryJob,
        intelligenceJob,
        classificationJob,
        infrastructureJob
      ),
    [discoveryJob, intelligenceJob, classificationJob, infrastructureJob]
  );

  const discoveryResult = discoveryJob?.result as
    | DiscoveryResult
    | null
    | undefined;
  const profile = intelligenceJob?.profile;
  const classification = classificationJob?.result;
  const summary = classification?.summary;
  const classifiedAssets = classification?.assets || [];
  const filteredAssets = useMemo(
    () => filterAssets(classifiedAssets, filter),
    [classifiedAssets, filter]
  );
  const infrastructure = infrastructureJob?.result;
  const infraSummary = infrastructure?.summary;
  const infraAssets = infrastructure?.assets || [];
  const filteredInfra = useMemo(
    () => filterInfraAssets(infraAssets, infraFilter, infraQuery),
    [infraAssets, infraFilter, infraQuery]
  );
  const webResult = (webJob?.result || null) as WebEnumResult | null;
  const reportReady = Boolean(
    discoveryResult || profile || classification || infrastructure
  );
  const webReportReady = Boolean(webResult);

  async function onSubmitWeb(token: string, targetValue: string) {
    setStage("web");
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
    setClassificationJob(null);
    setInfrastructureJob(null);
    setVulnScan(null);
    setVulnResults(null);
    setVulnAssets([]);
    setVulnSkipped(null);
    setWebJob(null);
    setSelectedInfra(null);
    setFilter("all");
    setInfraFilter("all");
    setInfraQuery("");

    const targetValue = value.trim();
    const org = orgName.trim() || undefined;

    try {
      if (scanMode === "web") {
        await onSubmitWeb(token, targetValue);
        setValue("");
        await refresh();
        return;
      }

      setStage("discovery");

      // Stage 1 — Discovery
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

      if (dDone.status === "failed" || !dDone.result) {
        setStage("failed");
        setError(dDone.error_message || "Discovery failed");
        await refresh();
        return;
      }

      // Stage 2 — Intelligence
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

      // Stage 3 — Classification (uses discovery result + optional intel)
      setStage("classification");
      const cJob = await startAssetClassification(token, {
        value: targetValue,
        kind,
        organization_name: org,
        discovery_result: dDone.result as Record<string, unknown>,
        intelligence_profile: (iDone.profile as Record<string, unknown>) || null,
        sync: false,
        use_cache: false,
      });
      setClassificationJob(cJob);
      const cDone = await pollClassificationJob(
        token,
        cJob.id,
        setClassificationJob
      );
      setClassificationJob(cDone);

      if (cDone.status === "failed" || !cDone.result) {
        // A job that is still queued/running when polling gives up has not
        // failed; say so instead of reporting an error that never happened.
        const stillRunning =
          cDone.status === "queued" || cDone.status === "running";
        setStage("done");
        setError(
          stillRunning
            ? "Classification is taking longer than expected and is still running. Discovery and intelligence results are available; start the scan again in a minute to continue from classification."
            : cDone.error_message ||
                "Classification failed; discovery/intelligence results are still available."
        );
        setValue("");
        await refresh();
        return;
      }

      // Stage 4 — Infrastructure Discovery (Live + External only)
      setStage("infrastructure");
      const infraJob = await startInfrastructureScan(token, {
        value: targetValue,
        kind,
        organization_name: org,
        classification_result: cDone.result as Record<string, unknown>,
        discovery_result: dDone.result as Record<string, unknown>,
        intelligence_profile: (iDone.profile as Record<string, unknown>) || null,
        sync: false,
        use_cache: false,
      });
      setInfrastructureJob(infraJob);
      const infraDone = await pollInfrastructureJob(
        token,
        infraJob.id,
        setInfrastructureJob
      );
      setInfrastructureJob(infraDone);

      if (infraDone.status === "failed") {
        setStage("done");
        setError(
          infraDone.error_message ||
            "Infrastructure scan failed; prior stages are still available for export."
        );
      } else {
        let infraResult: InfrastructureResult | Record<string, unknown> | null =
          infraDone.result || null;
        try {
          const reportObj = await getInfrastructureReport(token, infraDone.id);
          infraResult = reportObj;
          setInfrastructureJob({ ...infraDone, result: reportObj });
        } catch {
          /* job.result is the fallback IIO */
        }

        const scannable = scannableInfrastructureAssets(
          (infraResult as InfrastructureResult) || infraDone.result || null
        );
        if (!infraResult || scannable.length === 0) {
          setVulnSkipped(
            "No Live/External infrastructure assets to hand off to vulnerability scanning."
          );
          setStage("done");
        } else {
          setStage("vulnerability");
          try {
            const accepted = await startVulnerabilityScanFromInfrastructure(
              token,
              infraResult as Record<string, unknown>,
              {
                name:
                  scanName.trim() || orgName.trim() || value.trim() || undefined,
              }
            );
            setVulnScan({
              scan_id: accepted.scan_id,
              status: accepted.status,
              progress: 0,
              source: accepted.source,
            });
            try {
              const planned = await getVulnerabilityScanAssets(
                token,
                accepted.scan_id
              );
              setVulnAssets(planned.assets);
            } catch {
              /* plan is best-effort while the job runs */
            }
            const viDone = await pollVulnerabilityScan(
              token,
              accepted.scan_id,
              setVulnScan
            );
            setVulnScan(viDone);
            if (viDone.status === "failed") {
              setError(
                viDone.error_message ||
                  "Vulnerability scan failed; prior stages are still available for export."
              );
            } else {
              try {
                const r = await getVulnerabilityScanResults(
                  token,
                  accepted.scan_id
                );
                setVulnResults(r);
              } catch {
                /* status.result may still have findings */
              }
              if (
                viDone.status !== "completed" &&
                viDone.status !== "partial" &&
                !viDone.result
              ) {
                setError(
                  "Vulnerability scan is still running. Open Vuln Intel to follow progress."
                );
              }
            }
          } catch (viErr) {
            const msg =
              viErr instanceof Error
                ? viErr.message
                : "Vulnerability scan failed";
            if (/zero scannable/i.test(msg)) {
              setVulnSkipped(
                "No Live/External infrastructure assets to hand off to vulnerability scanning."
              );
            } else {
              setError(`${msg}; prior stages are still available for export.`);
            }
          }
          setStage("done");
        }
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

  async function onExportVuln(format: "csv" | "pdf") {
    const token = getStoredToken();
    if (!token || !vulnScan?.scan_id) return;
    setExporting(format);
    setError(null);
    try {
      await downloadVulnerabilityExport(token, vulnScan.scan_id, format);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Export failed");
    } finally {
      setExporting(null);
    }
  }

  function stageLabel(): string {
    switch (stage) {
      case "discovery":
        return "Running discovery…";
      case "intelligence":
        return "Gathering intelligence…";
      case "classification":
        return "Classifying assets…";
      case "infrastructure":
        return "Discovering infrastructure…";
      case "vulnerability":
        return "Scanning vulnerabilities…";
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
        Choose <strong>DNS discovery</strong> (Discovery → Intelligence →
        Classification → Infrastructure → Vulnerability) or{" "}
        <strong>Web enumeration</strong> (live HTTP + paths). They are separate
        features.
      </p>

      <div className="card" style={{ marginBottom: "1.5rem" }}>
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
              <label htmlFor="scan-name">Scan name (optional)</label>
              <input
                id="scan-name"
                value={scanName}
                onChange={(e) => setScanName(e.target.value)}
                placeholder="e.g. acme-weekly"
                maxLength={255}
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
                <span className="muted"> · {discoveryJob.status}</span>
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
            <li
              className={
                stage === "classification"
                  ? "active"
                  : classificationJob
                    ? "done"
                    : ""
              }
            >
              3. Classification
              {classificationJob ? (
                <span className="muted"> · {classificationJob.status}</span>
              ) : null}
            </li>
            <li
              className={
                stage === "infrastructure"
                  ? "active"
                  : infrastructureJob
                    ? "done"
                    : ""
              }
            >
              4. Infrastructure
              {infrastructureJob ? (
                <span className="muted"> · {infrastructureJob.status}</span>
              ) : null}
            </li>
            <li
              className={
                stage === "vulnerability"
                  ? "active"
                  : vulnScan || vulnSkipped
                    ? "done"
                    : ""
              }
            >
              5. Vulnerability
              {vulnScan ? (
                <span className="muted"> · {vulnScan.status}</span>
              ) : vulnSkipped ? (
                <span className="muted"> · skipped</span>
              ) : null}
            </li>
            <li className={stage === "done" && reportReady ? "done" : ""}>
              6. Report
              {stage === "done" && reportReady ? (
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
                  ? ` · ${Math.round(webJob.progress * 100)}%`
                  : ""}
              </>
            ) : (
              "Starting…"
            )}
          </p>
        </div>
      ) : null}

      {webReportReady && webResult ? (
        <div className="card" style={{ marginBottom: "1.5rem" }}>
          <h2 className="section-title">Web report</h2>
          <p className="muted" style={{ marginTop: 0 }}>
            Live hosts: {(webResult.live_urls || []).length} · Paths:{" "}
            {(webResult.paths || []).length} · API endpoints:{" "}
            {(webResult.api_endpoints || []).length}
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
                apiEndpoints: webResult.api_endpoints || [],
                pluginsRun: webResult.plugins_run || [],
                pluginsSkipped: webResult.plugins_skipped || [],
              })
            }
          >
            Download web CSV
          </button>
        </div>
      ) : null}

      {webReportReady ? (
        <div className="grid" style={{ marginBottom: "1.5rem" }}>
          {[
            ["Live URLs", (webResult?.live_urls || []).length],
            ["Paths found", (webResult?.paths || []).length],
            ["API endpoints", (webResult?.api_endpoints || []).length],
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

      {webReportReady && (webResult?.api_endpoints || []).length > 0 ? (
        <section style={{ marginBottom: "1.5rem" }}>
          <h2 className="section-title">API endpoints</h2>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Method</th>
                  <th>Path</th>
                  <th>URL</th>
                  <th>Status</th>
                  <th>Source</th>
                  <th>Spec URL</th>
                </tr>
              </thead>
              <tbody>
                {(webResult?.api_endpoints || []).map((endpoint, idx) => (
                  <tr
                    key={`${endpoint.method || "GET"}-${endpoint.url || idx}`}
                  >
                    <td className="mono">{endpoint.method || "GET"}</td>
                    <td className="mono">{endpoint.path || "—"}</td>
                    <td className="mono">{endpoint.url || "—"}</td>
                    <td>{endpoint.status_code ?? "—"}</td>
                    <td>{endpoint.source || "—"}</td>
                    <td className="mono">{endpoint.spec_url || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ) : null}

      {reportReady ? (
        <div className="card" style={{ marginBottom: "1.5rem" }}>
          <h2 className="section-title">Report</h2>
          <p className="muted" style={{ marginTop: 0 }}>
            Combined discovery + intelligence + classification + infrastructure
            {vulnScan ? " + vulnerability" : ""} for{" "}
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

      {vulnSkipped ? (
        <p className="muted" style={{ marginBottom: "1.5rem" }}>
          {vulnSkipped}
        </p>
      ) : null}

      {vulnScan ? (
        <VulnScanPanel
          scan={vulnScan}
          results={vulnResults}
          assets={vulnAssets}
          exporting={exporting}
          onExport={onExportVuln}
          detailHref={`/vulnerability?scan=${encodeURIComponent(vulnScan.scan_id)}`}
        />
      ) : null}

      {infraSummary ? (
        <>
          <h2 className="section-title">Infrastructure Summary</h2>
          <div className="grid" style={{ marginBottom: "1.5rem" }}>
            {[
              ["Total Hosts", infraSummary.total_hosts ?? 0],
              ["Total Live Hosts", infraSummary.total_live_hosts ?? infraSummary.total_live_assets ?? 0],
              ["Scanned", infraSummary.assets_scanned ?? 0],
              ["Total Open Ports", infraSummary.total_open_ports ?? infraSummary.open_ports ?? 0],
              ["Services", infraSummary.services ?? 0],
              ["HTTP Services", infraSummary.http_services ?? 0],
              ["HTTPS Services", infraSummary.https_services ?? 0],
              ["Screenshots", infraSummary.screenshots ?? 0],
            ].map(([label, val]) => (
              <div key={String(label)} className="stat-card">
                <div className="label">{label}</div>
                <div className="value">{val}</div>
              </div>
            ))}
          </div>
          <p className="muted" style={{ marginTop: "-0.5rem" }}>
            {(infraSummary.most_common_ports || []).length
              ? `Top ports: ${(infraSummary.most_common_ports || [])
                  .slice(0, 5)
                  .map((p) => `${p.port}×${p.count}`)
                  .join(", ")}`
              : ""}
            {(infraSummary.most_common_services || []).length
              ? ` · Top services: ${(infraSummary.most_common_services || [])
                  .slice(0, 5)
                  .map((s) => s.name)
                  .join(", ")}`
              : ""}
            {(infraSummary.operating_systems || []).length
              ? ` · OS: ${(infraSummary.operating_systems || [])
                  .slice(0, 5)
                  .map((o) => o.name)
                  .join(", ")}`
              : ""}
            {(infraSummary.top_web_servers || []).length
              ? ` · Top web servers: ${(infraSummary.top_web_servers || [])
                  .slice(0, 5)
                  .map((w) => w.name)
                  .join(", ")}`
              : ""}
            {(infraSummary.top_frameworks || []).length
              ? ` · Top frameworks: ${(infraSummary.top_frameworks || [])
                  .slice(0, 5)
                  .map((f) => f.name)
                  .join(", ")}`
              : ""}
            {(infraSummary.most_common_technologies || []).length
              ? ` · Top tech: ${(infraSummary.most_common_technologies || [])
                  .slice(0, 5)
                  .map((t) => t.name)
                  .join(", ")}`
              : ""}
          </p>
        </>
      ) : null}

      {infraAssets.length ? (
        <section style={{ marginBottom: "1.5rem" }}>
          <h2 className="section-title">Infrastructure assets</h2>
          <div className="tabs" role="tablist" aria-label="Infrastructure filters">
            {(
              [
                ["all", "All"],
                ["port", "Port"],
                ["tech", "Technology"],
                ["framework", "Framework"],
                ["os", "Operating System"],
                ["http", "HTTP"],
                ["https", "HTTPS"],
                ["status", "HTTP Status"],
                ["service", "Service"],
                ["webserver", "Web Server"],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                className={infraFilter === id ? "tab active" : "tab"}
                onClick={() => setInfraFilter(id)}
              >
                {label}
              </button>
            ))}
          </div>
          <label htmlFor="infra-query">
            Filter query (port / tech / framework / OS / service / status)
          </label>
          <input
            id="infra-query"
            value={infraQuery}
            onChange={(e) => setInfraQuery(e.target.value)}
            placeholder="443 / nginx / Ubuntu"
            style={{ maxWidth: 360, marginBottom: "1rem" }}
          />
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Hostname</th>
                  <th>IP</th>
                  <th>Open Ports</th>
                  <th>Services</th>
                  <th>HTTP</th>
                  <th>OS</th>
                  <th>Technologies</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {filteredInfra.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="muted">
                      No infrastructure assets match this filter.
                    </td>
                  </tr>
                ) : (
                  filteredInfra.map((a) => (
                    <tr key={a.asset_id || a.hostname}>
                      <td className="mono">{a.hostname}</td>
                      <td className="mono">{(a.ip || []).join(", ") || "—"}</td>
                      <td>
                        {(a.ports || [])
                          .filter((p) => p.state === "open")
                          .map((p) => p.port)
                          .join(", ") || "—"}
                      </td>
                      <td>
                        {(a.ports || [])
                          .filter((p) => p.service)
                          .map((p) => `${p.service}${p.version ? ` ${p.version}` : ""}`)
                          .slice(0, 3)
                          .join(", ") || "—"}
                      </td>
                      <td>
                        {a.http?.status != null
                          ? `${a.http.status}${a.http.https ? " HTTPS" : ""}`
                          : "—"}
                      </td>
                      <td>{a.operating_system || "—"}</td>
                      <td>
                        {(a.technologies || [])
                          .slice(0, 3)
                          .map((t) => t.name)
                          .join(", ") || "—"}
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn-ghost btn-small"
                          onClick={() => setSelectedInfra(a)}
                        >
                          View
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      ) : null}

      {selectedInfra ? (
        <InfraAssetDetail
          asset={selectedInfra}
          jobId={infrastructureJob?.id}
          onClose={() => setSelectedInfra(null)}
        />
      ) : null}

      {summary ? (
        <>
          <h2 className="section-title">Asset Classification Summary</h2>
          <div className="grid" style={{ marginBottom: "1.5rem" }}>
            {[
              ["Total Assets", summary.total_assets ?? 0],
              ["External", summary.external_assets ?? 0],
              ["Internal", summary.internal_assets ?? 0],
              ["Unknown", summary.unknown_assets ?? 0],
              ["Live", summary.live_assets ?? 0],
              ["Dead", summary.dead_assets ?? 0],
              ["Dangling DNS", summary.dangling_dns_candidates ?? 0],
              ["Broken DNS", summary.broken_dns_records ?? 0],
              ["Wildcard DNS", summary.wildcard_dns ?? 0],
              ["Cloud Hosted", summary.cloud_hosted_assets ?? 0],
              ["CDN Protected", summary.cdn_protected_assets ?? 0],
            ].map(([label, val]) => (
              <div key={String(label)} className="stat-card">
                <div className="label">{label}</div>
                <div className="value">{val}</div>
              </div>
            ))}
          </div>
        </>
      ) : null}

      {classifiedAssets.length ? (
        <section style={{ marginBottom: "1.5rem" }}>
          <div className="filter-select-row">
            <h2 className="section-title">Classified assets</h2>
            <div className="filter-select">
              <label htmlFor="classified-filter">Show</label>
              <select
                id="classified-filter"
                value={filter}
                onChange={(e) => setFilter(e.target.value as AssetFilter)}
              >
                {CLASSIFIED_FILTERS.map((option) => (
                  <option key={option.id} value={option.id}>
                    {option.label}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Asset</th>
                  <th>Type</th>
                  <th>IP Address</th>
                  <th>Status</th>
                  <th>Exposure</th>
                  <th>DNS Health</th>
                  <th>Cloud</th>
                  <th>CDN</th>
                  <th>Dangling</th>
                  <th>Confidence</th>
                </tr>
              </thead>
              <tbody>
                {filteredAssets.length === 0 ? (
                  <tr>
                    <td colSpan={10} className="muted">
                      No assets match this filter.
                    </td>
                  </tr>
                ) : (
                  filteredAssets.map((a) => (
                    <tr key={a.fqdn || a.hostname}>
                      <td className="mono">{a.fqdn || a.hostname}</td>
                      <td>{a.asset_type || "hostname"}</td>
                      <td className="mono">{(a.ip || []).join(", ") || "—"}</td>
                      <td>{a.asset_state || "—"}</td>
                      <td>{a.exposure || "—"}</td>
                      <td>{a.dns_health || "—"}</td>
                      <td>{a.cloud_provider || "—"}</td>
                      <td>{a.cdn || "—"}</td>
                      <td>{a.dangling_candidate || "—"}</td>
                      <td>{a.confidence ?? "—"}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      ) : null}

      {discoveryResult || profile ? (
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

      {classification ? (
        <div className="card" style={{ marginBottom: "1.5rem" }}>
          <h2 className="section-title">Classification JSON</h2>
          <pre className="json-block">
            {JSON.stringify(classification, null, 2)}
          </pre>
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
          <h2 className="section-title">Recent asset scans</h2>
          {infrastructureJobs.length === 0 ? (
            <p className="muted">No infrastructure / asset scan jobs yet.</p>
          ) : (
            <div className="table-wrap" style={{ marginBottom: "1.5rem" }}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Target</th>
                    <th>Status</th>
                    <th>Assets</th>
                    <th>Open ports</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {infrastructureJobs.map((j) => {
                    const summary = j.result?.summary;
                    return (
                      <tr key={j.id}>
                        <td className="mono">{j.target_value}</td>
                        <td>
                          <span className={`badge status-${j.status}`}>
                            {j.status}
                          </span>
                        </td>
                        <td>
                          {summary?.assets_scanned ??
                            j.result?.assets?.length ??
                            "—"}
                        </td>
                        <td>
                          {summary?.total_open_ports ??
                            summary?.open_ports ??
                            "—"}
                        </td>
                        <td>
                          <button
                            type="button"
                            className="btn-ghost btn-small"
                            onClick={() => {
                              void applyPipelineForTarget(
                                j.target_value,
                                {
                                  dJobs: discoveryJobs,
                                  iJobs: intelligenceJobs,
                                  cJobs: classificationJobs,
                                  infraJobs: infrastructureJobs,
                                  vScans: vulnHistory,
                                },
                                { infrastructure: j }
                              );
                            }}
                            disabled={j.status === "failed" && !j.result}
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
                              void applyPipelineForTarget(
                                j.target_value,
                                {
                                  dJobs: discoveryJobs,
                                  iJobs: intelligenceJobs,
                                  cJobs: classificationJobs,
                                  infraJobs: infrastructureJobs,
                                  vScans: vulnHistory,
                                },
                                { discovery: j }
                              );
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
                              setClassificationJob(null);
                              setInfrastructureJob(null);
                              setVulnScan(null);
                              setVulnResults(null);
                              setVulnAssets([]);
                              setVulnSkipped(null);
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
