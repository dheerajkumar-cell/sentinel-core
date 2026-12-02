import type {
  ClassificationJob,
  ClassificationResult,
  ClassifiedAsset,
  DiscoveryJob,
  InfrastructureJob,
  InfrastructureResult,
  InfraAsset,
  IntelligenceJob,
  IntelligenceProfile,
} from "@/lib/api";

export type DiscoveryResult = {
  subdomains?: Array<{
    fqdn?: string;
    hostname?: string;
    discovery_source?: string[];
    resolved_ips?: string[];
    confidence?: number;
    status?: string;
  }>;
  resolved_ips?: Array<{
    ip?: string;
    hostnames?: string[];
    asn?: string | null;
    cidr?: string | null;
  }>;
  related_domains?: string[];
  confidence?: { overall?: number };
  scan_metadata?: {
    plugins_run?: string[];
    plugins_skipped?: string[];
    plugins_failed?: string[];
    started_at?: string;
    completed_at?: string;
    execution_time?: number;
  };
  next_actions?: string[];
};

export type CombinedScanReport = {
  target: string;
  kind: string;
  generatedAt: string;
  discoveryJobId?: string;
  intelligenceJobId?: string;
  classificationJobId?: string;
  infrastructureJobId?: string;
  discoveryStatus?: string;
  intelligenceStatus?: string;
  classificationStatus?: string;
  infrastructureStatus?: string;
  discovery?: DiscoveryResult | null;
  intelligence?: IntelligenceProfile | null;
  classification?: ClassificationResult | null;
  infrastructure?: InfrastructureResult | null;
};

function csvEscape(value: unknown): string {
  const s = value == null ? "" : String(value);
  if (/[",\n\r]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
  return s;
}

function row(cells: unknown[]): string {
  return cells.map(csvEscape).join(",");
}

export function buildCombinedReport(
  discovery: DiscoveryJob | null,
  intelligence: IntelligenceJob | null,
  classification: ClassificationJob | null = null,
  infrastructure: InfrastructureJob | null = null
): CombinedScanReport {
  const target =
    discovery?.target_value ||
    intelligence?.target_value ||
    classification?.target_value ||
    infrastructure?.target_value ||
    "unknown";
  const kind =
    discovery?.target_kind ||
    intelligence?.target_kind ||
    classification?.target_kind ||
    infrastructure?.target_kind ||
    "domain";
  return {
    target,
    kind,
    generatedAt: new Date().toISOString(),
    discoveryJobId: discovery?.id,
    intelligenceJobId: intelligence?.id,
    classificationJobId: classification?.id,
    infrastructureJobId: infrastructure?.id,
    discoveryStatus: discovery?.status,
    intelligenceStatus: intelligence?.status,
    classificationStatus: classification?.status,
    infrastructureStatus: infrastructure?.status,
    discovery: (discovery?.result as DiscoveryResult | null | undefined) ?? null,
    intelligence: intelligence?.profile ?? null,
    classification: classification?.result ?? null,
    infrastructure: infrastructure?.result ?? null,
  };
}

/** Flatten discovery + intelligence + classification into a multi-section CSV report. */
export function reportToCsv(report: CombinedScanReport): string {
  const lines: string[] = [];
  const d = report.discovery;
  const p = report.intelligence;
  const c = report.classification;
  const summary = c?.summary;

  lines.push("Section,Field,Value");
  lines.push(row(["Summary", "Target", report.target]));
  lines.push(row(["Summary", "Kind", report.kind]));
  lines.push(row(["Summary", "Generated at", report.generatedAt]));
  lines.push(row(["Summary", "Discovery job", report.discoveryJobId || ""]));
  lines.push(row(["Summary", "Discovery status", report.discoveryStatus || ""]));
  lines.push(
    row(["Summary", "Intelligence job", report.intelligenceJobId || ""])
  );
  lines.push(
    row(["Summary", "Intelligence status", report.intelligenceStatus || ""])
  );
  lines.push(
    row(["Summary", "Classification job", report.classificationJobId || ""])
  );
  lines.push(
    row([
      "Summary",
      "Classification status",
      report.classificationStatus || "",
    ])
  );
  lines.push(
    row(["Summary", "Infrastructure job", report.infrastructureJobId || ""])
  );
  lines.push(
    row([
      "Summary",
      "Infrastructure status",
      report.infrastructureStatus || "",
    ])
  );
  lines.push(
    row([
      "Summary",
      "Discovery confidence",
      d?.confidence?.overall ?? "",
    ])
  );
  lines.push(
    row([
      "Summary",
      "Intelligence confidence",
      p?.confidence_score ?? "",
    ])
  );

  if (summary) {
    lines.push("");
    lines.push("Section,Field,Value");
    lines.push(row(["Asset Classification Summary", "Total Assets", summary.total_assets ?? 0]));
    lines.push(row(["Asset Classification Summary", "External Assets", summary.external_assets ?? 0]));
    lines.push(row(["Asset Classification Summary", "Internal Assets", summary.internal_assets ?? 0]));
    lines.push(row(["Asset Classification Summary", "Unknown Assets", summary.unknown_assets ?? 0]));
    lines.push(row(["Asset Classification Summary", "Live Assets", summary.live_assets ?? 0]));
    lines.push(row(["Asset Classification Summary", "Dead Assets", summary.dead_assets ?? 0]));
    lines.push(row(["Asset Classification Summary", "Dangling DNS Candidates", summary.dangling_dns_candidates ?? 0]));
    lines.push(row(["Asset Classification Summary", "Broken DNS Records", summary.broken_dns_records ?? 0]));
    lines.push(row(["Asset Classification Summary", "Wildcard DNS", summary.wildcard_dns ?? 0]));
    lines.push(row(["Asset Classification Summary", "Cloud Hosted Assets", summary.cloud_hosted_assets ?? 0]));
    lines.push(row(["Asset Classification Summary", "CDN Protected Assets", summary.cdn_protected_assets ?? 0]));
  }

  const infraSummary = report.infrastructure?.summary;
  if (infraSummary) {
    lines.push("");
    lines.push("Section,Field,Value");
    lines.push(row(["Infrastructure Summary", "Total Hosts", infraSummary.total_hosts ?? 0]));
    lines.push(row(["Infrastructure Summary", "Total Live Hosts", infraSummary.total_live_hosts ?? infraSummary.total_live_assets ?? 0]));
    lines.push(row(["Infrastructure Summary", "Assets Scanned", infraSummary.assets_scanned ?? 0]));
    lines.push(row(["Infrastructure Summary", "Total Open Ports", infraSummary.total_open_ports ?? infraSummary.open_ports ?? 0]));
    lines.push(row(["Infrastructure Summary", "Services", infraSummary.services ?? 0]));
    lines.push(row(["Infrastructure Summary", "HTTP Services", infraSummary.http_services ?? 0]));
    lines.push(row(["Infrastructure Summary", "HTTPS Services", infraSummary.https_services ?? 0]));
    lines.push(row(["Infrastructure Summary", "Screenshots", infraSummary.screenshots ?? 0]));
    lines.push(
      row([
        "Infrastructure Summary",
        "Most Common Ports",
        (infraSummary.most_common_ports || []).map((p) => `${p.port}×${p.count}`).join("; "),
      ])
    );
    lines.push(
      row([
        "Infrastructure Summary",
        "Most Common Services",
        (infraSummary.most_common_services || []).map((s) => `${s.name}×${s.count}`).join("; "),
      ])
    );
    lines.push(
      row([
        "Infrastructure Summary",
        "Most Common Technologies",
        (infraSummary.most_common_technologies || []).map((t) => `${t.name}×${t.count}`).join("; "),
      ])
    );
    lines.push(
      row([
        "Infrastructure Summary",
        "Operating Systems",
        (infraSummary.operating_systems || []).map((o) => `${o.name}×${o.count}`).join("; "),
      ])
    );
    lines.push(
      row([
        "Infrastructure Summary",
        "Top Web Servers",
        (infraSummary.top_web_servers || []).map((w) => `${w.name}×${w.count}`).join("; "),
      ])
    );
    lines.push(
      row([
        "Infrastructure Summary",
        "Top Frameworks",
        (infraSummary.top_frameworks || []).map((f) => `${f.name}×${f.count}`).join("; "),
      ])
    );
  }

  lines.push("");
  lines.push(
    "Section,Hostname,IP,Port,Protocol,State,Service,Version,Scanner Sources,Confidence,OS,HTTP Status,Title,Technologies"
  );
  for (const asset of report.infrastructure?.assets || []) {
    const techs = (asset.technologies || []).map((t) => t.name).join("; ");
    const ips = (asset.ip || []).join("; ");
    const ports = asset.ports || [];
    if (!ports.length) {
      lines.push(
        row([
          "Infrastructure Asset",
          asset.hostname,
          ips,
          "",
          "",
          asset.skipped ? "skipped" : "",
          "",
          "",
          "",
          "",
          asset.operating_system || "",
          asset.http?.status ?? "",
          asset.http?.title || "",
          techs,
        ])
      );
    } else {
      for (const p of ports) {
        lines.push(
          row([
            "Infrastructure Asset",
            asset.hostname,
            ips,
            p.port,
            p.protocol || "tcp",
            p.state || "",
            p.service || "",
            p.version || "",
            (p.scanner_sources || []).join("; "),
            p.confidence ?? "",
            asset.operating_system || "",
            asset.http?.status ?? "",
            asset.http?.title || "",
            techs,
          ])
        );
      }
    }
  }

  lines.push("");
  lines.push(
    "Section,Asset,Type,IP Address,Status,Exposure,DNS Health,Cloud,CDN,Dangling,Confidence"
  );
  for (const asset of c?.assets || []) {
    lines.push(
      row([
        "Classified Asset",
        asset.fqdn || asset.hostname,
        asset.asset_type || "hostname",
        (asset.ip || []).join("; "),
        asset.asset_state || "",
        asset.exposure || "",
        asset.dns_health || "",
        asset.cloud_provider || "",
        asset.cdn || "",
        asset.dangling_candidate || "",
        asset.confidence ?? "",
      ])
    );
  }

  lines.push("");
  lines.push(
    "Section,FQDN,Hostname,Status,Confidence,Sources,Resolved IPs"
  );
  for (const sub of d?.subdomains || []) {
    lines.push(
      row([
        "Subdomain",
        sub.fqdn || "",
        sub.hostname || "",
        sub.status || "",
        sub.confidence ?? "",
        (sub.discovery_source || []).join("; "),
        (sub.resolved_ips || []).join("; "),
      ])
    );
  }

  lines.push("");
  lines.push("Section,IP,Hostnames,ASN,CIDR");
  for (const ip of d?.resolved_ips || []) {
    lines.push(
      row([
        "Resolved IP",
        ip.ip || "",
        (ip.hostnames || []).join("; "),
        ip.asn ?? "",
        ip.cidr ?? "",
      ])
    );
  }

  lines.push("");
  lines.push("Section,Domain");
  for (const domain of d?.related_domains || []) {
    lines.push(row(["Related domain (discovery)", domain]));
  }
  for (const domain of p?.related_domains || []) {
    lines.push(row(["Related domain (intelligence)", domain]));
  }

  lines.push("");
  lines.push("Section,Record type,Name,Value");
  for (const rec of p?.dns || []) {
    lines.push(
      row([
        "DNS",
        rec.type ?? rec.record_type ?? "",
        rec.name ?? rec.host ?? "",
        rec.value ?? rec.data ?? JSON.stringify(rec),
      ])
    );
  }

  lines.push("");
  lines.push("Section,Subject,Issuer,Not before,Not after");
  for (const cert of p?.certificates || []) {
    lines.push(
      row([
        "Certificate",
        cert.subject ?? cert.common_name ?? "",
        cert.issuer ?? "",
        cert.not_before ?? cert.valid_from ?? "",
        cert.not_after ?? cert.valid_to ?? "",
      ])
    );
  }

  lines.push("");
  lines.push("Section,ASN,Org,Prefix");
  for (const asn of p?.asn || []) {
    lines.push(
      row([
        "ASN",
        asn.asn ?? asn.number ?? "",
        asn.org ?? asn.name ?? asn.organization ?? "",
        asn.prefix ?? asn.cidr ?? "",
      ])
    );
  }

  lines.push("");
  lines.push("Section,Provider,Asset,Detail");
  for (const cloud of p?.cloud || []) {
    lines.push(
      row([
        "Cloud",
        cloud.provider ?? cloud.service ?? "",
        cloud.asset ?? cloud.name ?? cloud.resource ?? "",
        JSON.stringify(cloud),
      ])
    );
  }

  if (p?.organization && Object.keys(p.organization).length) {
    lines.push("");
    lines.push("Section,Field,Value");
    for (const [k, v] of Object.entries(p.organization)) {
      lines.push(row(["Organization", k, typeof v === "object" ? JSON.stringify(v) : v]));
    }
  }

  if (p?.whois && Object.keys(p.whois).length) {
    lines.push("");
    lines.push("Section,Field,Value");
    for (const [k, v] of Object.entries(p.whois)) {
      lines.push(row(["WHOIS", k, typeof v === "object" ? JSON.stringify(v) : v]));
    }
  }

  return lines.join("\n");
}

function downloadBlob(filename: string, blob: Blob) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function downloadCsvReport(report: CombinedScanReport) {
  const safe = report.target.replace(/[^a-zA-Z0-9._-]+/g, "_");
  const csv = reportToCsv(report);
  downloadBlob(
    `argus-asset-scan-${safe}-${Date.now()}.csv`,
    new Blob([csv], { type: "text/csv;charset=utf-8" })
  );
}

function escHtml(s: unknown): string {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function tableHtml(headers: string[], rows: string[][]): string {
  if (!rows.length) {
    return `<p class="muted">None</p>`;
  }
  return `<table>
    <thead><tr>${headers.map((h) => `<th>${escHtml(h)}</th>`).join("")}</tr></thead>
    <tbody>
      ${rows
        .map(
          (r) =>
            `<tr>${r.map((c) => `<td>${escHtml(c)}</td>`).join("")}</tr>`
        )
        .join("")}
    </tbody>
  </table>`;
}

export function reportToHtml(report: CombinedScanReport): string {
  const d = report.discovery;
  const p = report.intelligence;
  const c = report.classification;
  const summary = c?.summary;
  const infra = report.infrastructure;
  const infraSummary = infra?.summary;
  const classRows = (c?.assets || []).map((a: ClassifiedAsset) => [
    a.fqdn || a.hostname || "",
    a.asset_type || "hostname",
    (a.ip || []).join(", "),
    a.asset_state || "",
    a.exposure || "",
    a.dns_health || "",
    a.cloud_provider || "",
    a.cdn || "",
    a.dangling_candidate || "",
    String(a.confidence ?? ""),
  ]);
  const subRows = (d?.subdomains || []).map((s) => [
    s.fqdn || "",
    s.status || "",
    String(s.confidence ?? ""),
    (s.discovery_source || []).join(", "),
    (s.resolved_ips || []).join(", "),
  ]);
  const ipRows = (d?.resolved_ips || []).map((ip) => [
    ip.ip || "",
    (ip.hostnames || []).join(", "),
    String(ip.asn ?? ""),
    String(ip.cidr ?? ""),
  ]);
  const dnsRows = (p?.dns || []).map((rec) => [
    String(rec.type ?? rec.record_type ?? ""),
    String(rec.name ?? rec.host ?? ""),
    String(rec.value ?? rec.data ?? JSON.stringify(rec)),
  ]);
  const certRows = (p?.certificates || []).map((cert) => [
    String(cert.subject ?? cert.common_name ?? ""),
    String(cert.issuer ?? ""),
    String(cert.not_before ?? cert.valid_from ?? ""),
    String(cert.not_after ?? cert.valid_to ?? ""),
  ]);
  const asnRows = (p?.asn || []).map((a) => [
    String(a.asn ?? a.number ?? ""),
    String(a.org ?? a.name ?? a.organization ?? ""),
    String(a.prefix ?? a.cidr ?? ""),
  ]);
  const infraRows = (infra?.assets || []).map((a: InfraAsset) => [
    a.hostname || "",
    (a.ip || []).join(", "),
    (a.ports || [])
      .filter((x) => x.state === "open")
      .map((x) => `${x.port}/${x.service || "unknown"}`)
      .join(", "),
    a.operating_system || "",
    String(a.http?.status ?? ""),
    a.http?.title || "",
    (a.technologies || []).map((t) => t.name).join(", "),
    a.screenshots?.length ? String(a.screenshots.length) : "0",
  ]);

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Argus Asset Scan — ${escHtml(report.target)}</title>
  <style>
    :root { color-scheme: light; }
    body { font-family: "IBM Plex Sans", "Segoe UI", system-ui, sans-serif; margin: 0; padding: 32px; color: #122; background: #fff; }
    h1 { font-size: 1.6rem; margin: 0 0 0.25rem; }
    h2 { font-size: 1.1rem; margin: 1.75rem 0 0.6rem; border-bottom: 1px solid #ccd; padding-bottom: 0.3rem; }
    .muted { color: #556; font-size: 0.9rem; }
    .meta { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0.35rem 1.5rem; margin: 1rem 0 1.5rem; }
    .meta div { font-size: 0.92rem; }
    .meta strong { display: inline-block; min-width: 9rem; color: #345; }
    table { width: 100%; border-collapse: collapse; font-size: 0.85rem; margin-bottom: 0.5rem; }
    th, td { border: 1px solid #cfd6db; padding: 0.4rem 0.5rem; text-align: left; vertical-align: top; word-break: break-word; }
    th { background: #eef3f5; }
    .actions { margin: 1rem 0 1.5rem; }
    button { background: #06b6d4; color: #0b1120; border: 0; padding: 0.55rem 1rem; border-radius: 6px; font-weight: 700; cursor: pointer; }
    @media print {
      .actions { display: none; }
      body { padding: 12px; }
      h2 { break-after: avoid; }
      table { break-inside: auto; }
      tr { break-inside: avoid; }
    }
  </style>
</head>
<body>
  <div class="actions">
    <button type="button" onclick="window.print()">Save as PDF</button>
    <span class="muted"> Use your browser print dialog → Save as PDF</span>
  </div>
  <h1>Argus Asset Scan Report</h1>
  <p class="muted">Discovery + intelligence + classification + infrastructure export</p>
  <div class="meta">
    <div><strong>Target</strong> ${escHtml(report.target)}</div>
    <div><strong>Kind</strong> ${escHtml(report.kind)}</div>
    <div><strong>Generated</strong> ${escHtml(report.generatedAt)}</div>
    <div><strong>Discovery</strong> ${escHtml(report.discoveryStatus)} (${escHtml(report.discoveryJobId)})</div>
    <div><strong>Intelligence</strong> ${escHtml(report.intelligenceStatus)} (${escHtml(report.intelligenceJobId)})</div>
    <div><strong>Classification</strong> ${escHtml(report.classificationStatus)} (${escHtml(report.classificationJobId)})</div>
    <div><strong>Infrastructure</strong> ${escHtml(report.infrastructureStatus)} (${escHtml(report.infrastructureJobId)})</div>
  </div>

  <h2>Asset Classification Summary</h2>
  <div class="meta">
    <div><strong>Total Assets</strong> ${escHtml(summary?.total_assets ?? 0)}</div>
    <div><strong>External</strong> ${escHtml(summary?.external_assets ?? 0)}</div>
    <div><strong>Internal</strong> ${escHtml(summary?.internal_assets ?? 0)}</div>
    <div><strong>Unknown</strong> ${escHtml(summary?.unknown_assets ?? 0)}</div>
    <div><strong>Live</strong> ${escHtml(summary?.live_assets ?? 0)}</div>
    <div><strong>Dead</strong> ${escHtml(summary?.dead_assets ?? 0)}</div>
    <div><strong>Dangling DNS</strong> ${escHtml(summary?.dangling_dns_candidates ?? 0)}</div>
    <div><strong>Broken DNS</strong> ${escHtml(summary?.broken_dns_records ?? 0)}</div>
    <div><strong>Wildcard DNS</strong> ${escHtml(summary?.wildcard_dns ?? 0)}</div>
    <div><strong>Cloud Hosted</strong> ${escHtml(summary?.cloud_hosted_assets ?? 0)}</div>
    <div><strong>CDN Protected</strong> ${escHtml(summary?.cdn_protected_assets ?? 0)}</div>
  </div>

  <h2>Infrastructure Summary</h2>
  <div class="meta">
    <div><strong>Total Hosts</strong> ${escHtml(infraSummary?.total_hosts ?? 0)}</div>
    <div><strong>Total Live Hosts</strong> ${escHtml(infraSummary?.total_live_hosts ?? infraSummary?.total_live_assets ?? 0)}</div>
    <div><strong>Scanned</strong> ${escHtml(infraSummary?.assets_scanned ?? 0)}</div>
    <div><strong>Total Open Ports</strong> ${escHtml(infraSummary?.total_open_ports ?? infraSummary?.open_ports ?? 0)}</div>
    <div><strong>Services</strong> ${escHtml(infraSummary?.services ?? 0)}</div>
    <div><strong>HTTP</strong> ${escHtml(infraSummary?.http_services ?? 0)}</div>
    <div><strong>HTTPS</strong> ${escHtml(infraSummary?.https_services ?? 0)}</div>
    <div><strong>Screenshots</strong> ${escHtml(infraSummary?.screenshots ?? 0)}</div>
    <div><strong>Most Common Ports</strong> ${escHtml((infraSummary?.most_common_ports || []).map((x) => `${x.port}×${x.count}`).join(", "))}</div>
    <div><strong>Most Common Services</strong> ${escHtml((infraSummary?.most_common_services || []).map((x) => `${x.name}×${x.count}`).join(", "))}</div>
    <div><strong>Most Common Technologies</strong> ${escHtml((infraSummary?.most_common_technologies || []).map((x) => `${x.name}×${x.count}`).join(", "))}</div>
    <div><strong>Operating Systems</strong> ${escHtml((infraSummary?.operating_systems || []).map((x) => `${x.name}×${x.count}`).join(", "))}</div>
    <div><strong>Top Web Servers</strong> ${escHtml((infraSummary?.top_web_servers || []).map((x) => `${x.name}×${x.count}`).join(", "))}</div>
    <div><strong>Top Frameworks</strong> ${escHtml((infraSummary?.top_frameworks || []).map((x) => `${x.name}×${x.count}`).join(", "))}</div>
  </div>

  <h2>Infrastructure Assets (${infraRows.length})</h2>
  ${tableHtml(
    ["Hostname", "IP", "Open Ports/Services", "OS", "HTTP Status", "Title", "Technologies", "Screenshots"],
    infraRows
  )}

  <h2>Classified Assets (${classRows.length})</h2>
  ${tableHtml(
    ["Asset", "Type", "IP Address", "Status", "Exposure", "DNS Health", "Cloud", "CDN", "Dangling", "Confidence"],
    classRows
  )}

  <h2>Subdomains (${subRows.length})</h2>
  ${tableHtml(["FQDN", "Status", "Confidence", "Sources", "IPs"], subRows)}

  <h2>Resolved IPs (${ipRows.length})</h2>
  ${tableHtml(["IP", "Hostnames", "ASN", "CIDR"], ipRows)}

  <h2>DNS (${dnsRows.length})</h2>
  ${tableHtml(["Type", "Name", "Value"], dnsRows)}

  <h2>Certificates (${certRows.length})</h2>
  ${tableHtml(["Subject", "Issuer", "Not before", "Not after"], certRows)}

  <h2>ASN (${asnRows.length})</h2>
  ${tableHtml(["ASN", "Organization", "Prefix"], asnRows)}

  <h2>Organization</h2>
  <pre>${escHtml(JSON.stringify(p?.organization || {}, null, 2))}</pre>

  <h2>WHOIS</h2>
  <pre>${escHtml(JSON.stringify(p?.whois || {}, null, 2))}</pre>
</body>
</html>`;
}

/** Opens a print-ready report window (Save as PDF via browser print). */
export function downloadPdfReport(report: CombinedScanReport) {
  const html = reportToHtml(report);
  const w = window.open("", "_blank", "noopener,noreferrer,width=960,height=720");
  if (!w) {
    // Popup blocked — fall back to HTML file download
    const safe = report.target.replace(/[^a-zA-Z0-9._-]+/g, "_");
    downloadBlob(
      `argus-asset-scan-${safe}-${Date.now()}.html`,
      new Blob([html], { type: "text/html;charset=utf-8" })
    );
    return;
  }
  w.document.open();
  w.document.write(html);
  w.document.close();
  // Give styles a tick, then open print dialog for PDF save
  w.onload = () => {
    try {
      w.focus();
      w.print();
    } catch {
      /* user can print manually */
    }
  };
}

export type WebEnumReport = {
  target: string;
  generatedAt: string;
  jobId?: string;
  status?: string;
  liveUrls: Array<{
    url?: string;
    host?: string;
    status_code?: number | null;
    title?: string | null;
    content_type?: string | null;
    source?: string;
  }>;
  paths: Array<{
    url?: string;
    host?: string;
    path?: string;
    status_code?: number | null;
    content_type?: string | null;
    source?: string;
  }>;
  apiEndpoints?: Array<{
    url?: string;
    host?: string;
    path?: string;
    method?: string;
    status_code?: number | null;
    source?: string;
    spec_url?: string | null;
  }>;
  pluginsRun: string[];
  pluginsSkipped: string[];
};

export function webEnumToCsv(report: WebEnumReport): string {
  const lines: string[] = [];
  lines.push("Section,Field,Value");
  lines.push(row(["Summary", "Target", report.target]));
  lines.push(row(["Summary", "Generated at", report.generatedAt]));
  lines.push(row(["Summary", "Job", report.jobId || ""]));
  lines.push(row(["Summary", "Status", report.status || ""]));
  lines.push(row(["Summary", "Live URLs", report.liveUrls.length]));
  lines.push(row(["Summary", "Paths", report.paths.length]));
  lines.push(row(["Summary", "API endpoints", (report.apiEndpoints || []).length]));
  lines.push(row(["Summary", "Plugins run", report.pluginsRun.join("; ")]));
  lines.push(
    row(["Summary", "Plugins skipped", report.pluginsSkipped.join("; ")])
  );

  lines.push("");
  lines.push("Section,URL,Host,Status,Title,Content-Type,Source");
  for (const u of report.liveUrls) {
    lines.push(
      row([
        "LiveHost",
        u.url || "",
        u.host || "",
        u.status_code ?? "",
        u.title || "",
        u.content_type || "",
        u.source || "",
      ])
    );
  }

  lines.push("");
  lines.push("Section,URL,Host,Path,Status,Content-Type,Source");
  for (const p of report.paths) {
    lines.push(
      row([
        "WebPath",
        p.url || "",
        p.host || "",
        p.path || "",
        p.status_code ?? "",
        p.content_type || "",
        p.source || "",
      ])
    );
  }

  lines.push("");
  lines.push("Section,Method,URL,Host,Path,Status,Source,Spec URL");
  for (const e of report.apiEndpoints || []) {
    lines.push(
      row([
        "ApiEndpoint",
        e.method || "GET",
        e.url || "",
        e.host || "",
        e.path || "",
        e.status_code ?? "",
        e.source || "",
        e.spec_url || "",
      ])
    );
  }
  return lines.join("\n");
}

export function downloadWebEnumCsv(report: WebEnumReport) {
  const safe = report.target.replace(/[^a-zA-Z0-9._-]+/g, "_");
  downloadBlob(
    `sentinel-web-enum-${safe}-${Date.now()}.csv`,
    new Blob([webEnumToCsv(report)], { type: "text/csv;charset=utf-8" })
  );
}
