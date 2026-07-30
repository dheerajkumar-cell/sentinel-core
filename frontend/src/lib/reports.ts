import type { DiscoveryJob, IntelligenceJob, IntelligenceProfile } from "@/lib/api";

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
  discoveryStatus?: string;
  intelligenceStatus?: string;
  discovery?: DiscoveryResult | null;
  intelligence?: IntelligenceProfile | null;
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
  intelligence: IntelligenceJob | null
): CombinedScanReport {
  const target =
    discovery?.target_value || intelligence?.target_value || "unknown";
  const kind = discovery?.target_kind || intelligence?.target_kind || "domain";
  return {
    target,
    kind,
    generatedAt: new Date().toISOString(),
    discoveryJobId: discovery?.id,
    intelligenceJobId: intelligence?.id,
    discoveryStatus: discovery?.status,
    intelligenceStatus: intelligence?.status,
    discovery: (discovery?.result as DiscoveryResult | null | undefined) ?? null,
    intelligence: intelligence?.profile ?? null,
  };
}

/** Flatten discovery + intelligence into a multi-section CSV report. */
export function reportToCsv(report: CombinedScanReport): string {
  const lines: string[] = [];
  const d = report.discovery;
  const p = report.intelligence;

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
  lines.push(
    row([
      "Summary",
      "Plugins run",
      (d?.scan_metadata?.plugins_run || []).join("; "),
    ])
  );
  lines.push(
    row([
      "Summary",
      "Plugins skipped",
      (d?.scan_metadata?.plugins_skipped || []).join("; "),
    ])
  );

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
    `sentinel-asset-scan-${safe}-${Date.now()}.csv`,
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
  const certRows = (p?.certificates || []).map((c) => [
    String(c.subject ?? c.common_name ?? ""),
    String(c.issuer ?? ""),
    String(c.not_before ?? c.valid_from ?? ""),
    String(c.not_after ?? c.valid_to ?? ""),
  ]);
  const asnRows = (p?.asn || []).map((a) => [
    String(a.asn ?? a.number ?? ""),
    String(a.org ?? a.name ?? a.organization ?? ""),
    String(a.prefix ?? a.cidr ?? ""),
  ]);

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Sentinel Asset Scan — ${escHtml(report.target)}</title>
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
    button { background: #1fb8a0; color: #fff; border: 0; padding: 0.55rem 1rem; border-radius: 4px; font-weight: 600; cursor: pointer; }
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
  <h1>Sentinel Asset Scan Report</h1>
  <p class="muted">Combined discovery + intelligence export</p>
  <div class="meta">
    <div><strong>Target</strong> ${escHtml(report.target)}</div>
    <div><strong>Kind</strong> ${escHtml(report.kind)}</div>
    <div><strong>Generated</strong> ${escHtml(report.generatedAt)}</div>
    <div><strong>Discovery</strong> ${escHtml(report.discoveryStatus)} (${escHtml(report.discoveryJobId)})</div>
    <div><strong>Intelligence</strong> ${escHtml(report.intelligenceStatus)} (${escHtml(report.intelligenceJobId)})</div>
    <div><strong>Discovery confidence</strong> ${escHtml(d?.confidence?.overall ?? "—")}</div>
    <div><strong>Intel confidence</strong> ${escHtml(p?.confidence_score ?? "—")}</div>
    <div><strong>Plugins run</strong> ${escHtml((d?.scan_metadata?.plugins_run || []).join(", ") || "—")}</div>
  </div>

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
      `sentinel-asset-scan-${safe}-${Date.now()}.html`,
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
  return lines.join("\n");
}

export function downloadWebEnumCsv(report: WebEnumReport) {
  const safe = report.target.replace(/[^a-zA-Z0-9._-]+/g, "_");
  downloadBlob(
    `sentinel-web-enum-${safe}-${Date.now()}.csv`,
    new Blob([webEnumToCsv(report)], { type: "text/csv;charset=utf-8" })
  );
}
