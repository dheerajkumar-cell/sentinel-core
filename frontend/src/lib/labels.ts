import type { VulnScanStatus } from "@/lib/api";

export function humanizeKey(value?: string | null): string {
  if (!value) return "—";
  return value.replaceAll("_", " ");
}

export function classificationLabel(value?: string | null): string {
  switch (value) {
    case "likely_valid":
      return "Likely valid";
    case "needs_review":
      return "Needs review";
    case "likely_false_positive":
      return "Likely false positive";
    default:
      return humanizeKey(value);
  }
}

export function intentLabel(value?: string | null): string {
  switch (value) {
    case "highest_risk_assets":
      return "Highest-risk assets";
    case "finding_explanation":
      return "Finding explanation";
    case "vulnerability_search":
      return "Vulnerability search";
    case "kev_assets":
      return "Known exploited vulnerabilities";
    case "high_epss_vulnerabilities":
      return "High EPSS vulnerabilities";
    case "remediation_priority":
      return "Remediation priority";
    case "scan_comparison":
      return "Scan comparison";
    case "general_security_summary":
      return "Security summary";
    default:
      return humanizeKey(value);
  }
}

export function confidenceLabel(value?: number | null): string {
  if (typeof value !== "number" || Number.isNaN(value)) return "—";
  const percent = Math.round(value * 100);
  if (value >= 0.8) return `High (${percent}%)`;
  if (value >= 0.5) return `Medium (${percent}%)`;
  return `Low (${percent}%)`;
}

export function scanOptionLabel(scan: VulnScanStatus): string {
  const when = scan.created_at || scan.start_time;
  const date = when
    ? new Date(when).toLocaleString()
    : scan.scan_id.slice(0, 8);
  const target = scan.target?.trim() || "Scan";
  const name = scan.name?.trim();
  return name
    ? `${name} · ${target} · ${date}`
    : `${target} · ${date} · ${scan.status}`;
}
