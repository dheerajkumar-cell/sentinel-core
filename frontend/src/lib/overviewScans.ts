import type { VulnScanStatus } from "@/lib/api";

/** Newest-first scan list → the scan the overview charts should follow. */
export function latestScanForOverview(scans: VulnScanStatus[]): VulnScanStatus | null {
  return (
    scans.find((scan) => Boolean(scan.result?.coverage)) ??
    scans.find((scan) => scan.status === "completed" || scan.status === "partial") ??
    null
  );
}
