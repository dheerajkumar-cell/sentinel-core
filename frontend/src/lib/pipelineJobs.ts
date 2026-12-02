/** Match Asset Scan pipeline jobs that share a target. */

export function normalizeScanTarget(value?: string | null): string {
  let valueNormalized = (value || "").trim().toLowerCase().replace(/\.$/, "");
  if (/^[a-z][a-z0-9+.-]*:\/\//.test(valueNormalized)) {
    try {
      valueNormalized = new URL(valueNormalized).hostname.replace(/\.$/, "");
    } catch {
      /* keep the trimmed input */
    }
  }
  return valueNormalized;
}

export function sameScanTarget(
  left?: string | null,
  right?: string | null
): boolean {
  const a = normalizeScanTarget(left);
  const b = normalizeScanTarget(right);
  if (!a || !b) return false;
  return a === b || a.endsWith(`.${b}`) || b.endsWith(`.${a}`);
}

export type DatedJob = {
  created_at?: string | null;
  completed_at?: string | null;
  status?: string;
};

export function jobTimestamp(job: DatedJob): number {
  const raw = job.completed_at || job.created_at || "";
  const ms = Date.parse(raw);
  return Number.isNaN(ms) ? 0 : ms;
}

export function latestMatchingJob<T extends DatedJob>(
  items: T[],
  target: string | null | undefined,
  getTarget: (item: T) => string | null | undefined,
  usable?: (item: T) => boolean
): T | null {
  const matches = items.filter((item) => {
    if (!sameScanTarget(getTarget(item), target)) return false;
    return usable ? usable(item) : true;
  });
  if (!matches.length) return null;
  return matches.reduce((best, item) =>
    jobTimestamp(item) >= jobTimestamp(best) ? item : best
  );
}

export function latestCompletedJob<T extends DatedJob>(items: T[]): T | null {
  const usable = items.filter(
    (item) => item.status === "completed" || item.status === "partial"
  );
  if (!usable.length) return null;
  return usable.reduce((best, item) =>
    jobTimestamp(item) >= jobTimestamp(best) ? item : best
  );
}
