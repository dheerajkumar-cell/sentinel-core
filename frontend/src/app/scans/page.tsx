"use client";

import Link from "next/link";
import { FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { AppHeader } from "@/components/AppHeader";
import {
  cancelScan,
  createScan,
  createSchedule,
  deleteSchedule,
  getStoredToken,
  listScans,
  listSchedules,
  updateSchedule,
  type IntervalUnit,
  type Scan,
  type Schedule,
} from "@/lib/api";

type Mode = "run" | "once" | "recurring";
type ScanFilter = "all" | "active" | "completed" | "failed";

const REFRESH_INTERVAL_MS = 5_000;
const STAGE_ORDER = [
  "discovery",
  "validation",
  "enumeration",
  "vulnerability",
  "intelligence",
] as const;

const STAGE_LABELS: Record<string, string> = {
  discovery: "Discovery",
  validation: "Classification",
  enumeration: "Infrastructure",
  vulnerability: "Vulnerability",
  intelligence: "Finalizing",
};

function formatWhen(value?: string | null): string {
  if (!value) return "—";
  try {
    return new Date(value).toLocaleString();
  } catch {
    return value;
  }
}

function formatDuration(start?: string | null, end?: string | null): string {
  if (!start) return "Not started";
  const startMs = Date.parse(start);
  const endMs = end ? Date.parse(end) : Date.now();
  if (Number.isNaN(startMs) || Number.isNaN(endMs)) return "—";
  const seconds = Math.max(0, Math.floor((endMs - startMs) / 1000));
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ${seconds % 60}s`;
  const hours = Math.floor(minutes / 60);
  return `${hours}h ${minutes % 60}m`;
}

function timeAgo(value?: string | null): string {
  if (!value) return "No heartbeat";
  const ms = Date.parse(value);
  if (Number.isNaN(ms)) return "Unknown";
  const seconds = Math.max(0, Math.floor((Date.now() - ms) / 1000));
  if (seconds < 10) return "just now";
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  return `${Math.floor(minutes / 60)}h ago`;
}

function isActive(scan: Scan): boolean {
  return scan.status === "queued" || scan.status === "pending" || scan.status === "running";
}

function scanProgress(scan: Scan): number {
  if (scan.status === "completed") return 100;
  if (scan.status === "failed" || scan.status === "cancelled") return 100;
  if (!scan.current_stage) return scan.status === "queued" ? 4 : 0;
  const index = STAGE_ORDER.indexOf(
    scan.current_stage as (typeof STAGE_ORDER)[number]
  );
  return index < 0 ? 8 : Math.round(((index + 0.45) / STAGE_ORDER.length) * 100);
}

function scanSource(scan: Scan): string {
  return scan.metadata?.source === "scheduler" || scan.name.startsWith("[scheduled]")
    ? "Scheduled"
    : "Manual";
}

function statusMatches(scan: Scan, filter: ScanFilter): boolean {
  if (filter === "all") return true;
  if (filter === "active") return isActive(scan);
  if (filter === "completed") return scan.status === "completed";
  return scan.status === "failed" || scan.status === "cancelled";
}

function describeSchedule(s: Schedule): string {
  const kind = (s.metadata?.kind as string) || "";
  if (kind === "once" || s.cron_expression === "once") {
    return `One-time · ${formatWhen(s.next_run_at || (s.metadata?.run_at as string))}`;
  }
  if (kind === "interval" || s.cron_expression.startsWith("every:")) {
    const value = s.metadata?.interval_value;
    const unit = s.metadata?.interval_unit;
    if (value && unit) return `Every ${value} ${unit}`;
    return s.cron_expression;
  }
  return `Cron · ${s.cron_expression}`;
}

export default function ScansPage() {
  const router = useRouter();
  const [mode, setMode] = useState<Mode>("run");
  const [name, setName] = useState("");
  const [target, setTarget] = useState("");
  const [runAt, setRunAt] = useState("");
  const [intervalValue, setIntervalValue] = useState(15);
  const [intervalUnit, setIntervalUnit] = useState<IntervalUnit>("minutes");
  const [scans, setScans] = useState<Scan[]>([]);
  const [schedules, setSchedules] = useState<Schedule[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [lastRefreshedAt, setLastRefreshedAt] = useState<Date | null>(null);
  const [scanFilter, setScanFilter] = useState<ScanFilter>("all");
  const [pendingDelete, setPendingDelete] = useState<Schedule | null>(null);
  const [busyScheduleId, setBusyScheduleId] = useState<string | null>(null);
  const [editing, setEditing] = useState<{
    id: string;
    name: string;
    target: string;
  } | null>(null);

  const refresh = useCallback(async (quiet = false) => {
    const t = getStoredToken();
    if (!t) {
      router.replace("/");
      return;
    }
    if (!quiet) setRefreshing(true);
    const [scanResult, scheduleResult] = await Promise.allSettled([
      listScans(t),
      listSchedules(t),
    ]);
    if (scanResult.status === "fulfilled") setScans(scanResult.value ?? []);
    if (scheduleResult.status === "fulfilled") {
      setSchedules(scheduleResult.value ?? []);
    }
    if (scanResult.status === "rejected" && scheduleResult.status === "rejected") {
      if (!quiet) setRefreshing(false);
      throw scanResult.reason;
    }
    setLastRefreshedAt(new Date());
    if (!quiet) setRefreshing(false);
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

  useEffect(() => {
    const timer = window.setInterval(() => {
      void refresh(true).catch(() => {
        // Keep the current rows during a transient polling failure.
      });
    }, REFRESH_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [refresh]);

  const filteredScans = useMemo(
    () => scans.filter((scan) => statusMatches(scan, scanFilter)),
    [scans, scanFilter]
  );
  const activeCount = useMemo(() => scans.filter(isActive).length, [scans]);
  const failedCount = useMemo(
    () => scans.filter((scan) => scan.status === "failed").length,
    [scans]
  );
  const nextSchedule = useMemo(
    () =>
      schedules
        .filter((schedule) => schedule.enabled && schedule.next_run_at)
        .sort(
          (a, b) =>
            Date.parse(a.next_run_at || "") - Date.parse(b.next_run_at || "")
        )[0] ?? null,
    [schedules]
  );

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    const t = getStoredToken();
    if (!t) {
      router.replace("/");
      return;
    }
    setError(null);
    setSuccess(null);
    setSubmitting(true);
    try {
      const scanName = name.trim() || `scan-${target.trim()}`;
      if (mode === "run") {
        const scan = await createScan(t, {
          name: scanName,
          target: target.trim(),
          metadata: { source: "ui", mode: "run" },
        });
        setSuccess(`Scan started (${scan.status}).`);
      } else if (mode === "once") {
        if (!runAt) throw new Error("Pick a date and time for the scan");
        const when = new Date(runAt);
        if (Number.isNaN(when.getTime())) throw new Error("Invalid date/time");
        if (when.getTime() <= Date.now()) {
          throw new Error("Scheduled time must be in the future");
        }
        const schedule = await createSchedule(t, {
          name: scanName,
          target: target.trim(),
          schedule_type: "once",
          run_at: when.toISOString(),
          metadata: { source: "ui" },
        });
        setSuccess(`One-time scan scheduled for ${formatWhen(schedule.next_run_at)}.`);
      } else {
        if (intervalValue < 1) throw new Error("Interval must be at least 1");
        const schedule = await createSchedule(t, {
          name: scanName,
          target: target.trim(),
          schedule_type: "interval",
          interval_value: intervalValue,
          interval_unit: intervalUnit,
          metadata: { source: "ui" },
        });
        setSuccess(
          `Recurring scan set every ${intervalValue} ${intervalUnit}. Next: ${formatWhen(schedule.next_run_at)}.`
        );
      }
      setName("");
      setTarget("");
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed");
    } finally {
      setSubmitting(false);
    }
  }

  async function confirmDeleteSchedule() {
    const schedule = pendingDelete;
    const t = getStoredToken();
    if (!schedule || !t) return;
    setError(null);
    setBusyScheduleId(schedule.id);
    try {
      await deleteSchedule(t, schedule.id);
      setPendingDelete(null);
      setEditing((current) => (current?.id === schedule.id ? null : current));
      setSuccess(`Removed schedule for ${schedule.target}.`);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to remove schedule");
    } finally {
      setBusyScheduleId(null);
    }
  }

  async function onCancelScan(id: string) {
    const t = getStoredToken();
    if (!t) return;
    setError(null);
    try {
      await cancelScan(t, id);
      setSuccess("Scan cancelled.");
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to cancel scan");
    }
  }

  async function saveScheduleEdit() {
    const t = getStoredToken();
    if (!t || !editing) return;
    const name = editing.name.trim();
    const target = editing.target.trim();
    if (!name) {
      setError("Schedule name is required");
      return;
    }
    if (!target) {
      setError("Target / domain is required");
      return;
    }
    setError(null);
    setBusyScheduleId(editing.id);
    try {
      await updateSchedule(t, editing.id, { name, target });
      setEditing(null);
      setSuccess(`Updated schedule target to ${target}.`);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update schedule");
    } finally {
      setBusyScheduleId(null);
    }
  }

  return (
    <main className="shell">
      <AppHeader />

      <div className="page-heading">
        <div>
          <h1>Scans</h1>
          <p className="muted">
            Launch, schedule, and follow every scan from trigger to output.
          </p>
        </div>
        <div className="scan-refresh">
          <span className="muted small" aria-live="polite">
            {lastRefreshedAt
              ? `Updated ${lastRefreshedAt.toLocaleTimeString()}`
              : "Waiting for status"}
          </span>
          <button
            type="button"
            className="btn-ghost btn-small"
            disabled={refreshing}
            onClick={() =>
              void refresh().catch((err) =>
                setError(err instanceof Error ? err.message : "Refresh failed")
              )
            }
          >
            {refreshing ? "Refreshing…" : "Refresh"}
          </button>
        </div>
      </div>

      <section className="scan-observability-grid" aria-label="Scan health summary">
        <article className="card scan-observability-stat">
          <span className="muted small">Total runs</span>
          <strong>{scans.length}</strong>
          <span className="muted small">latest 50 retained in this view</span>
        </article>
        <article className="card scan-observability-stat">
          <span className="muted small">Active now</span>
          <strong className={activeCount ? "tone-info" : ""}>{activeCount}</strong>
          <span className="muted small">queued or running</span>
        </article>
        <article className="card scan-observability-stat">
          <span className="muted small">Failed</span>
          <strong className={failedCount ? "tone-critical" : ""}>{failedCount}</strong>
          <span className="muted small">inspect errors below</span>
        </article>
        <article className="card scan-observability-stat">
          <span className="muted small">Next scheduled run</span>
          <strong className="scan-next-run">
            {nextSchedule ? formatWhen(nextSchedule.next_run_at) : "None"}
          </strong>
          <span className="muted small">
            {nextSchedule ? nextSchedule.name : `${schedules.length} schedules`}
          </span>
        </article>
      </section>

      <div className="card" style={{ marginBottom: "1.5rem" }}>
        <div className="tabs" role="tablist" aria-label="Scan mode">
          {(
            [
              ["run", "Run scan"],
              ["once", "Schedule scan"],
              ["recurring", "Recurring scan"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={mode === id}
              className={mode === id ? "tab active" : "tab"}
              onClick={() => {
                setMode(id);
                setError(null);
                setSuccess(null);
              }}
            >
              {label}
            </button>
          ))}
        </div>

        <form onSubmit={onSubmit} className="scan-form">
          {error ? <p className="error">{error}</p> : null}
          {success ? <p className="success">{success}</p> : null}

          <label htmlFor="scan-name">Name (optional)</label>
          <input
            id="scan-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. perimeter-check"
          />

          <label htmlFor="scan-target">Target</label>
          <input
            id="scan-target"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="hostname, URL, or CIDR"
            required
          />

          {mode === "once" ? (
            <>
              <label htmlFor="run-at">Run at</label>
              <input
                id="run-at"
                type="datetime-local"
                value={runAt}
                onChange={(e) => setRunAt(e.target.value)}
                required
              />
            </>
          ) : null}

          {mode === "recurring" ? (
            <div className="row-2">
              <div>
                <label htmlFor="interval-value">Every</label>
                <input
                  id="interval-value"
                  type="number"
                  min={1}
                  value={intervalValue}
                  onChange={(e) => setIntervalValue(Number(e.target.value))}
                  required
                />
              </div>
              <div>
                <label htmlFor="interval-unit">Unit</label>
                <select
                  id="interval-unit"
                  value={intervalUnit}
                  onChange={(e) =>
                    setIntervalUnit(e.target.value as IntervalUnit)
                  }
                >
                  <option value="minutes">Minutes</option>
                  <option value="hours">Hours</option>
                  <option value="days">Days</option>
                </select>
              </div>
            </div>
          ) : null}

          <button type="submit" disabled={submitting}>
            {submitting
              ? "Saving…"
              : mode === "run"
                ? "Run scan now"
                : mode === "once"
                  ? "Schedule scan"
                  : "Create recurring scan"}
          </button>
        </form>
      </div>

      {pendingDelete ? (
        <div
          className="modal-backdrop"
          role="presentation"
          onClick={() => {
            if (!busyScheduleId) setPendingDelete(null);
          }}
        >
          <div
            className="card modal-card"
            role="dialog"
            aria-modal="true"
            aria-labelledby="remove-schedule-title"
            onClick={(event) => event.stopPropagation()}
          >
            <h2 id="remove-schedule-title" className="section-title">
              Remove this schedule?
            </h2>
            <p className="muted" style={{ marginTop: 0 }}>
              This stops future runs. Scans that already started are not
              cancelled.
            </p>
            <p>
              <strong>{pendingDelete.name}</strong>
              <br />
              <span className="mono">{pendingDelete.target}</span>
              <br />
              <span className="muted small">{describeSchedule(pendingDelete)}</span>
            </p>
            <div className="modal-actions">
              <button
                type="button"
                className="btn-ghost"
                disabled={busyScheduleId === pendingDelete.id}
                onClick={() => setPendingDelete(null)}
              >
                Keep schedule
              </button>
              <button
                type="button"
                className="btn-danger"
                disabled={busyScheduleId === pendingDelete.id}
                onClick={() => void confirmDeleteSchedule()}
              >
                {busyScheduleId === pendingDelete.id
                  ? "Removing…"
                  : "Remove schedule"}
              </button>
            </div>
          </div>
        </div>
      ) : null}

      {loading ? <p className="loading">Loading…</p> : null}

      {!loading ? (
        <div className="panels">
          <section>
            <div className="section-heading scan-runs-heading">
              <div>
                <h2 className="section-title">Recent scans</h2>
                <p className="muted small">
                  Auto-refreshes every 5 seconds. Stage and heartbeat come from the orchestrator.
                </p>
              </div>
              <div className="scan-filter" role="group" aria-label="Filter scans">
                {(["all", "active", "completed", "failed"] as const).map((filter) => (
                  <button
                    key={filter}
                    type="button"
                    className={scanFilter === filter ? "active" : ""}
                    aria-pressed={scanFilter === filter}
                    onClick={() => setScanFilter(filter)}
                  >
                    {filter}
                  </button>
                ))}
              </div>
            </div>
            {scans.length === 0 ? (
              <p className="muted">No scans yet.</p>
            ) : filteredScans.length === 0 ? (
              <p className="muted">No scans match this filter.</p>
            ) : (
              <div className="table-wrap">
                <table className="data-table scan-runs-table">
                  <thead>
                    <tr>
                      <th>Scan</th>
                      <th>Pipeline progress</th>
                      <th>Timing</th>
                      <th>Output / actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredScans.map((s) => {
                      const progress = scanProgress(s);
                      const heartbeat = s.updated_at || s.created_at;
                      const heartbeatAge = heartbeat
                        ? Date.now() - Date.parse(heartbeat)
                        : 0;
                      const looksStale = isActive(s) && heartbeatAge > 120_000;
                      const stage =
                        s.status === "completed"
                          ? "Complete"
                          : STAGE_LABELS[s.current_stage || ""] ||
                            (s.status === "queued"
                              ? "Waiting for worker"
                              : "Not started");
                      return (
                      <tr key={s.id}>
                        <td>
                          <div className="scan-run-name">
                            <strong>{s.name}</strong>
                            <span className="badge scan-source-badge">
                              {scanSource(s)}
                            </span>
                          </div>
                          <div className="mono muted small">{s.target}</div>
                          <div className="mono muted scan-id" title={s.id}>
                            {s.id.slice(0, 8)}
                          </div>
                        </td>
                        <td>
                          <div className="scan-progress-head">
                            <span className={`badge status-${s.status}`}>{s.status}</span>
                            <span className="small">{stage}</span>
                          </div>
                          <div
                            className={`scan-progress-track status-${s.status}`}
                            role="progressbar"
                            aria-label={`${s.name} progress`}
                            aria-valuemin={0}
                            aria-valuemax={100}
                            aria-valuenow={progress}
                          >
                            <span style={{ width: `${progress}%` }} />
                          </div>
                          {s.error_message ? (
                            <p className="scan-run-error" title={s.error_message}>
                              {s.error_message}
                            </p>
                          ) : null}
                        </td>
                        <td>
                          <div>{formatDuration(s.started_at || s.created_at, s.completed_at)}</div>
                          <div className={`small ${looksStale ? "scan-stale" : "muted"}`}>
                            {looksStale ? "Heartbeat delayed · " : "Updated "}
                            {timeAgo(heartbeat)}
                          </div>
                          <div className="muted small">{formatWhen(s.created_at)}</div>
                        </td>
                        <td>
                          <div className="table-actions scan-output-actions">
                            {(s.status === "completed" || s.status === "failed") ? (
                              <Link
                                className="btn-ghost btn-small"
                                href={`/discovery?target=${encodeURIComponent(s.target)}`}
                              >
                                View output
                              </Link>
                            ) : null}
                            {isActive(s) ? (
                            <button
                              type="button"
                              className="btn-ghost btn-small"
                              onClick={() => void onCancelScan(s.id)}
                            >
                              Cancel
                            </button>
                          ) : null}
                          </div>
                        </td>
                      </tr>
                    )})}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section>
            <h2 className="section-title">Scheduled &amp; recurring</h2>
            <p className="muted" style={{ marginTop: "-0.35rem" }}>
              Remove a one-time or recurring scan, or fix the target if the
              domain was typed wrong.
            </p>
            {schedules.length === 0 ? (
              <p className="muted">No schedules yet.</p>
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Name / target</th>
                      <th>Cadence</th>
                      <th>Last / next run</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {schedules.map((s) => {
                      const isEditing = editing?.id === s.id;
                      const busy = busyScheduleId === s.id;
                      return (
                        <tr key={s.id}>
                          <td>
                            {isEditing ? (
                              <div className="scan-form" style={{ margin: 0 }}>
                                <label htmlFor={`edit-name-${s.id}`}>Name</label>
                                <input
                                  id={`edit-name-${s.id}`}
                                  value={editing.name}
                                  onChange={(e) =>
                                    setEditing({
                                      ...editing,
                                      name: e.target.value,
                                    })
                                  }
                                />
                                <label htmlFor={`edit-target-${s.id}`}>
                                  Target
                                </label>
                                <input
                                  id={`edit-target-${s.id}`}
                                  value={editing.target}
                                  onChange={(e) =>
                                    setEditing({
                                      ...editing,
                                      target: e.target.value,
                                    })
                                  }
                                />
                              </div>
                            ) : (
                              <>
                                <div>{s.name}</div>
                                <div className="mono muted small">{s.target}</div>
                              </>
                            )}
                          </td>
                          <td>
                            {describeSchedule(s)}
                            {!s.enabled ? (
                              <span className="badge status-cancelled">off</span>
                            ) : null}
                          </td>
                          <td>
                            <div>
                              <span className="muted small">Last: </span>
                              {formatWhen(s.last_run_at)}
                            </div>
                            <div>
                              <span className="muted small">Next: </span>
                              {s.enabled ? formatWhen(s.next_run_at) : "Disabled"}
                            </div>
                          </td>
                          <td>
                            <div className="table-actions">
                              {isEditing ? (
                                <>
                                  <button
                                    type="button"
                                    className="btn-ghost btn-small"
                                    disabled={busy}
                                    onClick={() => setEditing(null)}
                                  >
                                    Cancel
                                  </button>
                                  <button
                                    type="button"
                                    className="btn-small"
                                    disabled={busy}
                                    onClick={() => void saveScheduleEdit()}
                                  >
                                    {busy ? "Saving…" : "Save target"}
                                  </button>
                                </>
                              ) : (
                                <>
                                  <button
                                    type="button"
                                    className="btn-ghost btn-small"
                                    disabled={busy}
                                    onClick={() => {
                                      setError(null);
                                      setEditing({
                                        id: s.id,
                                        name: s.name,
                                        target: s.target,
                                      });
                                    }}
                                  >
                                    Edit target
                                  </button>
                                  <button
                                    type="button"
                                    className="btn-danger btn-small"
                                    disabled={busy}
                                    onClick={() => {
                                      setError(null);
                                      setPendingDelete(s);
                                    }}
                                  >
                                    Remove
                                  </button>
                                </>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      ) : null}
    </main>
  );
}
