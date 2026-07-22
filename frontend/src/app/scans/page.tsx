"use client";

import { FormEvent, useCallback, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { AppHeader } from "@/components/AppHeader";
import {
  createScan,
  createSchedule,
  deleteSchedule,
  getStoredToken,
  listScans,
  listSchedules,
  type IntervalUnit,
  type Scan,
  type Schedule,
} from "@/lib/api";

type Mode = "run" | "once" | "recurring";

function formatWhen(value?: string | null): string {
  if (!value) return "—";
  try {
    return new Date(value).toLocaleString();
  } catch {
    return value;
  }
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

  const refresh = useCallback(async () => {
    const t = getStoredToken();
    if (!t) {
      router.replace("/");
      return;
    }
    const [scanItems, scheduleItems] = await Promise.all([
      listScans(t),
      listSchedules(t),
    ]);
    setScans(scanItems);
    setSchedules(scheduleItems);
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

  async function onDeleteSchedule(id: string) {
    const t = getStoredToken();
    if (!t) return;
    setError(null);
    try {
      await deleteSchedule(t, id);
      setSuccess("Schedule removed.");
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Delete failed");
    }
  }

  return (
    <main className="shell">
      <AppHeader />

      <h1 style={{ marginTop: 0, fontFamily: "var(--font-display)" }}>Scans</h1>
      <p className="muted" style={{ marginTop: "-0.5rem", marginBottom: "1.5rem" }}>
        Run a scan now, schedule one for later, or set a recurring interval.
      </p>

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

      {loading ? <p className="loading">Loading…</p> : null}

      {!loading ? (
        <div className="row-2 panels">
          <section>
            <h2 className="section-title">Recent scans</h2>
            {scans.length === 0 ? (
              <p className="muted">No scans yet.</p>
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Target</th>
                      <th>Status</th>
                      <th>Created</th>
                    </tr>
                  </thead>
                  <tbody>
                    {scans.map((s) => (
                      <tr key={s.id}>
                        <td>{s.name}</td>
                        <td className="mono">{s.target}</td>
                        <td>
                          <span className={`badge status-${s.status}`}>
                            {s.status}
                          </span>
                        </td>
                        <td>{formatWhen(s.created_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section>
            <h2 className="section-title">Schedules</h2>
            {schedules.length === 0 ? (
              <p className="muted">No schedules yet.</p>
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Cadence</th>
                      <th>Next run</th>
                      <th></th>
                    </tr>
                  </thead>
                  <tbody>
                    {schedules.map((s) => (
                      <tr key={s.id}>
                        <td>
                          <div>{s.name}</div>
                          <div className="mono muted small">{s.target}</div>
                        </td>
                        <td>
                          {describeSchedule(s)}
                          {!s.enabled ? (
                            <span className="badge status-cancelled">off</span>
                          ) : null}
                        </td>
                        <td>{formatWhen(s.next_run_at)}</td>
                        <td>
                          <button
                            type="button"
                            className="btn-ghost btn-small"
                            onClick={() => onDeleteSchedule(s.id)}
                          >
                            Delete
                          </button>
                        </td>
                      </tr>
                    ))}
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
