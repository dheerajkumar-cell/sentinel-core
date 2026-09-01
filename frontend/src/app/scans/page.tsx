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
  updateSchedule,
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
  const [pendingDelete, setPendingDelete] = useState<Schedule | null>(null);
  const [busyScheduleId, setBusyScheduleId] = useState<string | null>(null);
  const [editing, setEditing] = useState<{
    id: string;
    name: string;
    target: string;
  } | null>(null);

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
    setScans(scanItems ?? []);
    setSchedules(scheduleItems ?? []);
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
                      <th>Next run</th>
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
                          <td>{formatWhen(s.next_run_at)}</td>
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
