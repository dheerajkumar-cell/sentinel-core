"use client";

/** Horizontal meter rows — severity mix, top assets by risk, anything ranked. */

export type BarRow = {
  label: string;
  value: number;
  /** Optional right-hand annotation, e.g. "12 assets". */
  note?: string;
  /** Severity/priority token driving the fill colour. */
  tone?: "critical" | "high" | "medium" | "low" | "info" | "accent";
};

type SeverityBarsProps = {
  rows: BarRow[];
  /** Overrides the auto-computed scale maximum. */
  max?: number;
  emptyLabel?: string;
};

export function SeverityBars({ rows, max, emptyLabel = "No data yet" }: SeverityBarsProps) {
  if (rows.length === 0) {
    return <p className="muted small">{emptyLabel}</p>;
  }

  const ceiling = Math.max(1, max ?? Math.max(...rows.map((row) => row.value)));

  return (
    <ul className="bar-rows">
      {rows.map((row) => {
        const pct = Math.max(0, Math.min(100, (row.value / ceiling) * 100));
        return (
          <li key={row.label} className="bar-row">
            <span className="bar-row-label">{row.label}</span>
            <span className="bar-row-value">{row.value.toLocaleString()}</span>
            <span className="bar-track">
              <span
                className={`bar-fill tone-${row.tone ?? "accent"}`}
                style={{ width: `${pct}%` }}
              />
            </span>
            {row.note ? <span className="bar-row-note muted small">{row.note}</span> : null}
          </li>
        );
      })}
    </ul>
  );
}
