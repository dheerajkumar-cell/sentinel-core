"use client";

/** 270-degree arc gauge for the 0-100 deterministic risk score. */

type RiskDialProps = {
  /** 0-100 */
  score: number;
  label: string;
  size?: number;
  tone?: string;
};

const SWEEP_START = 135;
const SWEEP_TOTAL = 270;

function polar(cx: number, cy: number, radius: number, degrees: number) {
  const radians = (degrees * Math.PI) / 180;
  return { x: cx + radius * Math.cos(radians), y: cy + radius * Math.sin(radians) };
}

function arcPath(cx: number, cy: number, radius: number, startDeg: number, endDeg: number) {
  const start = polar(cx, cy, radius, startDeg);
  const end = polar(cx, cy, radius, endDeg);
  const largeArc = endDeg - startDeg <= 180 ? 0 : 1;
  return `M${start.x.toFixed(2)},${start.y.toFixed(2)} A${radius},${radius} 0 ${largeArc} 1 ${end.x.toFixed(
    2
  )},${end.y.toFixed(2)}`;
}

export function RiskDial({ score, label, size = 150, tone = "var(--danger)" }: RiskDialProps) {
  const safe = Math.max(0, Math.min(100, Number.isFinite(score) ? score : 0));
  const cx = size / 2;
  const cy = size / 2;
  const radius = size / 2 - 12;
  const endDeg = SWEEP_START + (safe / 100) * SWEEP_TOTAL;

  return (
    <svg
      className="risk-dial"
      viewBox={`0 0 ${size} ${size}`}
      role="img"
      aria-label={`${label}: ${Math.round(safe)} out of 100`}
    >
      <path
        d={arcPath(cx, cy, radius, SWEEP_START, SWEEP_START + SWEEP_TOTAL)}
        className="risk-dial-track"
      />
      {safe > 0 ? (
        <path d={arcPath(cx, cy, radius, SWEEP_START, endDeg)} className="risk-dial-value" stroke={tone} />
      ) : null}
      <text x={cx} y={cy + 2} textAnchor="middle" className="risk-dial-score">
        {Math.round(safe)}
      </text>
      <text x={cx} y={cy + 22} textAnchor="middle" className="risk-dial-label">
        {label}
      </text>
    </svg>
  );
}
