"use client";

import { useState } from "react";

/**
 * Exploitability vs impact scatter — the canonical exposure-management view.
 *
 * x: EPSS percentile (how likely this is to be exploited in the wild)
 * y: deterministic risk score 0-100 from the P11 risk engine
 * shape/colour: risk priority band
 * ring: CISA KEV known-exploited
 *
 * Every field comes from data the vulnerability service already attaches to
 * a Finding (threat_intelligence.epss, threat_intelligence.cisa_kev, risk).
 */

export type ScatterPoint = {
  id: string;
  /** 0-1 */
  x: number;
  /** 0-100 */
  y: number;
  tier: "critical" | "high" | "medium" | "low" | "informational";
  kev?: boolean;
  label: string;
  sublabel?: string;
};

type ExposureScatterProps = {
  points: ScatterPoint[];
  height?: number;
};

const TIER_ORDER: ScatterPoint["tier"][] = [
  "critical",
  "high",
  "medium",
  "low",
  "informational",
];

const TIER_LABEL: Record<ScatterPoint["tier"], string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  informational: "Info",
};

function Glyph({ tier, x, y }: { tier: ScatterPoint["tier"]; x: number; y: number }) {
  const cls = `scatter-glyph tier-${tier}`;
  if (tier === "critical") {
    return <path className={cls} d={`M${x},${y - 5.4} L${x + 4.8},${y + 3.6} L${x - 4.8},${y + 3.6} Z`} />;
  }
  if (tier === "medium") {
    return <path className={cls} d={`M${x},${y - 5} L${x + 5},${y} L${x},${y + 5} L${x - 5},${y} Z`} />;
  }
  if (tier === "informational") {
    return <circle className={cls} cx={x} cy={y} r={2.4} />;
  }
  return <circle className={cls} cx={x} cy={y} r={tier === "high" ? 4.4 : 3.4} />;
}

export function ExposureScatter({ points, height = 240 }: ExposureScatterProps) {
  const [hovered, setHovered] = useState<ScatterPoint | null>(null);

  const width = 460;
  const padLeft = 38;
  const padRight = 14;
  const padTop = 12;
  const padBottom = 30;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;

  const sx = (v: number) => padLeft + Math.max(0, Math.min(1, v)) * plotW;
  const sy = (v: number) => padTop + (1 - Math.max(0, Math.min(100, v)) / 100) * plotH;

  const yTicks = [0, 25, 50, 75, 100];
  const xTicks = [0, 0.25, 0.5, 0.75, 1];

  return (
    <div className="scatter-wrap">
      <svg
        className="scatter"
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label="Exploitability versus risk score for current findings"
      >
        {yTicks.map((tick) => (
          <g key={`y-${tick}`}>
            <line x1={padLeft} y1={sy(tick)} x2={width - padRight} y2={sy(tick)} className="axis-grid" />
            <text x={padLeft - 8} y={sy(tick) + 3.5} textAnchor="end" className="axis-tick">
              {tick}
            </text>
          </g>
        ))}

        {xTicks.map((tick) => (
          <text key={`x-${tick}`} x={sx(tick)} y={height - 10} textAnchor="middle" className="axis-tick">
            {Math.round(tick * 100)}%
          </text>
        ))}

        <line x1={padLeft} y1={padTop} x2={padLeft} y2={height - padBottom} className="axis-line" />
        <line
          x1={padLeft}
          y1={height - padBottom}
          x2={width - padRight}
          y2={height - padBottom}
          className="axis-line"
        />

        {/* Upper-right quadrant: likely exploited AND high risk — act here first. */}
        <rect
          x={sx(0.7)}
          y={sy(100)}
          width={sx(1) - sx(0.7)}
          height={sy(70) - sy(100)}
          className="scatter-hotzone"
        />

        {points.map((point) => {
          const px = sx(point.x);
          const py = sy(point.y);
          return (
            <g
              key={point.id}
              onMouseEnter={() => setHovered(point)}
              onMouseLeave={() => setHovered((current) => (current?.id === point.id ? null : current))}
              className="scatter-point"
            >
              {point.kev ? <circle cx={px} cy={py} r={8} className="scatter-kev-ring" /> : null}
              <Glyph tier={point.tier} x={px} y={py} />
              <circle cx={px} cy={py} r={10} fill="transparent" />
            </g>
          );
        })}
      </svg>

      <div className="scatter-legend">
        {TIER_ORDER.map((tier) => (
          <span key={tier} className="scatter-legend-item">
            <svg viewBox="0 0 14 14" className="scatter-legend-glyph" aria-hidden="true">
              <Glyph tier={tier} x={7} y={7} />
            </svg>
            {TIER_LABEL[tier]}
          </span>
        ))}
        <span className="scatter-legend-item">
          <svg viewBox="0 0 14 14" className="scatter-legend-glyph" aria-hidden="true">
            <circle cx={7} cy={7} r={5.5} className="scatter-kev-ring" />
          </svg>
          Known exploited
        </span>
      </div>

      {hovered ? (
        <div className="scatter-tooltip" role="status">
          <strong>{hovered.label}</strong>
          {hovered.sublabel ? <span className="muted small">{hovered.sublabel}</span> : null}
          <span className="small">
            risk {Math.round(hovered.y)} · EPSS {Math.round(hovered.x * 100)}th pct
            {hovered.kev ? " · KEV" : ""}
          </span>
        </div>
      ) : null}
    </div>
  );
}
