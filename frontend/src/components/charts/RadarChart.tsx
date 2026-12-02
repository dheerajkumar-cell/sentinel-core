"use client";

/**
 * Coverage-posture radar. Zero dependencies — plain inline SVG.
 *
 * Fed by VulnCoverage (network / web / tls / api / authenticated), the five
 * axes Vulnerability Intelligence already computes per scan. Values are
 * 0-100 so a caller can map coverage status strings to a score however it
 * likes without this component knowing about scan semantics.
 */

export type RadarAxis = {
  label: string;
  /** 0-100 */
  value: number;
  /** Optional short caption rendered under the axis label. */
  caption?: string;
};

type RadarChartProps = {
  axes: RadarAxis[];
  size?: number;
  rings?: number;
  /** CSS colour (token or literal) used for the plotted polygon. */
  tone?: string;
};

const clamp01 = (n: number) => Math.max(0, Math.min(100, Number.isFinite(n) ? n : 0)) / 100;

export function RadarChart({
  axes,
  size = 280,
  rings = 4,
  tone = "var(--accent-2)",
}: RadarChartProps) {
  if (axes.length < 3) return null;

  const cx = size / 2;
  const cy = size / 2;
  const radius = size / 2 - 46;
  const count = axes.length;
  // Axis labels sit outside the plot, so the viewBox is widened
  // horizontally — otherwise the left/right captions clip at the card edge.
  const hPad = 52;

  const angleFor = (index: number) => -Math.PI / 2 + (index * 2 * Math.PI) / count;

  const pointAt = (index: number, ratio: number): [number, number] => {
    const angle = angleFor(index);
    return [cx + Math.cos(angle) * radius * ratio, cy + Math.sin(angle) * radius * ratio];
  };

  const polygon = (ratio: number) =>
    axes
      .map((_, index) => {
        const [x, y] = pointAt(index, ratio);
        return `${index === 0 ? "M" : "L"}${x.toFixed(2)},${y.toFixed(2)}`;
      })
      .join(" ") + " Z";

  const valuePath =
    axes
      .map((axis, index) => {
        const [x, y] = pointAt(index, clamp01(axis.value));
        return `${index === 0 ? "M" : "L"}${x.toFixed(2)},${y.toFixed(2)}`;
      })
      .join(" ") + " Z";

  const gradientId = "radar-fill";

  return (
    <svg
      className="radar"
      viewBox={`${-hPad} 0 ${size + hPad * 2} ${size}`}
      role="img"
      aria-label={`Coverage posture across ${axes.map((a) => a.label).join(", ")}`}
    >
      <defs>
        <radialGradient id={gradientId} cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor={tone} stopOpacity="0.42" />
          <stop offset="100%" stopColor={tone} stopOpacity="0.12" />
        </radialGradient>
      </defs>

      {Array.from({ length: rings }, (_, ring) => {
        const ratio = (ring + 1) / rings;
        return (
          <path
            key={`ring-${ring}`}
            d={polygon(ratio)}
            className="radar-ring"
            style={{ opacity: 0.22 + ring * 0.06 }}
          />
        );
      })}

      {axes.map((axis, index) => {
        const [x, y] = pointAt(index, 1);
        return <line key={`spoke-${axis.label}`} x1={cx} y1={cy} x2={x} y2={y} className="radar-spoke" />;
      })}

      <path d={valuePath} className="radar-area" fill={`url(#${gradientId})`} stroke={tone} />

      {axes.map((axis, index) => {
        const [x, y] = pointAt(index, clamp01(axis.value));
        return <circle key={`dot-${axis.label}`} cx={x} cy={y} r={3.5} className="radar-dot" fill={tone} />;
      })}

      {axes.map((axis, index) => {
        const angle = angleFor(index);
        const cos = Math.cos(angle);
        const sin = Math.sin(angle);
        const [x, rawY] = pointAt(index, 1.14);
        // Push labels a little further along the axis direction so a
        // near-vertical axis does not sit on top of its own vertex, and
        // lift the caption above the label when the axis points upward.
        const y = rawY + sin * 9;
        const anchor = cos > 0.3 ? "start" : cos < -0.3 ? "end" : "middle";
        const captionOffset = sin < -0.6 ? -12 : 12;
        return (
          <g key={`label-${axis.label}`}>
            <text x={x} y={y} textAnchor={anchor} className="radar-label">
              {axis.label}
            </text>
            {axis.caption ? (
              <text
                x={x}
                y={y + captionOffset}
                textAnchor={anchor}
                className="radar-caption"
              >
                {axis.caption}
              </text>
            ) : null}
          </g>
        );
      })}
    </svg>
  );
}
