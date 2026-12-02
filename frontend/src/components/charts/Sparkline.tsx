"use client";

/** Compact trend line with area fill — scan volume, findings over time, etc. */

type SparklineProps = {
  values: number[];
  width?: number;
  height?: number;
  tone?: string;
  ariaLabel?: string;
};

export function Sparkline({
  values,
  width = 140,
  height = 38,
  tone = "var(--accent-2)",
  ariaLabel = "Trend",
}: SparklineProps) {
  if (values.length < 2) {
    return <svg className="sparkline" viewBox={`0 0 ${width} ${height}`} aria-hidden="true" />;
  }

  const min = Math.min(...values);
  const max = Math.max(...values);
  const span = max - min || 1;
  const stepX = width / (values.length - 1);

  const coords = values.map((value, index) => {
    const x = index * stepX;
    const y = height - 3 - ((value - min) / span) * (height - 6);
    return [x, y] as const;
  });

  const line = coords
    .map(([x, y], index) => `${index === 0 ? "M" : "L"}${x.toFixed(2)},${y.toFixed(2)}`)
    .join(" ");
  const area = `${line} L${width},${height} L0,${height} Z`;
  const last = coords[coords.length - 1];

  return (
    <svg className="sparkline" viewBox={`0 0 ${width} ${height}`} role="img" aria-label={ariaLabel}>
      <path d={area} className="sparkline-area" fill={tone} />
      <path d={line} className="sparkline-line" stroke={tone} />
      <circle cx={last[0]} cy={last[1]} r={2.6} fill={tone} />
    </svg>
  );
}
