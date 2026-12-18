import { useEffect, useRef, useState } from "react";
import { fmtTime, niceTicks } from "../lib/chart";

export type Series = {
  name: string;
  /** CSS color (a token, e.g. "var(--chart-1)"). */
  color: string;
  values: Array<number | null>;
  dashed?: boolean;
};

const H = 180;
const PAD = { top: 12, right: 44, bottom: 24, left: 64 };

/**
 * Time-series line chart in plain SVG (spec admin-console-metrics.md, section
 * 5): one y-axis, 2px lines, a crosshair with a tooltip on hover, a legend and
 * end labels when there are several series, and a table view.
 */
export function LineChart({ title, times, series, format, rangeMin, binary = false, zeroIsData = false }: {
  title: string; times: number[]; series: Series[]; format: (v: number) => string; rangeMin: number;
  /** Byte values: ticks are round numbers of KB, MB... (powers of 1024), not of bytes. */
  binary?: boolean;
  /** A measured zero is valid for rates with a known denominator. */
  zeroIsData?: boolean;
}) {
  const box = useRef<HTMLDivElement>(null);
  const [w, setW] = useState(600);
  const [hover, setHover] = useState<number | null>(null);
  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const ro = new ResizeObserver(([e]) => setW(Math.max(280, Math.floor(e!.contentRect.width))));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const max = Math.max(0, ...series.flatMap((s) => s.values.filter((v): v is number => v !== null)));
  const unit = binary ? 1024 ** Math.max(0, Math.floor(Math.log(Math.max(max, 1)) / Math.log(1024))) : 1;
  const ticks = niceTicks(max / unit).map((t) => t * unit);
  const top = ticks[ticks.length - 1]!;
  const iw = w - PAD.left - PAD.right, ih = H - PAD.top - PAD.bottom;
  const x = (i: number) => PAD.left + (times.length <= 1 ? iw / 2 : (i / (times.length - 1)) * iw);
  const y = (v: number) => PAD.top + ih - (v / top) * ih;
  const path = (vals: Array<number | null>) => {
    let d = "", pen = false;
    vals.forEach((v, i) => {
      if (v === null) { pen = false; return; }
      d += `${pen ? "L" : "M"}${x(i).toFixed(1)},${y(v).toFixed(1)}`;
      pen = true;
    });
    return d;
  };
  const xTicks = times.length ? [0, 0.25, 0.5, 0.75, 1].map((f) => Math.round(f * (times.length - 1))) : [];
  const hasData = series.some((s) => s.values.some((v) => v !== null && (zeroIsData || v > 0)));
  const multi = series.length > 1;

  const onMove = (e: React.PointerEvent<SVGRectElement>) => {
    const r = (e.currentTarget as SVGRectElement).getBoundingClientRect();
    const f = (e.clientX - r.left) / r.width;
    setHover(Math.max(0, Math.min(times.length - 1, Math.round(f * (times.length - 1)))));
  };

  return (
    <figure className="card chart" aria-label={title}>
      <figcaption className="chart-head">
        <strong>{title}</strong>
        {multi && (
          <span className="legend">
            {series.map((s) => (
              <span key={s.name} className="legend-item">
                <svg width="16" height="8" aria-hidden="true"><line x1="0" y1="4" x2="16" y2="4" stroke={s.color} strokeWidth="2" strokeDasharray={s.dashed ? "4 3" : undefined} /></svg>
                {s.name}
              </span>
            ))}
          </span>
        )}
      </figcaption>
      <div ref={box} className="chart-box">
        <svg width={w} height={H} role="img" aria-label={`${title} over time`}>
          {ticks.map((t) => (
            <g key={t}>
              <line x1={PAD.left} x2={PAD.left + iw} y1={y(t)} y2={y(t)} className="grid" />
              <text x={PAD.left - 8} y={y(t)} className="axis" textAnchor="end" dominantBaseline="middle">{format(t)}</text>
            </g>
          ))}
          {xTicks.map((i, k) => (
            <text key={k} x={x(i)} y={H - 6} className="axis" textAnchor={k === 0 ? "start" : k === 4 ? "end" : "middle"}>{fmtTime(times[i]!, rangeMin)}</text>
          ))}
          {series.map((s) => (
            <path key={s.name} d={path(s.values)} fill="none" stroke={s.color} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round"
              strokeDasharray={s.dashed ? "6 4" : undefined} />
          ))}
          {multi && hasData && endLabels(series, x, y, PAD.top + 6, PAD.top + ih).map((l) => (
            <text key={l.name} x={l.x + 6} y={l.y} className="end-label" dominantBaseline="middle">{l.name}</text>
          ))}
          {hover !== null && (
            <g>
              <line x1={x(hover)} x2={x(hover)} y1={PAD.top} y2={PAD.top + ih} className="crosshair" />
              {series.map((s) => s.values[hover] === null ? null : (
                <circle key={s.name} cx={x(hover)} cy={y(s.values[hover]!)} r="4" fill={s.color} className="dot" />
              ))}
            </g>
          )}
          <rect x={PAD.left} y={PAD.top} width={iw} height={ih} fill="transparent" onPointerMove={onMove} onPointerLeave={() => setHover(null)} />
        </svg>
        {hover !== null && (
          <div className="tooltip" role="status" style={{ left: Math.min(x(hover) + 12, w - 170) }}>
            <div className="muted small">{fmtTime(times[hover]!, rangeMin > 1440 ? 9999 : 1441)}</div>
            {series.map((s) => (
              <div key={s.name} className="row small">
                <svg width="10" height="10" aria-hidden="true"><rect width="10" height="10" rx="2" fill={s.color} /></svg>
                <span>{s.name}</span><strong>{s.values[hover] === null ? "no data" : format(s.values[hover]!)}</strong>
              </div>
            ))}
          </div>
        )}
        {!hasData && <p className="chart-empty muted small">No traffic in this range.</p>}
      </div>
      <details className="small">
        <summary>Table</summary>
        <table>
          <thead><tr><th>Time</th>{series.map((s) => <th key={s.name}>{s.name}</th>)}</tr></thead>
          <tbody>{times.map((t, i) => series.some((s) => s.values[i] !== null && s.values[i] !== 0) ? (
            <tr key={t}><td>{fmtTime(t, 9999)}</td>{series.map((s) => <td key={s.name} className="mono">{s.values[i] === null ? "" : format(s.values[i]!)}</td>)}</tr>
          ) : null)}</tbody>
        </table>
      </details>
    </figure>
  );
}

/** Labels at the last point of each line, pushed apart so they never overlap (at least 12 px) and stay inside [minY, maxY]. */
function endLabels(series: Series[], x: (i: number) => number, y: (v: number) => number, minY: number, maxY: number) {
  const out: Array<{ name: string; x: number; y: number }> = [];
  for (const s of series) {
    const i = s.values.map((v, j) => (v === null ? -1 : j)).filter((j) => j >= 0).pop();
    if (i !== undefined) out.push({ name: s.name, x: x(i), y: y(s.values[i]!) });
  }
  out.sort((a, b) => a.y - b.y);
  for (let k = 1; k < out.length; k++) if (out[k]!.y - out[k - 1]!.y < 12) out[k]!.y = out[k - 1]!.y + 12;
  // too low: pull the last one inside and push the others up
  if (out.length && out[out.length - 1]!.y > maxY) {
    out[out.length - 1]!.y = maxY;
    for (let k = out.length - 2; k >= 0; k--) if (out[k + 1]!.y - out[k]!.y < 12) out[k]!.y = out[k + 1]!.y - 12;
  }
  for (const l of out) l.y = Math.max(minY, l.y);
  return out;
}
