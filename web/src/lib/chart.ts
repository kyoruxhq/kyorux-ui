/**
 * Helpers for the dashboard's time-series charts: a full time axis (buckets
 * without traffic are zero, not missing), nice axis ticks and value formats.
 */

/** Every bucket start between from and to (ms), aligned to the step (minutes). */
export function timeAxis(from: number, to: number, stepMin: number): number[] {
  const step = stepMin * 60_000;
  const out: number[] = [];
  for (let t = Math.ceil(from / step) * step; t <= to; t += step) out.push(t);
  return out;
}

/**
 * Values on the axis. `missing` is what a bucket without a row gets: 0 for
 * counts (no traffic), null for latencies (nothing to measure: a gap).
 */
export function align<T extends { t: number }>(axis: number[], rows: T[], value: (r: T) => number | null, missing: 0 | null): Array<number | null> {
  const by = new Map(rows.map((r) => [r.t, r]));
  return axis.map((t) => { const r = by.get(t); return r ? value(r) : missing; });
}

/** Up to `count` round tick values from 0 to at least max. */
export function niceTicks(max: number, count = 4): number[] {
  if (!(max > 0)) return [0, 1];
  const raw = max / count;
  const mag = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * mag).find((s) => s >= raw)!;
  const ticks: number[] = [];
  for (let v = 0; v < max + step * 0.999; v += step) ticks.push(Number(v.toPrecision(12)));
  return ticks;
}

export const fmtCount = (v: number) =>
  v >= 1e9 ? `${trim(v / 1e9)}G` : v >= 1e6 ? `${trim(v / 1e6)}M` : v >= 1e3 ? `${trim(v / 1e3)}k` : trim(v);
export const fmtRate = (v: number) => `${fmtCount(v)}/s`;
export const fmtPct = (v: number) => `${v >= 10 || v === 0 ? Math.round(v) : trim(v)}%`;
export const fmtMs = (v: number) => (v >= 1000 ? `${trim(v / 1000)} s` : `${Math.round(v)} ms`);
export function fmtBytes(v: number): string {
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${trim(v)} ${u[i]}`;
}
function trim(v: number): string {
  return v >= 100 ? String(Math.round(v)) : v >= 10 ? v.toFixed(1).replace(/\.0$/, "") : v.toFixed(2).replace(/\.?0+$/, "");
}

/** Axis label: time of day for ranges up to a day, day and hour beyond. */
export function fmtTime(t: number, rangeMin: number): string {
  const d = new Date(t);
  const hm = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  return rangeMin > 1440 ? `${d.toLocaleDateString([], { month: "short", day: "numeric" })} ${hm}` : hm;
}

/** Share of a in total, in percent; null without traffic. */
export const pct = (a: number, total: number) => (total > 0 ? (100 * a) / total : null);
