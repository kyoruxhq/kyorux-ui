import type { Sample } from "./prom.js";

/**
 * Traffic metrics (spec admin-console-metrics.md): turn two scrapes of the
 * same gateway node into per-minute increments, and histogram buckets into
 * percentiles. Pure functions; the collector does the I/O.
 */

/** Latency bucket bounds in ms: the union of the plugin's gateway and upstream buckets, then +Inf. */
export const BOUNDS: readonly number[] = [
  1, 2, 5, 7, 10, 15, 20, 25, 30, 50, 75, 80, 100, 200, 250, 400, 500, 700, 750,
  1000, 2000, 3000, 5000, 6000, 10000, 30000, 60000, Infinity,
];

const LATENCY: Record<string, string> = {
  kong_request_latency_ms: "request",
  kong_upstream_latency_ms: "upstream",
  kong_kong_latency_ms: "kong",
};
const SEP = "\u001f";

/** Metric names the collector keeps from a scrape. */
export const TRAFFIC_METRIC = (name: string) =>
  name === "kong_http_requests_total" || name === "kong_bandwidth_bytes" || name === "kong_node_info" ||
  Object.keys(LATENCY).some((m) => name === `${m}_bucket` || name === `${m}_sum`);

export type Snapshot = { nodeId: string | null; counters: Record<string, number>; series: number };

/** The counters of one scrape, keyed by what they count. */
export function snapshot(samples: Sample[]): Snapshot {
  const counters: Record<string, number> = {};
  let nodeId: string | null = null;
  let series = 0;
  for (const s of samples) {
    const l = s.labels;
    const svc = l.service ?? "", route = l.route ?? "", consumer = l.consumer ?? "";
    if (s.name === "kong_node_info") { nodeId = l.node_id ?? null; continue; }
    let key: string | null = null;
    if (s.name === "kong_http_requests_total") key = ["req", svc, route, consumer, l.code ?? ""].join(SEP);
    else if (s.name === "kong_bandwidth_bytes") key = ["bw", svc, route, consumer, l.direction ?? ""].join(SEP);
    else if (s.name.endsWith("_bucket") && LATENCY[s.name.slice(0, -7)]) key = ["lat", LATENCY[s.name.slice(0, -7)], svc, route, l.le ?? ""].join(SEP);
    else if (s.name.endsWith("_sum") && LATENCY[s.name.slice(0, -4)]) key = ["sum", LATENCY[s.name.slice(0, -4)], svc, route].join(SEP);
    if (key === null || !Number.isFinite(s.value)) continue;
    counters[key] = (counters[key] ?? 0) + s.value;
    series++;
  }
  return { nodeId, counters, series };
}

/**
 * What happened between two scrapes of the same node. A counter that went
 * down means the node restarted: then the whole scrape counts as new.
 * Without a previous scrape there is nothing to compare (baseline).
 */
export function deltas(prev: Record<string, number> | null, cur: Record<string, number>): Record<string, number> {
  if (!prev) return {};
  const restarted = Object.entries(cur).some(([k, v]) => prev[k] !== undefined && v < prev[k]!);
  const out: Record<string, number> = {};
  for (const [k, v] of Object.entries(cur)) {
    const d = restarted ? v : v - (prev[k] ?? 0);
    if (d > 0) out[k] = d;
  }
  return out;
}

export type Aggregate = {
  requests: Array<{ service: string; route: string; consumer: string; cls: number; n: number }>;
  bandwidth: Array<{ service: string; route: string; consumer: string; ingress: number; egress: number }>;
  latency: Array<{ kind: string; service: string; route: string; counts: number[]; count: number; sum: number }>;
};

/** Increments grouped the way they are stored (status class, latency buckets on BOUNDS). */
export function aggregate(d: Record<string, number>): Aggregate {
  const req = new Map<string, Aggregate["requests"][number]>();
  const bw = new Map<string, Aggregate["bandwidth"][number]>();
  const cum = new Map<string, { kind: string; service: string; route: string; buckets: Array<[number, number]>; sum: number }>();
  for (const [key, n] of Object.entries(d)) {
    const [type, ...p] = key.split(SEP);
    if (type === "req") {
      const [service, route, consumer, code] = p as [string, string, string, string];
      const cls = Math.floor(Number(code) / 100);
      if (!(cls >= 1 && cls <= 5)) continue;
      const k = [service, route, consumer, cls].join(SEP);
      const row = req.get(k) ?? { service, route, consumer, cls, n: 0 };
      row.n += n;
      req.set(k, row);
    } else if (type === "bw") {
      const [service, route, consumer, dir] = p as [string, string, string, string];
      const k = [service, route, consumer].join(SEP);
      const row = bw.get(k) ?? { service, route, consumer, ingress: 0, egress: 0 };
      if (dir === "ingress") row.ingress += n; else if (dir === "egress") row.egress += n;
      bw.set(k, row);
    } else if (type === "lat" || type === "sum") {
      const [kind, service, route, le] = p as [string, string, string, string?];
      const k = [kind, service, route].join(SEP);
      const row = cum.get(k) ?? { kind, service, route, buckets: [], sum: 0 };
      if (type === "sum") row.sum += n;
      else row.buckets.push([le === "+Inf" ? Infinity : Number(le), n]);
      cum.set(k, row);
    }
  }
  const latency: Aggregate["latency"] = [];
  for (const r of cum.values()) {
    // cumulative counts per bound -> count per bucket, placed on BOUNDS
    const counts = new Array<number>(BOUNDS.length).fill(0);
    let before = 0;
    for (const [le, c] of r.buckets.sort((a, b) => a[0] - b[0])) {
      const i = BOUNDS.findIndex((b) => b >= le);
      const inBucket = Math.max(0, c - before);
      before = Math.max(before, c);
      counts[i < 0 ? BOUNDS.length - 1 : i]! += inBucket;
    }
    const count = counts.reduce((a, b) => a + b, 0);
    if (count > 0) latency.push({ kind: r.kind, service: r.service, route: r.route, counts, count, sum: r.sum });
  }
  return { requests: [...req.values()], bandwidth: [...bw.values()], latency };
}

/** Estimated percentile (0..1) from bucket counts on BOUNDS: linear inside the bucket. */
export function percentile(counts: readonly number[], q: number): number | null {
  const total = counts.reduce((a, b) => a + b, 0);
  if (total === 0) return null;
  const rank = q * total;
  let seen = 0;
  for (let i = 0; i < counts.length; i++) {
    const c = counts[i]!;
    if (seen + c >= rank && c > 0) {
      const lo = i === 0 ? 0 : BOUNDS[i - 1]!;
      const hi = BOUNDS[i]!;
      if (!Number.isFinite(hi)) return lo; // beyond the last bound: report the bound
      return lo + ((rank - seen) / c) * (hi - lo);
    }
    seen += c;
  }
  return BOUNDS[BOUNDS.length - 2]!;
}
