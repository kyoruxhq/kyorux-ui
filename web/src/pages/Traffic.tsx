import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type Connection } from "../lib/api";
import { align, fmtBytes, fmtCount, fmtMs, fmtPct, fmtRate, pct, timeAxis } from "../lib/chart";
import { metricsStatusKey, useMetricsStatus, useSetMetricsCollection, type MetricsStatus } from "../lib/metrics";
import { LineChart } from "../components/LineChart";
import { confirmLive } from "./Entities";

type Range = "1h" | "6h" | "24h" | "7d";
const RANGES: Record<Range, number> = { "1h": 60, "6h": 360, "24h": 1440, "7d": 10080 };
const FLAGS = { status_code_metrics: true, latency_metrics: true, bandwidth_metrics: true, upstream_health_metrics: true };

type Point = { t: number; p50: number | null; p95: number | null; p99: number | null };
type Metrics = {
  step: number; from: number; to: number;
  requests: Array<{ t: number; c1: number; c2: number; c3: number; c4: number; c5: number }>;
  bandwidth: Array<{ t: number; ingress: number; egress: number }>;
  latency: Partial<Record<"request" | "upstream" | "kong", Point[]>>;
  totals: { requests: number; c4: number; c5: number; p95: number | null; ingress: number; egress: number };
};
type Top = {
  routes: Array<{ service: string; route: string; requests: number; c4: number; c5: number; p95: number | null }>;
  consumers: Array<{ consumer: string; requests: number; c5: number }>;
};

const KIND_LABEL = { request: "Total", upstream: "Upstream", kong: "Gateway" } as const;
const all = (r: Metrics["requests"][number]) => r.c1 + r.c2 + r.c3 + r.c4 + r.c5;

/** Traffic metrics on the dashboard (spec admin-console-metrics.md). */
export function TrafficPanel({ conn, canWrite, isAdmin }: { conn: Connection; canWrite: boolean; isAdmin: boolean }) {
  const [range, setRange] = useState<Range>("1h");
  const [route, setRoute] = useState("");
  const [kind, setKind] = useState<keyof typeof KIND_LABEL>("request");
  const base = `/api/connections/${conn.id}/metrics`;
  const qs = `range=${range}${route ? `&route=${encodeURIComponent(route)}` : ""}`;
  const status = useMetricsStatus(conn.id, 30_000);
  const data = useQuery({ queryKey: ["metrics", conn.id, qs], queryFn: () => api<Metrics>(`${base}?${qs}`), refetchInterval: 30_000 });
  const top = useQuery({ queryKey: ["metrics-top", conn.id, range], queryFn: () => api<Top>(`${base}/top?range=${range}`), refetchInterval: 60_000 });

  const s = status.data;
  const ready = s?.plugin && s.plugin.enabled && s.plugin.missing.length === 0;
  const m = data.data;
  const axis = m ? timeAxis(m.from, m.to, m.step) : [];
  const perSec = (n: number) => n / ((m?.step ?? 1) * 60);
  const lat = m?.latency[kind] ?? [];

  return (
    <section className="traffic" aria-label="Traffic">
      <div className="page-head">
        <h2>Traffic</h2>
        <div className="row" role="group" aria-label="Time range">
          {(Object.keys(RANGES) as Range[]).map((r) => (
            <button key={r} className={range === r ? "btn-secondary" : "btn-ghost"} aria-pressed={range === r} onClick={() => setRange(r)}>{r}</button>
          ))}
          <label htmlFor="traffic-route" className="sr-only">Route</label>
          <select id="traffic-route" value={route} onChange={(e) => setRoute(e.target.value)}>
            <option value="">All routes</option>
            {(top.data?.routes ?? []).map((r) => <option key={`${r.service}/${r.route}`} value={r.route}>{r.route} ({r.service})</option>)}
          </select>
        </div>
      </div>

      {s && <CollectionState conn={conn} status={s} canWrite={canWrite} isAdmin={isAdmin} />}

      {m && (ready || m.totals.requests > 0) && (
        <>
          <div className="grid">
            <Tile label="Requests" value={fmtCount(m.totals.requests)} sub={`${fmtRate(m.totals.requests / (RANGES[range] * 60))} average`} />
            <Tile label="5xx errors" value={m.totals.requests ? fmtPct(pct(m.totals.c5, m.totals.requests)!) : "n/a"} sub={`${fmtCount(m.totals.c5)} requests`} />
            <Tile label="4xx responses" value={m.totals.requests ? fmtPct(pct(m.totals.c4, m.totals.requests)!) : "n/a"} sub={`${fmtCount(m.totals.c4)} requests`} />
            <Tile label="Latency p95 (total)" value={m.totals.p95 === null ? "n/a" : fmtMs(m.totals.p95)} sub="estimated from buckets" />
            <Tile label="Bandwidth" value={fmtBytes(m.totals.egress)} sub={`out, ${fmtBytes(m.totals.ingress)} in`} />
          </div>
          <div className="charts">
            <LineChart title="Requests per second" rangeMin={RANGES[range]} times={axis} format={fmtRate}
              series={[{ name: "Requests", color: "var(--chart-1)", values: align(axis, m.requests, (r) => perSec(all(r)), 0) }]} />
            <LineChart title="5xx errors (% of requests)" rangeMin={RANGES[range]} times={axis} format={fmtPct} zeroIsData
              series={[{ name: "5xx", color: "var(--http-5xx)", values: align(axis, m.requests, (r) => pct(r.c5, all(r)), null) }]} />
            <LineChart title="4xx responses (% of requests)" rangeMin={RANGES[range]} times={axis} format={fmtPct} zeroIsData
              series={[{ name: "4xx", color: "var(--http-4xx)", values: align(axis, m.requests, (r) => pct(r.c4, all(r)), null) }]} />
            <div>
              <LineChart title={`Latency: ${KIND_LABEL[kind].toLowerCase()} time`} rangeMin={RANGES[range]} times={axis} format={fmtMs}
                series={[
                  { name: "p50", color: "var(--chart-1)", values: align(axis, lat, (p) => p.p50, null) },
                  { name: "p95", color: "var(--chart-2)", values: align(axis, lat, (p) => p.p95, null), dashed: true },
                  { name: "p99", color: "var(--chart-3)", values: align(axis, lat, (p) => p.p99, null) },
                ]} />
              <div className="row small" role="group" aria-label="Latency part">
                {(Object.keys(KIND_LABEL) as Array<keyof typeof KIND_LABEL>).map((k) => (
                  <button key={k} className={kind === k ? "btn-secondary" : "btn-ghost"} aria-pressed={kind === k} onClick={() => setKind(k)}>{KIND_LABEL[k]}</button>
                ))}
              </div>
            </div>
            <LineChart title="Bandwidth per second" rangeMin={RANGES[range]} times={axis} format={fmtBytes} binary
              series={[
                { name: "Out", color: "var(--chart-1)", values: align(axis, m.bandwidth, (b) => perSec(b.egress), 0) },
                { name: "In", color: "var(--chart-2)", values: align(axis, m.bandwidth, (b) => perSec(b.ingress), 0), dashed: true },
              ]} />
          </div>
          {top.data && <TopTables top={top.data} />}
          <p className="muted small">Percentiles are estimated from the gateway's latency buckets. Charts refresh every 30 s.</p>
        </>
      )}
      {data.isError && <p className="error" role="alert">{data.error.message}</p>}
    </section>
  );
}

function Tile({ label, value, sub }: { label: string; value: string; sub: string }) {
  return <div className="card stat"><span className="muted small">{label}</span><span className="stat-value">{value}</span><span className="muted small">{sub}</span></div>;
}

type Sort = "requests" | "errors" | "p95";
function TopTables({ top }: { top: Top }) {
  const [sort, setSort] = useState<Sort>("requests");
  const rate = (r: Top["routes"][number]) => (r.requests ? r.c5 / r.requests : 0);
  const rows = [...top.routes].sort((a, b) => sort === "requests" ? b.requests - a.requests
    : sort === "errors" ? rate(b) - rate(a) : (b.p95 ?? -1) - (a.p95 ?? -1)).slice(0, 10);
  return (
    <div className="charts">
      <div className="card">
        <div className="page-head">
          <h3>Top routes</h3>
          <div className="row small" role="group" aria-label="Sort routes by">
            {(["requests", "errors", "p95"] as Sort[]).map((k) => (
              <button key={k} className={sort === k ? "btn-secondary" : "btn-ghost"} aria-pressed={sort === k} onClick={() => setSort(k)}>
                {k === "requests" ? "Most requests" : k === "errors" ? "Most 5xx" : "Slowest p95"}
              </button>
            ))}
          </div>
        </div>
        <table aria-label="Top routes">
          <thead><tr><th>Route</th><th>Service</th><th>Requests</th><th>5xx</th><th>4xx</th><th>p95</th></tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={`${r.service}/${r.route}`}>
                <td>{r.route}</td><td className="muted">{r.service}</td><td className="mono">{fmtCount(r.requests)}</td>
                <td className="mono">{fmtPct(pct(r.c5, r.requests) ?? 0)}</td><td className="mono">{fmtPct(pct(r.c4, r.requests) ?? 0)}</td>
                <td className="mono">{r.p95 === null ? "" : fmtMs(r.p95)}</td>
              </tr>
            ))}
            {rows.length === 0 && <tr><td colSpan={6} className="muted">No traffic in this range.</td></tr>}
          </tbody>
        </table>
      </div>
      {top.consumers.length > 0 && (
        <div className="card">
          <h3>Top consumers</h3>
          <table aria-label="Top consumers">
            <thead><tr><th>Consumer</th><th>Requests</th><th>5xx</th></tr></thead>
            <tbody>{top.consumers.map((c) => (
              <tr key={c.consumer}><td>{c.consumer}</td><td className="mono">{fmtCount(c.requests)}</td><td className="mono">{fmtPct(pct(c.c5, c.requests) ?? 0)}</td></tr>
            ))}</tbody>
          </table>
        </div>
      )}
    </div>
  );
}

/** What is missing before charts can show anything, and the buttons to fix it. */
function CollectionState({ conn, status: s, canWrite, isAdmin }: { conn: Connection; status: MetricsStatus; canWrite: boolean; isAdmin: boolean }) {
  const qc = useQueryClient();
  const [perConsumer, setPerConsumer] = useState(false);
  const enable = useMutation({
    mutationFn: async () => {
      const headers = confirmLive(conn, "enable traffic metrics (a global prometheus plugin)");
      if (!headers) throw new Error("Not changed: the connection name did not match.");
      const config = { ...FLAGS, ...(perConsumer || s.plugin?.perConsumer ? { per_consumer: true } : {}) };
      const base = `/api/connections/${conn.id}/entities/plugins`;
      if (s.plugin) await api(`${base}/${s.plugin.id}`, { method: "PATCH", headers, body: { enabled: true, config } });
      else await api(base, { method: "POST", headers, body: { name: "prometheus", config } });
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: metricsStatusKey(conn.id) }),
  });
  const toggle = useSetMetricsCollection(conn.id);
  const ready = s.plugin && s.plugin.enabled && s.plugin.missing.length === 0;

  return (
    <>
      {!ready && (
        <div className="alert alert-info" role="status" aria-label="Metrics setup">
          <strong>{s.plugin ? "Traffic metrics are incomplete" : "Traffic metrics are off"}</strong>
          {s.plugin
            ? `The global prometheus plugin is ${s.plugin.enabled ? `missing ${s.plugin.missing.join(", ")}` : "disabled"}.`
            : "The gateway only exports request, status, latency and bandwidth metrics with a global prometheus plugin."}
          {canWrite ? (
            <div className="row">
              <label className="check"><input type="checkbox" checked={perConsumer || Boolean(s.plugin?.perConsumer)} disabled={Boolean(s.plugin?.perConsumer)}
                onChange={(e) => setPerConsumer(e.target.checked)} /> Also per consumer (more series: avoid with many thousands of consumers)</label>
              <button className="btn-primary" disabled={enable.isPending} onClick={() => enable.mutate()}>Enable traffic metrics</button>
            </div>
          ) : <span className="muted"> Ask an editor to enable them.</span>}
          {enable.isError && <p className="error" role="alert">{enable.error.message}</p>}
        </div>
      )}
      {s.error && s.collect && <div className="alert alert-warning" role="status"><strong>Collection problem</strong>{s.error}</div>}
      <p className="muted small" aria-label="Collection">
        {s.collect
          ? <>Collected by KyUI every 30 s{s.lastOk ? `, last at ${new Date(s.lastOk).toLocaleTimeString()}` : ""}. Kept 7 days.</>
          : <>Collection is off for this connection.</>}
        {isAdmin && (
          <button className="btn-ghost" disabled={toggle.isPending} onClick={() => toggle.mutate(!s.collect)}>
            {s.collect ? "Stop collecting" : "Start collecting"}
          </button>
        )}
      </p>
      {toggle.isError && <p className="error" role="alert">{toggle.error.message}</p>}
    </>
  );
}
