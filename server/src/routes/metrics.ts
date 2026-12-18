import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";
import type { Db } from "../lib/db.js";
import { audit, type Role } from "../lib/auth.js";
import type { Connections } from "../lib/connections.js";
import { BOUNDS, percentile } from "../lib/metrics.js";

type Deps = {
  db: Db;
  connections: Connections;
  requireRole: (min: Role) => (req: FastifyRequest, reply: FastifyReply) => Promise<unknown>;
  requireConnectionRole: Deps["requireRole"];
  kyoruxFailure: (req: FastifyRequest, reply: FastifyReply, err: unknown) => FastifyReply;
};

/** Plugin options the dashboard needs (spec admin-console-metrics.md, section 2). */
export const REQUIRED_FLAGS = ["status_code_metrics", "latency_metrics", "bandwidth_metrics", "upstream_health_metrics"] as const;

/** Range -> step in minutes (about 300 points at most per chart). */
const RANGES = { "1h": { minutes: 60, step: 1 }, "6h": { minutes: 360, step: 1 }, "24h": { minutes: 1440, step: 5 }, "7d": { minutes: 10080, step: 60 } } as const;

const ConnParam = z.object({ id: z.uuid() });
const Filter = z.strictObject({
  range: z.enum(["1h", "6h", "24h", "7d"]).default("1h"),
  service: z.string().max(256).optional(),
  route: z.string().max(256).optional(),
});

type Plugin = { id: string; name: string; enabled?: boolean; service?: unknown; route?: unknown; consumer?: unknown; config?: Record<string, unknown> };

/**
 * Traffic metrics for the dashboard: collection status (and whether the
 * gateway exports what is needed), time series and top lists. Viewers read;
 * admins switch collection on or off per connection.
 */
export function registerMetricsRoutes(app: FastifyInstance, { db, connections, requireRole, requireConnectionRole, kyoruxFailure }: Deps): void {
  const viewer = { preHandler: requireConnectionRole("viewer") };

  app.get("/api/connections/:id/metrics/status", viewer, async (req, reply) => {
    const p = ConnParam.safeParse(req.params);
    if (!p.success) return reply.code(400).send({ message: "Invalid request" });
    const found = await connections.client(p.data.id);
    if (!found) return reply.code(404).send({ message: "Not found" });
    const row = (await db.query<{ metrics_collect: boolean; last_scrape: Date | null; last_ok: Date | null; series: number | null; error: string | null }>(
      `SELECT c.metrics_collect, s.last_scrape, s.last_ok, s.series, s.error
       FROM connections c LEFT JOIN metric_status s ON s.connection_id = c.id WHERE c.id = $1`, [p.data.id])).rows[0];
    try {
      const plugins = await found.client.request<{ data?: Plugin[] }>("GET", "/plugins?size=1000", req.session!.user.email);
      const global = (plugins.body.data ?? []).find((x) => x.name === "prometheus" && !x.service && !x.route && !x.consumer) ?? null;
      return reply.send({
        collect: row?.metrics_collect ?? true,
        lastScrape: row?.last_scrape?.toISOString() ?? null,
        lastOk: row?.last_ok?.toISOString() ?? null,
        series: row?.series ?? null,
        error: row?.error ?? null,
        plugin: global && {
          id: global.id,
          enabled: global.enabled !== false,
          missing: REQUIRED_FLAGS.filter((f) => global.config?.[f] !== true),
          perConsumer: global.config?.per_consumer === true,
        },
      });
    } catch (err) {
      return kyoruxFailure(req, reply, err);
    }
  });

  app.patch("/api/connections/:id/metrics", { preHandler: [requireRole("admin"), viewer.preHandler] }, async (req, reply) => {
    const p = ConnParam.safeParse(req.params);
    const body = z.strictObject({ collect: z.boolean() }).safeParse(req.body);
    if (!p.success || !body.success) return reply.code(400).send({ message: "Invalid request" });
    const res = await db.query("UPDATE connections SET metrics_collect = $2 WHERE id = $1 RETURNING name", [p.data.id, body.data.collect]);
    if (res.rowCount === 0) return reply.code(404).send({ message: "Not found" });
    await audit(db, req.session!.user, "metrics.collection", { connection: { id: p.data.id, name: res.rows[0].name }, collect: body.data.collect }, req.ip);
    return reply.send({ collect: body.data.collect });
  });

  /** WHERE clause for connection, time range and optional service/route. */
  const scope = (id: string, f: z.infer<typeof Filter>, now: Date) => {
    const r = RANGES[f.range];
    const args: unknown[] = [id, new Date(now.getTime() - r.minutes * 60_000)];
    let where = "connection_id = $1 AND minute >= $2";
    if (f.service) { args.push(f.service); where += ` AND service = $${args.length}`; }
    if (f.route) { args.push(f.route); where += ` AND route = $${args.length}`; }
    return { where, args, step: r.step, minutes: r.minutes };
  };
  const bucket = (step: number) => `to_timestamp(floor(extract(epoch FROM minute) / ${step * 60}) * ${step * 60})`;

  app.get("/api/connections/:id/metrics", viewer, async (req, reply) => {
    const p = ConnParam.safeParse(req.params);
    const f = Filter.safeParse(req.query ?? {});
    if (!p.success || !f.success) return reply.code(400).send({ message: "Invalid request" });
    const now = new Date();
    const { where, args, step, minutes } = scope(p.data.id, f.data, now);
    const t = bucket(step);
    const [req1, bw, lat] = await Promise.all([
      db.query<{ t: Date; cls: number; n: string }>(`SELECT ${t} AS t, cls, sum(n) AS n FROM metric_requests WHERE ${where} GROUP BY 1, 2 ORDER BY 1`, args),
      db.query<{ t: Date; i: string; o: string }>(`SELECT ${t} AS t, sum(ingress) AS i, sum(egress) AS o FROM metric_bandwidth WHERE ${where} GROUP BY 1 ORDER BY 1`, args),
      db.query<{ t: Date; kind: string; i: number; c: string }>(`SELECT ${t} AS t, kind, u.i::int AS i, sum(u.c) AS c
        FROM metric_latency, unnest(counts) WITH ORDINALITY AS u(c, i) WHERE ${where} GROUP BY 1, 2, 3`, args),
    ]);

    const points = new Map<number, { t: number; c: number[]; bin: number; bout: number }>();
    const at = (d: Date) => {
      const k = d.getTime();
      let v = points.get(k);
      if (!v) { v = { t: k, c: [0, 0, 0, 0, 0], bin: 0, bout: 0 }; points.set(k, v); }
      return v;
    };
    for (const r of req1.rows) at(r.t).c[r.cls - 1]! += Number(r.n);
    for (const r of bw.rows) { const v = at(r.t); v.bin += Number(r.i); v.bout += Number(r.o); }
    const hist = new Map<string, number[]>();
    const total = new Map<string, number[]>();
    for (const r of lat.rows) {
      const key = `${r.kind}|${r.t.getTime()}`;
      const h = hist.get(key) ?? new Array<number>(BOUNDS.length).fill(0);
      h[r.i - 1] = (h[r.i - 1] ?? 0) + Number(r.c);
      hist.set(key, h);
      const all = total.get(r.kind) ?? new Array<number>(BOUNDS.length).fill(0);
      all[r.i - 1] = (all[r.i - 1] ?? 0) + Number(r.c);
      total.set(r.kind, all);
    }
    const latency: Record<string, Array<{ t: number; p50: number | null; p95: number | null; p99: number | null }>> = {};
    for (const [key, h] of hist) {
      const [kind, ts] = key.split("|") as [string, string];
      (latency[kind] ??= []).push({ t: Number(ts), p50: percentile(h, 0.5), p95: percentile(h, 0.95), p99: percentile(h, 0.99) });
    }
    for (const k of Object.keys(latency)) latency[k]!.sort((a, b) => a.t - b.t);
    const series = [...points.values()].sort((a, b) => a.t - b.t);
    const sum = (i: number) => series.reduce((a, s) => a + s.c[i]!, 0);
    const requests = series.reduce((a, s) => a + s.c.reduce((x, y) => x + y, 0), 0);
    return reply.send({
      range: f.data.range, step, from: now.getTime() - minutes * 60_000, to: now.getTime(),
      requests: series.map((s) => ({ t: s.t, c1: s.c[0], c2: s.c[1], c3: s.c[2], c4: s.c[3], c5: s.c[4] })),
      bandwidth: series.map((s) => ({ t: s.t, ingress: s.bin, egress: s.bout })),
      latency,
      totals: {
        requests, c4: sum(3), c5: sum(4),
        p95: total.get("request") ? percentile(total.get("request")!, 0.95) : null,
        ingress: series.reduce((a, s) => a + s.bin, 0), egress: series.reduce((a, s) => a + s.bout, 0),
      },
    });
  });

  app.get("/api/connections/:id/metrics/top", viewer, async (req, reply) => {
    const p = ConnParam.safeParse(req.params);
    const f = Filter.safeParse(req.query ?? {});
    if (!p.success || !f.success) return reply.code(400).send({ message: "Invalid request" });
    const { where, args } = scope(p.data.id, f.data, new Date());
    const [routes, lat, consumers] = await Promise.all([
      db.query<{ service: string; route: string; n: string; c4: string; c5: string }>(`SELECT service, route, sum(n) AS n,
          sum(n) FILTER (WHERE cls = 4) AS c4, sum(n) FILTER (WHERE cls = 5) AS c5
        FROM metric_requests WHERE ${where} GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 50`, args),
      db.query<{ service: string; route: string; i: number; c: string }>(`SELECT service, route, u.i::int AS i, sum(u.c) AS c
        FROM metric_latency, unnest(counts) WITH ORDINALITY AS u(c, i) WHERE ${where} AND kind = 'request' GROUP BY 1, 2, 3`, args),
      db.query<{ consumer: string; n: string; c5: string }>(`SELECT consumer, sum(n) AS n, sum(n) FILTER (WHERE cls = 5) AS c5
        FROM metric_requests WHERE ${where} AND consumer <> '' GROUP BY 1 ORDER BY 2 DESC LIMIT 20`, args),
    ]);
    const hist = new Map<string, number[]>();
    for (const r of lat.rows) {
      const k = `${r.service}\u001f${r.route}`;
      const h = hist.get(k) ?? new Array<number>(BOUNDS.length).fill(0);
      h[r.i - 1] = (h[r.i - 1] ?? 0) + Number(r.c);
      hist.set(k, h);
    }
    return reply.send({
      routes: routes.rows.map((r) => {
        const h = hist.get(`${r.service}\u001f${r.route}`);
        return { service: r.service, route: r.route, requests: Number(r.n), c4: Number(r.c4 ?? 0), c5: Number(r.c5 ?? 0),
          p95: h ? percentile(h, 0.95) : null };
      }),
      consumers: consumers.rows.map((r) => ({ consumer: r.consumer, requests: Number(r.n), c5: Number(r.c5 ?? 0) })),
    });
  });
}
