import type { FastifyBaseLogger } from "fastify";
import type { Db } from "./db.js";
import type { Connections } from "./connections.js";
import { KyoruxRedirectError } from "./kyorux.js";
import { parseProm } from "./prom.js";
import { aggregate, deltas, snapshot, TRAFFIC_METRIC } from "./metrics.js";

/**
 * Reads each connection's Prometheus metrics through its Admin API and stores
 * per-minute increments (spec admin-console-metrics.md, sections 3 and 4).
 * Safe with several console replicas: one advisory lock per connection.
 */
export type CollectorOptions = {
  intervalMs?: number;
  /** Traffic series per scrape above which collection stops (cardinality guard). */
  maxSeries?: number;
  maxBytes?: number;
  retentionDays?: number;
  /** Increments over a longer gap are not attributed to a minute. */
  maxGapMs?: number;
};

export const METRICS_ACTOR = "kyui-metrics";
const DAY = 86_400_000;

export class MetricsCollector {
  private timer: NodeJS.Timeout | null = null;
  private lastRetention = 0;
  private running = false;
  private readonly o: Required<CollectorOptions>;

  constructor(private db: Db, private connections: Connections, private log: FastifyBaseLogger, opts: CollectorOptions = {}) {
    this.o = { intervalMs: 30_000, maxSeries: 20_000, maxBytes: 10 * 1024 * 1024, retentionDays: 7, maxGapMs: 5 * 60_000, ...opts };
  }

  start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => void this.tick(), this.o.intervalMs);
    this.timer.unref();
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  /** One round over every connection with collection on; never throws. */
  async tick(now = new Date()): Promise<void> {
    if (this.running) return;
    this.running = true;
    try {
      const ids = (await this.db.query<{ id: string }>("SELECT id FROM connections WHERE metrics_collect")).rows.map((r) => r.id);
      for (const id of ids) await this.collect(id, now).catch((err) => this.log.warn({ err, connection: id }, "metrics collection failed"));
      if (now.getTime() - this.lastRetention > 3_600_000) {
        this.lastRetention = now.getTime();
        await this.retention(now);
      }
    } catch (err) {
      this.log.warn({ err }, "metrics round failed");
    } finally {
      this.running = false;
    }
  }

  async retention(now = new Date()): Promise<void> {
    const cutoff = new Date(now.getTime() - this.o.retentionDays * DAY);
    for (const t of ["metric_requests", "metric_bandwidth", "metric_latency"]) {
      await this.db.query(`DELETE FROM ${t} WHERE minute < $1`, [cutoff]);
    }
  }

  /** Scrape one connection. Returns false when another replica holds it. */
  async collect(id: string, now = new Date()): Promise<boolean> {
    const found = await this.connections.client(id);
    if (!found) return false;
    const pg = await this.db.connect();
    try {
      await pg.query("BEGIN");
      const lock = await pg.query<{ ok: boolean }>("SELECT pg_try_advisory_xact_lock(hashtext('kyui-metrics:' || $1)) AS ok", [id]);
      if (!lock.rows[0]?.ok) { await pg.query("ROLLBACK"); return false; }
      const status = async (fields: { ok: boolean; series?: number | null; error?: string | null }) => {
        await pg.query(`INSERT INTO metric_status (connection_id, last_scrape, last_ok, series, error) VALUES ($1, $2, $3, $4, $5)
          ON CONFLICT (connection_id) DO UPDATE SET last_scrape = EXCLUDED.last_scrape,
            last_ok = COALESCE(EXCLUDED.last_ok, metric_status.last_ok), series = EXCLUDED.series, error = EXCLUDED.error`,
        [id, now, fields.ok ? now : null, fields.series ?? null, fields.error ?? null]);
      };

      let res: { status: number; text: string; truncated: boolean };
      try {
        res = await found.client.text("/metrics", METRICS_ACTOR, this.o.maxBytes);
      } catch (err) {
        await status({ ok: false, error: err instanceof KyoruxRedirectError ? err.message : `Gateway unreachable: ${(err as Error).message}` });
        await pg.query("COMMIT");
        return true;
      }
      if (res.status !== 200) {
        await status({ ok: false, error: res.status === 404 ? "The gateway does not serve /metrics (prometheus plugin not loaded)" : `Gateway answered HTTP ${res.status}` });
      } else if (res.truncated) {
        await status({ ok: false, error: `Metrics larger than ${this.o.maxBytes / 1024 / 1024} MB: collection skipped` });
      } else {
        const snap = snapshot(parseProm(res.text, TRAFFIC_METRIC));
        if (snap.series > this.o.maxSeries) {
          await status({ ok: false, series: snap.series,
            error: `Too many series (${snap.series}, limit ${this.o.maxSeries}): turn off per-consumer metrics or reduce routes` });
        } else {
          await this.store(pg, id, snap, now);
          await status({ ok: true, series: snap.series });
        }
      }
      await pg.query("COMMIT");
      return true;
    } catch (err) {
      await pg.query("ROLLBACK").catch(() => undefined);
      throw err;
    } finally {
      pg.release();
    }
  }

  private async store(pg: import("pg").PoolClient, id: string, snap: ReturnType<typeof snapshot>, now: Date): Promise<void> {
    const node = snap.nodeId ?? "unknown";
    const prev = (await pg.query<{ ts: Date; counters: Record<string, number> }>(
      "SELECT ts, counters FROM metric_state WHERE connection_id = $1 AND node_id = $2", [id, node])).rows[0];
    const fresh = prev && now.getTime() - prev.ts.getTime() <= this.o.maxGapMs && now.getTime() > prev.ts.getTime();
    const agg = aggregate(deltas(fresh ? prev.counters : null, snap.counters));
    const minute = new Date(Math.floor(now.getTime() / 60_000) * 60_000);

    if (agg.requests.length) {
      await pg.query(`INSERT INTO metric_requests (connection_id, minute, service, route, consumer, cls, n)
        SELECT $1, $2, * FROM unnest($3::text[], $4::text[], $5::text[], $6::smallint[], $7::bigint[])
        ON CONFLICT (connection_id, minute, service, route, consumer, cls) DO UPDATE SET n = metric_requests.n + EXCLUDED.n`,
      [id, minute, agg.requests.map((r) => r.service), agg.requests.map((r) => r.route), agg.requests.map((r) => r.consumer),
        agg.requests.map((r) => r.cls), agg.requests.map((r) => r.n)]);
    }
    if (agg.bandwidth.length) {
      await pg.query(`INSERT INTO metric_bandwidth (connection_id, minute, service, route, consumer, ingress, egress)
        SELECT $1, $2, * FROM unnest($3::text[], $4::text[], $5::text[], $6::bigint[], $7::bigint[])
        ON CONFLICT (connection_id, minute, service, route, consumer) DO UPDATE
          SET ingress = metric_bandwidth.ingress + EXCLUDED.ingress, egress = metric_bandwidth.egress + EXCLUDED.egress`,
      [id, minute, agg.bandwidth.map((r) => r.service), agg.bandwidth.map((r) => r.route), agg.bandwidth.map((r) => r.consumer),
        agg.bandwidth.map((r) => Math.round(r.ingress)), agg.bandwidth.map((r) => Math.round(r.egress))]);
    }
    for (const l of agg.latency) {
      await pg.query(`INSERT INTO metric_latency (connection_id, minute, kind, service, route, counts, cnt, total_ms)
        VALUES ($1, $2, $3, $4, $5, $6::bigint[], $7, $8)
        ON CONFLICT (connection_id, minute, kind, service, route) DO UPDATE SET
          counts = (SELECT array_agg(a + b ORDER BY i) FROM unnest(metric_latency.counts, EXCLUDED.counts) WITH ORDINALITY AS t(a, b, i)),
          cnt = metric_latency.cnt + EXCLUDED.cnt, total_ms = metric_latency.total_ms + EXCLUDED.total_ms`,
      [id, minute, l.kind, l.service, l.route, l.counts, l.count, l.sum]);
    }
    await pg.query(`INSERT INTO metric_state (connection_id, node_id, ts, counters) VALUES ($1, $2, $3, $4)
      ON CONFLICT (connection_id, node_id) DO UPDATE SET ts = EXCLUDED.ts, counters = EXCLUDED.counters`,
    [id, node, now, JSON.stringify(snap.counters)]);
  }
}
