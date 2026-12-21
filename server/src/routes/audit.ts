import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";
import type { Db } from "../lib/db.js";
import { maskEntitySnapshot, type PluginPolicy } from "../lib/entities.js";
import type { Role } from "../lib/auth.js";

type Deps = {
  db: Db;
  pluginPolicy: PluginPolicy;
  requireRole: (min: Role) => (req: FastifyRequest, reply: FastifyReply) => Promise<unknown>;
};

const Query = z.strictObject({
  user: z.string().max(320).optional(),
  action: z.string().regex(/^[a-z][a-z._]{0,63}$/).optional(),
  connection: z.uuid().optional(),
  entity: z.string().regex(/^[a-z][a-z0-9_-]{0,63}$/).optional(),
  from: z.iso.datetime({ offset: true }).optional(),
  to: z.iso.datetime({ offset: true }).optional(),
  /** Keyset paging: rows with a smaller id than this one. */
  before: z.string().regex(/^\d{1,18}$/).optional(),
  size: z.coerce.number().int().min(1).max(200).default(50),
});

type Row = { id: string; ts: Date; user_email: string | null; action: string; detail: Record<string, unknown>; client_ip: string | null };

/**
 * Console audit log view (spec section 7, parity 2.4): who did what, on which
 * connection, with before/after (secrets were masked when written). Admins
 * only: it holds every user's activity and client IPs.
 */
export function registerAuditRoutes(app: FastifyInstance, { db, pluginPolicy, requireRole }: Deps): void {
  const admin = { preHandler: requireRole("admin") };

  app.get("/api/audit", admin, async (req, reply) => {
    const q = Query.safeParse(req.query ?? {});
    if (!q.success) return reply.code(400).send({ message: "Invalid request" });
    const { user, action, connection, entity, from, to, before, size } = q.data;
    const where: string[] = [];
    const args: unknown[] = [];
    const add = (sql: string, v: unknown) => { args.push(v); where.push(sql.replace("?", `$${args.length}`)); };
    if (user) add("user_email = ?", user);
    // "entity" matches entity.created/updated/deleted; a full action matches only itself
    if (action) {
      if (action.includes(".")) add("action = ?", action);
      else add("action LIKE ?", `${action}.%`);
    }
    if (connection) add("detail -> 'connection' ->> 'id' = ?", connection);
    if (entity) add("detail ->> 'entity' = ?", entity);
    if (from) add("ts >= ?", from);
    if (to) add("ts < ?", to);
    if (before) add("id < ?", before);
    args.push(size + 1);
    const sql = `SELECT id, ts, user_email, action, detail, client_ip FROM audit
      ${where.length ? `WHERE ${where.join(" AND ")}` : ""} ORDER BY id DESC LIMIT $${args.length}`;
    const rows = (await db.query<Row>(sql, args)).rows;
    const page = rows.slice(0, size);
    for (const { detail } of page) {
      if (detail.entity !== "plugins" && detail.entity !== "upstreams") continue;
      detail.before = maskEntitySnapshot(detail.entity, detail.before, pluginPolicy);
      detail.after = maskEntitySnapshot(detail.entity, detail.after, pluginPolicy);
    }
    return reply.send({
      data: page.map((r) => ({ id: r.id, ts: r.ts.toISOString(), user: r.user_email, action: r.action, ip: r.client_ip, detail: r.detail })),
      next: rows.length > size ? page[page.length - 1]!.id : null,
    });
  });

  // Values for the filter selects.
  app.get("/api/audit/facets", admin, async () => {
    const [actions, users, conns] = await Promise.all([
      db.query<{ action: string }>("SELECT DISTINCT action FROM audit ORDER BY action"),
      db.query<{ user_email: string }>("SELECT DISTINCT user_email FROM audit WHERE user_email IS NOT NULL ORDER BY user_email"),
      db.query<{ id: string; name: string | null }>(`SELECT DISTINCT ON (detail -> 'connection' ->> 'id')
          detail -> 'connection' ->> 'id' AS id, detail -> 'connection' ->> 'name' AS name
        FROM audit WHERE detail ? 'connection' ORDER BY detail -> 'connection' ->> 'id', (detail -> 'connection' ->> 'name' IS NULL), id DESC`),
    ]);
    return {
      actions: actions.rows.map((r) => r.action),
      users: users.rows.map((r) => r.user_email),
      connections: conns.rows.filter((r) => r.id).map((r) => ({ id: r.id, name: r.name ?? r.id })),
    };
  });
}
