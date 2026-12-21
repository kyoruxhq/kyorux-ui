import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";
import type { Db } from "../lib/db.js";
import { audit, type Queryable, type Role } from "../lib/auth.js";
import type { Connection, Connections } from "../lib/connections.js";
import { KyoruxError, type KyoruxClient } from "../lib/kyorux.js";
import { describeCert } from "../lib/certs.js";
import {
  adminPath, DEFAULT_ADMIN_PLUGINS, ENTITIES, isEntityKey, maskEntitySnapshot, nextOffset, PLUGIN_NAME,
  redactEntity, resolveRedacted, restrictedPlugin, revealedSecrets, stripSecretDefaults, type PluginPolicy, type Target,
} from "../lib/entities.js";

type Deps = {
  db: Db;
  pluginPolicy: PluginPolicy;
  connections: Connections;
  requireRole: (min: Role) => (req: FastifyRequest, reply: FastifyReply) => Promise<unknown>;
  requireConnectionRole: Deps["requireRole"];
  kyoruxFailure: (req: FastifyRequest, reply: FastifyReply, err: unknown) => FastifyReply;
};

/** Writes to a "live" connection must name it in this header (the UI asks the user to confirm). */
export const CONFIRM_HEADER = "x-kyui-confirm";

export function writeBlocked(req: FastifyRequest, reply: FastifyReply, connection: Connection): boolean {
  if (connection.readOnly) {
    reply.code(403).send({ message: "The connection is read-only" });
    return true;
  }
  if (connection.env === "live" && req.headers[CONFIRM_HEADER] !== connection.name) {
    reply.code(428).send({ message: `Changes to a live connection must be confirmed with its name (${CONFIRM_HEADER})` });
    return true;
  }
  return false;
}

const ConnParam = z.object({ id: z.uuid() });
const ListQuery = z.strictObject({
  size: z.coerce.number().int().min(1).max(1000).default(100),
  offset: z.string().regex(/^[A-Za-z0-9+/=_-]{1,512}$/).optional(),
  tags: z.string().regex(/^[A-Za-z0-9._~:,/-]{1,256}$/).optional(),
});
const Body = z.record(z.string(), z.unknown());

type Params = { id: string; entity: string; eid?: string; parent?: string; pid?: string };

const target = (p: Params): Target => ({
  entity: p.entity,
  ...(p.eid === undefined ? {} : { id: p.eid }),
  ...(p.parent === undefined || p.pid === undefined ? {} : { parent: { entity: p.parent, id: p.pid } }),
});

const defaultPolicy = { adminOnly: new Set(DEFAULT_ADMIN_PLUGINS), maskFields: true };

export async function writeEntity(db: Queryable, req: FastifyRequest, connection: Connection, client: KyoruxClient,
  method: "POST" | "PATCH" | "DELETE", entity: Target, input: Record<string, unknown> | undefined,
  policy: PluginPolicy = defaultPolicy) {
  const path = adminPath(entity);
  if (!path) throw new Error("Unknown entity");
  const user = req.session!.user;
  const actor = user.email;
  const admin = (req.gatewayRole ?? user.role) === "admin";
  const plugin = entity.entity === "plugins";
  const snapshot = (value: unknown) => maskEntitySnapshot(entity.entity, value, policy);
  const op = method === "POST" ? "created" : method === "PATCH" ? "updated" : "deleted";
  const record = (status: number, before: unknown, after: unknown, id: unknown) =>
    audit(db, user, `entity.${op}`, {
      connection: auditConnection(connection), entity: entity.entity,
      id: typeof id === "string" ? id : entity.id ?? null,
      ...(entity.parent ? { parent: entity.parent } : {}), status, before: snapshot(before), after: snapshot(after),
    }, req.ip);
  try {
    let before: unknown = null;
    let stored: Record<string, unknown> | undefined;
    if (method !== "POST") {
      const current = await client.request<Record<string, unknown>>("GET", path, actor);
      if (current.status !== 200) return { res: current, after: null, ok: false };
      stored = current.body;
    }
    if (plugin && !admin && method !== "DELETE") {
      const current = method === "PATCH" && restrictedPlugin(policy, stored?.name);
      const proposed = (method === "POST" || input?.name !== undefined) && restrictedPlugin(policy, input?.name);
      if (current || proposed) {
        await record(403, null, null, entity.id);
        return { res: { status: 403, body: {} as Record<string, unknown> }, after: null, ok: false, denied: true };
      }
    }
    if (stored) {
      before = await redactEntity(client, entity.entity, stored, actor, policy, admin);
    }
    const body = input === undefined ? undefined : resolveRedacted(input, stored);
    const res = await client.request<Record<string, unknown>>(method, path, actor, body);
    const ok = res.status >= 200 && res.status < 300;
    const after = ok && method !== "DELETE"
      ? await redactEntity(client, entity.entity, res.body, actor, policy, admin) : null;
    await record(res.status, before, after, res.body?.id ?? (before as { id?: unknown } | null)?.id);
    return { res, after, ok };
  } catch (err) {
    await record(0, null, null, null).catch(() => undefined);
    throw err;
  }
}

/**
 * Generic entity API (spec sections 4, 7, 8): list, read, create, update and
 * delete any allowed entity of a connection, plus its schema.
 * viewer reads (secrets masked), editor writes; every write is audited with
 * before/after (secrets masked) and the result.
 */
export function registerEntityRoutes(app: FastifyInstance, { db, pluginPolicy, connections, requireRole, requireConnectionRole, kyoruxFailure }: Deps): void {
  const resolve = async (req: FastifyRequest, reply: FastifyReply) => {
    const conn = ConnParam.safeParse(req.params);
    if (!conn.success) { reply.code(400).send({ message: "Invalid request" }); return null; }
    const params = req.params as Params;
    const path = adminPath(target(params));
    if (!path) { reply.code(404).send({ message: "Unknown entity" }); return null; }
    const found = await connections.client(conn.data.id);
    if (!found) { reply.code(404).send({ message: "Not found" }); return null; }
    return { ...found, path, params, actor: req.session!.user.email };
  };

  /** Keep structured validation errors without returning arbitrary gateway responses. */
  const forward = (req: FastifyRequest, reply: FastifyReply, status: number, body: unknown) => {
    if (status === 400 || status === 404 || status === 409) {
      const error = body as { message?: unknown; fields?: unknown } | null;
      const plugin = (req.params as Params).entity === "plugins";
      const message = !plugin && typeof error?.message === "string" ? error.message.slice(0, 512) : "Gateway request rejected";
      return reply.code(status).send({ message, ...(!plugin && status === 400 && { fields: error?.fields }) });
    }
    if (status === 403) return reply.code(403).send({ message: "The connection's Admin API token is read-only" });
    if (status === 405) return reply.code(409).send({ message: "This gateway does not accept changes through the Admin API (DB-less)" });
    return kyoruxFailure(req, reply, new KyoruxError(`Kyorux Admin API: HTTP ${status}`, status));
  };

  const read = async (req: FastifyRequest, reply: FastifyReply) => {
    const r = await resolve(req, reply);
    if (!r) return reply;
    const isList = r.params.eid === undefined;
    const query = isList ? ListQuery.safeParse(req.query ?? {}) : null;
    if (query && !query.success) return reply.code(400).send({ message: "Invalid request" });
    let path = r.path;
    if (query?.success) {
      const qs = new URLSearchParams({ size: String(query.data.size) });
      if (query.data.offset) qs.set("offset", query.data.offset);
      if (query.data.tags) qs.set("tags", query.data.tags);
      path += `?${qs}`;
    }
    try {
      const res = await r.client.request<{ data?: unknown[]; next?: unknown }>("GET", path, r.actor);
      if (res.status !== 200) return forward(req, reply, res.status, res.body);
      const admin = (req.gatewayRole ?? req.session!.user.role) === "admin";
      const redact = (value: unknown) => redactEntity(r.client, r.params.entity, value, r.actor, pluginPolicy, admin);
      if (!isList) return reply.send(await redact(res.body));
      const data = await Promise.all((res.body.data ?? []).map(redact));
      return reply.send({ data, next: nextOffset(res.body.next) });
    } catch (err) {
      return kyoruxFailure(req, reply, err);
    }
  };

  const write = (method: "POST" | "PATCH" | "DELETE") => async (req: FastifyRequest, reply: FastifyReply) => {
    const r = await resolve(req, reply);
    if (!r) return reply;
    const { connection, client, params } = r;
    if (writeBlocked(req, reply, connection)) return reply;
    let input: Record<string, unknown> | undefined;
    if (method !== "DELETE") {
      const parsed = Body.safeParse(req.body);
      if (!parsed.success) return reply.code(400).send({ message: "Invalid request" });
      input = parsed.data;
    }
    try {
      const result = await writeEntity(db, req, connection, client, method, target(params), input, pluginPolicy);
      if ("denied" in result) return reply.code(403).send({ message: "This plugin requires a gateway administrator" });
      const { res, after, ok } = result;
      if (!ok) return forward(req, reply, res.status, res.body);
      if (method === "DELETE") return reply.code(204).send();
      // A new credential's secret is shown once, to its creator (never audited).
      const shown = method === "POST" ? revealedSecrets(params.entity, res.body) : {};
      return reply.code(res.status).send(Object.keys(shown).length ? { ...(after as object), ...shown } : after);
    } catch (err) {
      return kyoruxFailure(req, reply, err);
    }
  };

  const schema = (kind: "entity" | "plugin") => async (req: FastifyRequest, reply: FastifyReply) => {
    const conn = ConnParam.safeParse(req.params);
    const { name } = req.params as { name: string };
    const ok = kind === "entity" ? Object.hasOwn(ENTITIES, name) : PLUGIN_NAME.test(name);
    if (!conn.success || !ok) return reply.code(404).send({ message: "Unknown schema" });
    const found = await connections.client(conn.data.id);
    if (!found) return reply.code(404).send({ message: "Not found" });
    const path = kind === "entity" ? `/schemas/${ENTITIES[name]!.schema}` : `/schemas/plugins/${encodeURIComponent(name)}`;
    try {
      const res = await found.client.request("GET", path, req.session!.user.email);
      if (res.status !== 200) return forward(req, reply, res.status, res.body);
      return reply.send(stripSecretDefaults(res.body, kind === "plugin" && pluginPolicy.maskFields, kind === "plugin" ? name : undefined));
    } catch (err) {
      return kyoruxFailure(req, reply, err);
    }
  };

  const viewer = { preHandler: requireConnectionRole("viewer") };
  app.get("/api/entities", { preHandler: requireRole("viewer") }, async () => ({ data: entityCatalog() }));
  const editor = { preHandler: requireConnectionRole("editor") };
  const base = "/api/connections/:id/entities";

  app.get(`${base}/:entity`, viewer, read);
  app.get(`${base}/:entity/:eid`, viewer, read);
  app.get(`${base}/:parent/:pid/:entity`, viewer, read);
  app.get(`${base}/:parent/:pid/:entity/:eid`, viewer, read);

  app.post(`${base}/:entity`, editor, write("POST"));
  app.post(`${base}/:parent/:pid/:entity`, editor, write("POST"));
  app.patch(`${base}/:entity/:eid`, editor, write("PATCH"));
  app.patch(`${base}/:parent/:pid/:entity/:eid`, editor, write("PATCH"));
  app.delete(`${base}/:entity/:eid`, editor, write("DELETE"));
  app.delete(`${base}/:parent/:pid/:entity/:eid`, editor, write("DELETE"));

  // Reveal a consumer credential's secret later (admins only, spec section 7; audited).
  app.post(`${base}/consumers/:pid/:entity/:eid/reveal`, { preHandler: requireConnectionRole("admin") }, async (req, reply) => {
    const { entity } = req.params as Params;
    if (!(Object.hasOwn(ENTITIES, entity) && ENTITIES[entity]!.revealable)) return reply.code(404).send({ message: "Nothing to reveal" });
    (req.params as Params).parent = "consumers";
    const r = await resolve(req, reply);
    if (!r) return reply;
    try {
      const res = await r.client.request("GET", r.path, r.actor);
      await audit(db, req.session!.user, "credential.revealed", {
        connection: auditConnection(r.connection), entity, id: r.params.eid, parent: { entity: "consumers", id: r.params.pid }, status: res.status,
      }, req.ip);
      if (res.status !== 200) return forward(req, reply, res.status, res.body);
      const secrets = revealedSecrets(entity, res.body);
      // A read-only token only gets the gateway's mask: say so instead of showing it as the secret.
      if (!Object.keys(secrets).length) {
        return reply.code(409).send({ message: "The gateway did not return the secret: the connection's token is read-only." });
      }
      return reply.send(secrets);
    } catch (err) {
      return kyoruxFailure(req, reply, err);
    }
  });

  // Certificates and CA certificates with what their PEM says (subject, SANs, expiry).
  app.get("/api/connections/:id/certificates/overview", viewer, async (req, reply) => {
    const conn = ConnParam.safeParse(req.params);
    if (!conn.success) return reply.code(400).send({ message: "Invalid request" });
    const found = await connections.client(conn.data.id);
    if (!found) return reply.code(404).send({ message: "Not found" });
    const actor = req.session!.user.email;
    try {
      type Row = Record<string, unknown>;
      const [certs, cas] = await Promise.all(["/certificates?size=1000", "/ca_certificates?size=1000"].map((p) =>
        found.client.request<{ data?: Row[]; next?: unknown }>("GET", p, actor)));
      for (const r of [certs!, cas!]) if (r.status !== 200) return forward(req, reply, r.status, r.body);
      return reply.send({
        certificates: (certs!.body.data ?? []).map((c) => ({
          id: c.id, snis: c.snis ?? [], tags: c.tags ?? null,
          cert: describeCert(c.cert), certAlt: c.cert_alt ? describeCert(c.cert_alt) : null,
        })),
        caCertificates: (cas!.body.data ?? []).map((c) => ({ id: c.id, tags: c.tags ?? null, cert: describeCert(c.cert) })),
        truncated: Boolean(certs!.body.next || cas!.body.next),
      });
    } catch (err) {
      return kyoruxFailure(req, reply, err);
    }
  });

  // Live health of an upstream's targets as this node's balancer sees it.
  app.get("/api/connections/:id/upstreams/:uid/health", viewer, async (req, reply) => {
    const conn = ConnParam.safeParse(req.params);
    const { uid } = req.params as { uid: string };
    if (!conn.success || !isEntityKey(uid)) return reply.code(400).send({ message: "Invalid request" });
    const found = await connections.client(conn.data.id);
    if (!found) return reply.code(404).send({ message: "Not found" });
    const actor = req.session!.user.email;
    const base = `/upstreams/${encodeURIComponent(uid)}/health`;
    try {
      const targets = await found.client.request<{ data?: Array<Record<string, unknown>> }>("GET", `${base}?size=1000`, actor);
      if (targets.status !== 200) return forward(req, reply, targets.status, targets.body);
      const balancer = await found.client.request<{ data?: { health?: unknown } }>("GET", `${base}?balancer_health=1`, actor);
      return reply.send({
        health: balancer.status === 200 ? balancer.body.data?.health ?? null : null,
        targets: (targets.body.data ?? []).map((t) => ({ id: t.id, target: t.target, weight: t.weight, health: t.health,
          addresses: ((t.data as { addresses?: unknown[] } | undefined)?.addresses ?? []) })),
      });
    } catch (err) {
      return kyoruxFailure(req, reply, err);
    }
  });

  // Mark a target healthy or unhealthy on this node (until the health checker decides otherwise).
  app.put("/api/connections/:id/upstreams/:uid/targets/:tid/:state", editor, async (req, reply) => {
    const conn = ConnParam.safeParse(req.params);
    const { uid, tid, state } = req.params as { uid: string; tid: string; state: string };
    if (!conn.success || !isEntityKey(uid) || !isEntityKey(tid) || (state !== "healthy" && state !== "unhealthy")) {
      return reply.code(400).send({ message: "Invalid request" });
    }
    const found = await connections.client(conn.data.id);
    if (!found) return reply.code(404).send({ message: "Not found" });
    const { connection, client } = found;
    if (writeBlocked(req, reply, connection)) return reply;
    try {
      const res = await client.request("PUT", `/upstreams/${encodeURIComponent(uid)}/targets/${encodeURIComponent(tid)}/${state}`, req.session!.user.email, {});
      await audit(db, req.session!.user, "target.marked", {
        connection: auditConnection(connection), upstream: uid, target: tid, state, status: res.status,
      }, req.ip);
      if (res.status !== 204 && res.status !== 200) return forward(req, reply, res.status, res.body);
      return reply.code(204).send();
    } catch (err) {
      return kyoruxFailure(req, reply, err);
    }
  });

  app.get("/api/connections/:id/schemas/entities/:name", viewer, schema("entity"));
  app.get("/api/connections/:id/schemas/plugins/:name", viewer, schema("plugin"));

  // Plugins this node has enabled (`plugins` in its configuration), for the
  // plugin catalog; bundled-but-disabled ones are known to the UI.
  app.get("/api/connections/:id/plugins/available", viewer, async (req, reply) => {
    const conn = ConnParam.safeParse(req.params);
    if (!conn.success) return reply.code(400).send({ message: "Invalid request" });
    const found = await connections.client(conn.data.id);
    if (!found) return reply.code(404).send({ message: "Not found" });
    try {
      const root = await found.client.get<{ plugins?: { available_on_server?: Record<string, unknown> } }>("/", req.session!.user.email);
      return reply.send({ enabled: Object.keys(root.plugins?.available_on_server ?? {}).sort() });
    } catch (err) {
      return kyoruxFailure(req, reply, err);
    }
  });
}

const auditConnection = (c: Connection) => ({ id: c.id, name: c.name, env: c.env });

/** Allowed entity types and where they can be nested (for the UI). */
export const entityCatalog = () => Object.fromEntries(Object.entries(ENTITIES).map(([k, v]) =>
  [k, { parents: Object.keys(v.parents ?? {}), nestedOnly: v.nestedOnly ?? false }]));

