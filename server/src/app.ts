import { randomUUID } from "node:crypto";
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from "fastify";
import cookie from "@fastify/cookie";
import helmet from "@fastify/helmet";
import rateLimit from "@fastify/rate-limit";
import fastifyStatic from "@fastify/static";
import { z } from "zod";
import type { Config } from "./config.js";
import type { Db } from "./lib/db.js";
import { audit, getSession, ROLE_RANK, type Role, type Session } from "./lib/auth.js";
import { countEntities, createKyoruxClient, detectMode, KyoruxError, KyoruxRedirectError, probeTokenRole, type KyoruxClient, type NodeRoot } from "./lib/kyorux.js";
import { GatewayUrl, GatewayUrlError } from "./lib/gateway-url.js";
import type { ConnectionInput, Connections } from "./lib/connections.js";
import { registerEntityRoutes } from "./routes/entities.js";
import { registerOpenApiImportRoutes } from "./routes/openapi-import.js";
import { connectionRoles } from "./lib/connection-access.js";
import { registerConnectionGrantRoutes } from "./routes/connection-grants.js";
import { registerAuditRoutes } from "./routes/audit.js";
import { registerMetricsRoutes } from "./routes/metrics.js";

import { registerAuthRoutes, SESSION_COOKIE } from "./routes/auth.js";
import { registerUserRoutes } from "./routes/users.js";

export { SESSION_COOKIE };
const ENTITIES = ["services", "routes", "consumers", "plugins", "upstreams", "certificates"] as const;

declare module "fastify" {
  interface FastifyRequest { session: Session | null; gatewayRole: Role | null }
}

export type AppDeps = { config: Config; db: Db; connections: Connections; logStream?: { write(line: string): void } };

export async function buildApp({ config, db, connections, logStream }: AppDeps): Promise<FastifyInstance> {
  const app = Fastify({
    requestIdHeader: false,
    genReqId: () => randomUUID(),
    logger: {
      level: process.env.KYUI_LOG_LEVEL ?? "info",
      ...(logStream && { stream: logStream }),
      redact: ["req.headers.cookie", "req.headers.authorization", "req.headers['x-csrf-token']", "res.headers['set-cookie']"],
      serializers: {
        req(request: FastifyRequest) {
          // Authentication callback parameters are credentials. Log the path only.
          return { method: request.method, url: request.url.split("?", 1)[0] ?? "", remoteAddress: request.ip };
        },
      },
    },
    trustProxy: config.trustProxy,
  });

  await app.register(helmet, {
    contentSecurityPolicy: { directives: {
      defaultSrc: ["'self'"], scriptSrc: ["'self'"], styleSrc: ["'self'"], imgSrc: ["'self'", "data:"], connectSrc: ["'self'"], frameAncestors: ["'none'"],
      // Only behind TLS: over plain HTTP it would make the browser fetch the app's own assets over HTTPS (blank page).
      upgradeInsecureRequests: config.cookieSecure ? [] : null,
    } },
  });
  await app.register(cookie);
  await app.register(rateLimit, { global: false });

  app.decorateRequest("session", null);
  app.decorateRequest("gatewayRole", null);

  // Resolve the session for every API call; authorization is enforced per route on the server.
  app.addHook("preHandler", async (req) => {
    if (!req.url.startsWith("/api/")) return;
    req.session = await getSession(db, req.cookies[SESSION_COOKIE], config.sessionIdleMs, config.oidcSessionMaxMs, req.id);
  });

  const scoped = config.connectionScopedAccess === true;
  const requireRole = (min: Role) => async (req: FastifyRequest, reply: FastifyReply) => {
    if (!req.session) return reply.code(401).send({ message: "Unauthorized" });
    if (ROLE_RANK[req.session.user.role] < ROLE_RANK[min]
        || (scoped && min === "admin" && req.session.method !== "local")) {
      return reply.code(403).send({ message: "Forbidden" });
    }
    // CSRF: every state-changing request must echo the session's token in a header.
    if (!["GET", "HEAD"].includes(req.method) && req.headers["x-csrf-token"] !== req.session.csrfToken) {
      return reply.code(403).send({ message: "Invalid CSRF token" });
    }
  };

  app.get("/healthz", async (_req, reply) => {
    await db.query("SELECT 1");
    return reply.send({ status: "ok" });
  });

  registerAuthRoutes(app, db, config, requireRole);
  registerUserRoutes(app, db, config, requireRole);

  // ---- Connections (spec section 6). Admin only for writes; the token is write-only.
  const Pem = z.string().max(65536).refine((v) => v === "" || v.includes("-----BEGIN CERTIFICATE-----"), "must be a PEM certificate bundle");
  const ConnectionBody = z.strictObject({
    name: z.string().trim().min(1).max(64),
    url: GatewayUrl,
    env: z.string().regex(/^[a-z0-9-]{1,16}$/).default("play"),
    tlsInsecure: z.boolean().default(false),
    readOnly: z.boolean().default(false),
    token: z.string().min(1).max(4096).nullable().optional(),
    caPem: Pem.nullable().optional(),
  });
  const IdParam = z.strictObject({ id: z.uuid() });
  const ConnectionId = z.object({ id: z.uuid() });
  const requireConnectionRole = (min: Role) => {
    if (!scoped) return requireRole(min);
    const signedIn = requireRole("viewer");
    return async (req: FastifyRequest, reply: FastifyReply) => {
      await signedIn(req, reply);
      if (reply.sent) return;
      const params = ConnectionId.safeParse(req.params);
      if (!params.success) return reply.code(400).send({ message: "Invalid request" });
      const id = params.data.id.toLowerCase();
      const session = req.session!;
      const role = (await connectionRoles(db, session, config.oidc, id)).get(id);
      if (role && ROLE_RANK[role] >= ROLE_RANK[min]) { req.gatewayRole = role; return; }
      await audit(db, session.user, "connection.access_denied", {
        connection: { id }, requestId: req.id, sessionId: session.auditId,
        operation: req.method, route: req.routeOptions.url, reason: role ? "insufficient_role" : "missing_grant",
      }, req.ip);
      return reply.code(role ? 403 : 404).send({ message: role ? "Forbidden" : "Not found" });
    };
  };
  // The stored token is write-only: it never follows a connection to a new
  // URL, or an admin session could send it to a server of its choosing.
  const URL_NEEDS_TOKEN = "Changing the Admin API URL requires entering the token again";
  const sameUrl = (a: string, b: string) => a.replace(/\/+$/, "") === b.replace(/\/+$/, "");

  const nodeInfo = async (client: KyoruxClient, actor: string) => {
    const root = await client.get<NodeRoot>("/", actor);
    const c = root.configuration;
    const adminAuth = c.kyorux_admin_auth === true;
    return {
      root,
      info: {
        version: root.version, hostname: root.hostname, nodeId: root.node_id,
        mode: await detectMode(client, c, actor),
        tokenRole: await probeTokenRole(client, actor, adminAuth),
        adminAuth,
      },
    };
  };
  const kyoruxFailure = (req: FastifyRequest, reply: FastifyReply, err: unknown) => {
    req.log.warn({ err }, "Kyorux Admin API call failed");
    if (err instanceof KyoruxRedirectError) return reply.code(err.status).send({ message: err.message });
    const status = err instanceof KyoruxError ? err.status : 0;
    return reply.code(502).send({ message: status === 401 || status === 403 ? "Kyorux rejected the connection's Admin API token" : "Kyorux Admin API unreachable" });
  };

  app.get("/api/connections", { preHandler: requireRole("viewer") }, async (req, reply) => {
    const list = await connections.list();
    if (!scoped) return { data: list };
    reply.header("Cache-Control", "no-store");
    const roles = await connectionRoles(db, req.session!, config.oidc);
    return { data: list.filter(({ id }) => roles.has(id)).map((connection) =>
      ({ ...connection, effectiveRole: roles.get(connection.id)! })) };
  });
  app.get("/api/connection-settings", { preHandler: requireRole("admin") }, async () => ({ data: await connections.list() }));
  registerConnectionGrantRoutes(app, db, config, connections, requireRole);

  app.post("/api/connections", { preHandler: requireRole("admin") }, async (req, reply) => {
    const body = ConnectionBody.safeParse(req.body);
    if (!body.success) return reply.code(400).send({ message: "Invalid request", issues: body.error.issues.map((i) => i.path.join(".")) });
    try {
      const created = await connections.create(body.data as ConnectionInput);
      await audit(db, req.session!.user, "connection.created", { id: created.id, name: created.name, url: created.url, env: created.env }, req.ip);
      return reply.code(201).send(created);
    } catch (err) {
      if ((err as { code?: string }).code === "23505") return reply.code(409).send({ message: "A connection with that name already exists" });
      throw err;
    }
  });

  app.patch("/api/connections/:id", { preHandler: requireRole("admin") }, async (req, reply) => {
    const params = IdParam.safeParse(req.params);
    const body = ConnectionBody.safeParse(req.body);
    if (!params.success || !body.success) return reply.code(400).send({ message: "Invalid request" });
    const existing = await connections.get(params.data.id);
    if (!existing) return reply.code(404).send({ message: "Not found" });
    if (existing.hasToken && body.data.token === undefined && !sameUrl(existing.url, body.data.url)) {
      return reply.code(400).send({ message: URL_NEEDS_TOKEN });
    }
    try {
      const updated = await connections.update(params.data.id, body.data as ConnectionInput);
      if (!updated) return reply.code(404).send({ message: "Not found" });
      await audit(db, req.session!.user, "connection.updated", {
        id: updated.id, name: updated.name, url: updated.url, env: updated.env,
        tokenChanged: body.data.token !== undefined, caChanged: body.data.caPem !== undefined,
      }, req.ip);
      return reply.send(updated);
    } catch (err) {
      if ((err as { code?: string }).code === "23505") return reply.code(409).send({ message: "A connection with that name already exists" });
      throw err;
    }
  });

  app.delete("/api/connections/:id", { preHandler: requireRole("admin") }, async (req, reply) => {
    const params = IdParam.safeParse(req.params);
    if (!params.success) return reply.code(400).send({ message: "Invalid request" });
    const existing = await connections.get(params.data.id);
    if (!existing || !(await connections.remove(params.data.id))) return reply.code(404).send({ message: "Not found" });
    await audit(db, req.session!.user, "connection.deleted", { id: existing.id, name: existing.name }, req.ip);
    return reply.code(204).send();
  });

  // Try a connection before saving it. Admin only: it makes the backend call
  // the given URL (the same trust as creating the connection).
  // On an edit (/:id/test), an omitted token means the stored one.
  const testHandler = async (req: FastifyRequest, reply: FastifyReply) => {
    const body = ConnectionBody.safeParse(req.body);
    const params = IdParam.safeParse(req.params);
    const respond = async (status: number, result: unknown) => {
      await audit(db, req.session!.user, "connection.test", {
        ...(params.success && { connection: { id: params.data.id } }),
        ...(body.success && { url: body.data.url, name: body.data.name }), status,
      }, req.ip);
      return reply.code(status).send(result);
    };
    if (!body.success || (req.params && Object.keys(req.params as object).length > 0 && !params.success)) {
      return respond(400, { message: "Invalid request" });
    }
    let token = body.data.token ?? null;
    if (params.success && body.data.token === undefined) {
      const existing = await connections.storedTarget(params.data.id);
      if (!existing) return respond(404, { message: "Not found" });
      if (!sameUrl(existing.url, body.data.url)) return respond(400, { message: URL_NEEDS_TOKEN });
      token = existing.token;
    }
    let client: KyoruxClient | undefined;
    try {
      const url = await config.gatewayPolicy.validate(body.data.url);
      client = createKyoruxClient({ url, token, tlsInsecure: body.data.tlsInsecure, caPem: body.data.caPem ?? null }, config.gatewayPolicy);
      return respond(200, (await nodeInfo(client, req.session!.user.email)).info);
    } catch (err) {
      if (err instanceof GatewayUrlError) return respond(400, { message: err.message });
      if (err instanceof KyoruxRedirectError) return respond(err.status, { message: err.message });
      return respond(502, { message: "Gateway connection test failed" });
    } finally {
      await client?.close();
    }
  };
  const testLimit = { preHandler: requireRole("admin"), config: { rateLimit: { max: 20, timeWindow: "1 minute" } } };
  app.post("/api/connections/test", testLimit, testHandler);
  app.post("/api/connections/:id/test", scoped
    ? { ...testLimit, preHandler: [testLimit.preHandler, requireConnectionRole("viewer")] }
    : testLimit, testHandler);

  app.get("/api/connections/:id/dashboard", { preHandler: requireConnectionRole("viewer") }, async (req, reply) => {
    const params = IdParam.safeParse(req.params);
    if (!params.success) return reply.code(400).send({ message: "Invalid request" });
    const found = await connections.client(params.data.id);
    if (!found) return reply.code(404).send({ message: "Not found" });
    const { connection, client } = found;
    const actor = req.session!.user.email;
    try {
      const { root, info } = await nodeInfo(client, actor);
      const status = await client.get<{ database?: { reachable: boolean }; server?: Record<string, number> }>("/status", actor);
      const counts = Object.fromEntries(await Promise.all(ENTITIES.map(async (e) => [e, await countEntities(client, e, actor)] as const)));
      const c = root.configuration;
      return reply.send({
        connection: { id: connection.id, name: connection.name, env: connection.env, readOnly: connection.readOnly },
        node: { version: info.version, hostname: info.hostname, nodeId: info.nodeId },
        mode: info.mode,
        tokenRole: info.tokenRole,
        // Writes need a writable mode, a writable token and a connection not marked read-only.
        writable: req.gatewayRole !== "viewer" && !connection.readOnly && info.tokenRole !== "ro" && (info.mode === "db" || info.mode === "control_plane"),
        database: { reachable: status.database?.reachable ?? null },
        server: status.server ?? {},
        kyorux: {
          adminAuth: c.kyorux_admin_auth ?? null,
          adminExposure: c.kyorux_admin_exposure ?? null,
          credentialEncryption: c.kyorux_credential_encryption ?? null,
          credentialEncryptionMode: c.kyorux_credential_encryption_mode ?? null,
        },
        plugins: Object.keys(root.plugins.available_on_server).length,
        counts,
      });
    } catch (err) {
      return kyoruxFailure(req, reply, err);
    }
  });

  registerEntityRoutes(app, { db, pluginPolicy: config.pluginPolicy, connections, requireRole, requireConnectionRole, kyoruxFailure });
  registerOpenApiImportRoutes(app, { db, connections, requireConnectionRole, nodeInfo, kyoruxFailure });
  registerAuditRoutes(app, { db, pluginPolicy: config.pluginPolicy, requireRole });
  registerMetricsRoutes(app, { db, connections, requireRole, requireConnectionRole, kyoruxFailure });

  if (config.staticDir) {
    await app.register(fastifyStatic, { root: config.staticDir, wildcard: false });
    app.setNotFoundHandler((req, reply) =>
      req.method === "GET" && !req.url.startsWith("/api/") ? reply.sendFile("index.html") : reply.code(404).send({ message: "Not found" }));
  }

  return app;
}
