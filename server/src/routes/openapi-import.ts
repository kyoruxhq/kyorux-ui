import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";
import type { Queryable, Role } from "../lib/auth.js";
import type { Connection, Connections } from "../lib/connections.js";
import type { Db } from "../lib/db.js";
import { adminPath, isEntityKey, nextOffset } from "../lib/entities.js";
import { KyoruxError, KyoruxRedirectError, type KyoruxClient, type Mode, type TokenRole } from "../lib/kyorux.js";
import { compareMatchers, importedRoute, parseOpenApi, parseUpstream, upstreamPath, type OpenApiOperation } from "../lib/openapi.js";
import { writeBlocked, writeEntity } from "./entities.js";

const MAX_DOCUMENT_BYTES = 8 * 1024 * 1024;
// The JSON body also carries the target and selected operations.
const MAX_IMPORT_BODY_BYTES = MAX_DOCUMENT_BYTES + 1024 * 1024;
const MaxSelection = z.array(z.string().max(540)).min(1).max(256);
const ImportTarget = z.discriminatedUnion("kind", [
  z.strictObject({ kind: z.literal("existing"), id: z.uuid() }),
  z.strictObject({ kind: z.literal("new"), name: z.string().trim().max(100).refine(isEntityKey), url: z.string().trim().max(2048) }),
]);
const PreviewBody = z.strictObject({ document: z.unknown(), target: ImportTarget.optional() });
const SelectionBody = z.strictObject({ document: z.unknown(), target: ImportTarget, selected: MaxSelection });
const Params = z.object({ id: z.uuid() });

type Target = z.infer<typeof ImportTarget>;
type Parsed = ReturnType<typeof parseOpenApi>;
type Upstream = ReturnType<typeof parseUpstream>;
type RouteBody = ReturnType<typeof importedRoute>;
type Entity = Record<string, unknown> & { id: string; name?: string | null };
type PlanStatus = "create" | "skip" | "conflict";
type PlanService = { id?: string; name: string | null; upstream: Upstream; status: PlanStatus; message?: string };
type PlanOperation = {
  key: string; method: string; path: string; backendPath: string | null;
  status: PlanStatus | "unsupported" | "needs-target"; message?: string; body?: RouteBody;
};
type ResultStatus = "created" | "skipped" | "failed" | "pending";
type Result = { entity: "services" | "routes"; key: string; name: string; status: ResultStatus; message?: string };
type Deps = {
  db: Db;
  connections: Connections;
  requireConnectionRole: (min: Role) => (req: FastifyRequest, reply: FastifyReply) => Promise<unknown>;
  nodeInfo: (client: KyoruxClient, actor: string) => Promise<{ info: { mode: Mode; tokenRole: TokenRole } }>;
  kyoruxFailure: (req: FastifyRequest, reply: FastifyReply, err: unknown) => FastifyReply;
};

class ImportError extends Error {
  constructor(readonly status: number, message: string) { super(message); }
}

function upstreamUrl({ protocol, host, port, path }: Upstream) {
  const address = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  const portSuffix = port === (protocol === "https" ? 443 : 80) ? "" : `:${port}`;
  return `${protocol}://${address}${portSuffix}${path}`;
}

function serviceUpstream(service: Entity): Upstream {
  const { protocol, host, port, path } = service;
  if ((protocol !== "http" && protocol !== "https") || typeof host !== "string" || typeof port !== "number") {
    throw new ImportError(400, "Choose an HTTP or HTTPS Service.");
  }
  return { protocol, host, port, path: typeof path === "string" && path ? path : "/" };
}

async function findEntity(client: KyoruxClient, actor: string, entity: "services" | "routes", id: string) {
  const path = adminPath({ entity, id });
  if (!path) throw new ImportError(400, "Invalid entity identifier.");
  const res = await client.request<Entity>("GET", path, actor);
  if (res.status === 404) return null;
  if (res.status !== 200 || typeof res.body?.id !== "string") throw new KyoruxError(`Cannot read ${entity}`, res.status);
  return res.body;
}

async function planService(client: KyoruxClient, actor: string, target: Target): Promise<PlanService> {
  if (target.kind === "existing") {
    const service = await findEntity(client, actor, "services", target.id);
    if (!service) throw new ImportError(404, "The selected Service no longer exists.");
    const data = { id: service.id, name: service.name ?? null, upstream: serviceUpstream(service) };
    return service.enabled === false ? { ...data, status: "conflict", message: "The selected Service is disabled." }
      : { ...data, status: "skip" };
  }
  let upstream: Upstream;
  try { upstream = parseUpstream(target.url); }
  catch (err) { throw new ImportError(400, (err as Error).message); }
  const data = { name: target.name, upstream };
  const current = await findEntity(client, actor, "services", target.name);
  if (!current) return { ...data, status: "create" };
  const matches = current.enabled !== false && (current.protocol === "http" || current.protocol === "https")
    && upstreamUrl(serviceUpstream(current)) === upstreamUrl(upstream);
  return matches ? { ...data, id: current.id, status: "skip" }
    : { ...data, status: "conflict", message: "A Service with this name has different settings. Choose the existing Service or use another name." };
}

async function allRoutes(client: KyoruxClient, actor: string): Promise<Entity[]> {
  const routes: Entity[] = [];
  const seen = new Set<string>();
  let offset: string | null = null;
  do {
    const query = new URLSearchParams({ size: "1000" });
    if (offset) query.set("offset", offset);
    const page: { data: Entity[]; next?: unknown } = await client.get(`/routes?${query}`, actor);
    if (!Array.isArray(page?.data)) throw new KyoruxError("Invalid route list from gateway", 502);
    routes.push(...page.data);
    offset = nextOffset(page.next);
    if ((page.next && !offset) || (offset && seen.has(offset))) throw new KyoruxError("Invalid route page cursor from gateway", 502);
    if (offset) seen.add(offset);
  } while (offset);
  return routes;
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];
}

function restricted(route: Entity): boolean {
  return [route.hosts, route.snis, route.sources, route.destinations].some((value) => Array.isArray(value) && value.length > 0)
    || Boolean(route.headers && Object.keys(route.headers).length) || Boolean(route.expression);
}

function linkedService(route: Entity) {
  return (route.service as { id?: string } | null)?.id;
}

function equivalent(route: Entity, body: RouteBody, service: PlanService) {
  const protocols = strings(route.protocols);
  const methods = strings(route.methods);
  const paths = strings(route.paths);
  return service.id !== undefined && linkedService(route) === service.id && !restricted(route)
    && (protocols.length === 0 || protocols.length === 2 && protocols.includes("http") && protocols.includes("https"))
    && methods.length === 1 && methods[0] === body.methods[0]
    && paths.length === 1 && paths[0] === body.paths[0]
    && route.strip_path === false && (route.path_handling ?? "v0") === body.path_handling
    && route.regex_priority === body.regex_priority;
}

function overlapsPrefix(prefix: string, publicPath: string) {
  const segments = publicPath.split("/");
  const parts = prefix.split("/");
  return parts.length <= segments.length && parts.every((part, index) => {
    const segment = segments[index]!;
    return segment.startsWith("{") ? part !== "" || index === parts.length - 1
      : index === parts.length - 1 ? segment.startsWith(part) : segment === part;
  });
}

function clashes(route: Entity, operation: OpenApiOperation, service: PlanService) {
  const protocols = strings(route.protocols);
  if (protocols.length && !protocols.includes("http") && !protocols.includes("https")) return false;
  const methods = strings(route.methods);
  if (methods.length && !methods.includes(operation.method)) return false;
  const paths = strings(route.paths);
  if (paths.length === 0) return true;
  return paths.some((path) => {
    if (!path.startsWith("~")) return overlapsPrefix(path, operation.path);
    const relation = compareMatchers(operation.matcher!, path);
    if (relation === "disjoint") return false;
    const existingPriority = route.regex_priority;
    // Both operations can coexist on the same Service when the exact path wins.
    if (service.id !== undefined && linkedService(route) === service.id && !restricted(route)
      && methods.length === 1 && paths.length === 1
      && typeof existingPriority === "number" && route.strip_path === false && (route.path_handling ?? "v0") === "v0"
      && (relation === "narrower" && operation.priority > existingPriority
        || relation === "broader" && operation.priority < existingPriority)) return false;
    return true;
  });
}

function planOperation(operation: OpenApiOperation, service: PlanService | null, routes: Entity[]): PlanOperation {
  const { key, method, path, matcher, message } = operation;
  const data = { key, method, path, backendPath: service ? upstreamPath(service.upstream.path, path) : null };
  if (matcher === null) return { ...data, status: "unsupported", ...(message ? { message } : {}) };
  if (!service) return { ...data, status: "needs-target" };
  const body = importedRoute(service.name ?? service.id!, operation);
  let found = false;
  for (const route of routes) {
    if (equivalent(route, body, service)) { found = true; continue; }
    if (route.name === body.name || clashes(route, operation, service)) {
      return { ...data, body, status: "conflict", message: `Conflicts with route ${route.name ?? route.id}.` };
    }
  }
  return { ...data, body, status: found ? "skip" : "create" };
}

function exportConfig(service: PlanService, operations: PlanOperation[]) {
  const routes = operations.filter((operation) => operation.status === "create").map((operation) => operation.body!);
  return service.id ? { _format_version: "3.0", routes: routes.map((route) => ({ ...route, service: service.name ?? service.id })) }
    : { _format_version: "3.0", services: [{ name: service.name, ...service.upstream, routes }] };
}

function gatewayMessage(body: Record<string, unknown>, fallback: string) {
  return typeof body?.message === "string" ? body.message.slice(0, 1000) : fallback;
}

async function validateEntity(client: KyoruxClient, actor: string, entity: "services" | "routes", body: Record<string, unknown>) {
  const res = await client.request<Record<string, unknown>>("POST", `/schemas/${entity}/validate`, actor, body);
  if (res.status === 400) throw new ImportError(400, gatewayMessage(res.body, `The gateway rejected the ${entity} schema.`));
  if (res.status === 403) throw new ImportError(403, "The connection's Admin API token is read-only.");
  if (res.status !== 200) throw new KyoruxError(`Cannot validate ${entity}`, res.status);
}

async function applyImport(db: Queryable, req: FastifyRequest, connection: Connection, client: KyoruxClient,
  service: PlanService, operations: PlanOperation[]) {
  const actor = req.session!.user.email;
  const serviceBody = { name: service.name, ...service.upstream };
  if (service.status === "create") await validateEntity(client, actor, "services", serviceBody);
  for (const operation of operations) {
    if (operation.status === "create") await validateEntity(client, actor, "routes", operation.body!);
  }

  const create = async (result: Result, body: Record<string, unknown>, findEquivalent: () => Promise<Entity | null>) => {
    try {
      const { res, ok } = await writeEntity(db, req, connection, client, "POST", { entity: result.entity }, body);
      if (ok && typeof res.body?.id === "string") return { id: res.body.id, result: { ...result, status: "created" as const } };
      if (res.status === 409) {
        const existing = await findEquivalent();
        if (existing) return { id: existing.id, result: { ...result, status: "skipped" as const } };
      }
      return { result: { ...result, status: "failed" as const,
        message: res.status < 500 ? gatewayMessage(res.body, `Gateway returned HTTP ${res.status}.`) : `Gateway returned HTTP ${res.status}.` } };
    } catch (err) {
      req.log.warn({ err, entity: result.entity }, "OpenAPI import entity create failed");
      return { result: { ...result, status: "failed" as const,
        message: err instanceof KyoruxRedirectError ? err.message : "Could not complete the gateway write. Retry to check for existing entities." } };
    }
  };

  const serviceResult: Result = { entity: "services", key: "service", name: service.name ?? service.id!, status: "skipped" };
  const results: Result[] = [serviceResult];
  if (service.status === "create") {
    const created = await create(serviceResult, serviceBody, async () => {
      const existing = await planService(client, actor, { kind: "new", name: service.name!, url: upstreamUrl(service.upstream) });
      return existing.status === "skip" && existing.id ? { id: existing.id } : null;
    });
    results[0] = created.result;
    if (created.id) service.id = created.id;
  }
  let paused = !service.id;
  for (const operation of operations) {
    const body = operation.body!;
    const result: Result = { entity: "routes", key: operation.key, name: body.name, status: "skipped" };
    if (operation.status === "skip") results.push(result);
    else if (paused) results.push({ ...result, status: "pending", message: "A previous entity could not be created." });
    else {
      const created = await create(result, { ...body, service: { id: service.id } }, async () => {
        const existing = await findEntity(client, actor, "routes", body.name);
        return existing && equivalent(existing, body, service) ? existing : null;
      });
      results.push(created.result);
      paused = created.result.status === "failed";
    }
  }
  return { results };
}

async function withImportLock<T>(db: Db, connectionId: string, run: (db: Queryable) => Promise<T>): Promise<T> {
  // Hold a session lock so each audit entry commits even if a later gateway write fails.
  const owner = await db.connect();
  const key = `kyui-openapi-import:${connectionId}`;
  let acquired: boolean | undefined;
  try {
    const lock = await owner.query<{ ok: boolean }>("SELECT pg_try_advisory_lock(hashtext($1)) AS ok", [key]);
    acquired = lock.rows[0]?.ok === true;
    if (!acquired) throw new ImportError(409, "Another OpenAPI import is in progress on this connection. Retry shortly.");
    return await run(owner);
  } finally {
    const reusable = acquired === false || (acquired && await owner.query<{ ok: boolean }>(
      "SELECT pg_advisory_unlock(hashtext($1)) AS ok", [key],
    ).then(({ rows }) => rows[0]?.ok === true, () => false));
    owner.release(!reusable);
  }
}

export function registerOpenApiImportRoutes(app: FastifyInstance, deps: Deps): void {
  const { db, connections, requireConnectionRole, nodeInfo, kyoruxFailure } = deps;
  const handler = (action: "preview" | "apply" | "export") => async (req: FastifyRequest, reply: FastifyReply) => {
    const params = Params.safeParse(req.params);
    const parsedBody = (action === "preview" ? PreviewBody : SelectionBody).safeParse(req.body);
    if (!params.success || !parsedBody.success) return reply.code(400).send({ message: "Provide a valid import request and select at most 256 operations." });
    const { document, target } = parsedBody.data;
    let documentBytes: number;
    try { documentBytes = Buffer.byteLength(JSON.stringify(document) ?? ""); }
    catch { return reply.code(400).send({ message: "The OpenAPI JSON document is too deeply nested." }); }
    if (documentBytes > MAX_DOCUMENT_BYTES) {
      return reply.code(413).send({ message: "The OpenAPI JSON document exceeds 8 MiB." });
    }
    let parsed: Parsed;
    try { parsed = parseOpenApi(document); }
    catch (err) { return reply.code(400).send({ message: (err as Error).message }); }

    const found = await connections.client(params.data.id);
    if (!found) return reply.code(404).send({ message: "Not found" });
    const { client, connection } = found;
    const user = req.session!.user;
    if (action === "apply" && writeBlocked(req, reply, connection)) return reply;

    try {
      const { info } = await nodeInfo(client, user.email);
      const canExport = info.mode === "dbless" || info.mode === "kic";
      const canApply = !canExport && info.tokenRole !== "ro" && !connection.readOnly && (req.gatewayRole ?? user.role) !== "viewer";
      if (action === "apply" && !canApply) {
        if (canExport) throw new ImportError(409, "This gateway uses declarative configuration. Download the import to deploy it through your existing workflow.");
        throw new ImportError(403, "The connection's Admin API token is read-only.");
      }
      if (action === "export" && !canExport) throw new ImportError(409, "This connection supports direct import.");

      const run = async (writeDb: Queryable) => {
        const service = target ? await planService(client, user.email, target) : null;
        const routes = service ? await allRoutes(client, user.email) : [];
        const operations = parsed.operations.map((operation) => planOperation(operation, service, routes));
        const preview = {
          suggestedName: parsed.suggestedName, suggestedUrl: parsed.serverUrl, warnings: parsed.warnings,
          service: service ? { name: service.name, upstreamUrl: upstreamUrl(service.upstream), status: service.status, message: service.message } : null,
          operations: operations.map(({ body, ...operation }) => operation), mode: info.mode, canApply, canExport,
        };
        if (action === "preview") return { status: 200, body: preview };
        const selected = new Set(("selected" in parsedBody.data ? parsedBody.data.selected : []) as string[]);
        const chosen = operations.filter((operation) => selected.has(operation.key));
        if (chosen.length !== selected.size || chosen.some((operation) => operation.status === "unsupported")) {
          throw new ImportError(400, "Select supported operations from the uploaded document.");
        }
        if (!service || service.status === "conflict" || chosen.some((operation) => operation.status === "conflict")) {
          return { status: 409, body: { message: "Resolve the selected import conflicts and review the preview again.", preview } };
        }
        return { status: 200, body: action === "export" ? exportConfig(service, chosen) : await applyImport(writeDb, req, connection, client, service, chosen) };
      };

      const result = action === "apply" ? await withImportLock(db, connection.id, run) : await run(db);
      return reply.code(result.status).send(result.body);
    } catch (err) {
      if (err instanceof ImportError) return reply.code(err.status).send({ message: err.message });
      return kyoruxFailure(req, reply, err);
    }
  };

  const base = "/api/connections/:id/openapi-import";
  app.post(`${base}/preview`, { bodyLimit: MAX_IMPORT_BODY_BYTES, preHandler: requireConnectionRole("viewer") }, handler("preview"));
  app.post(`${base}/apply`, { bodyLimit: MAX_IMPORT_BODY_BYTES, preHandler: requireConnectionRole("editor") }, handler("apply"));
  app.post(`${base}/export`, { bodyLimit: MAX_IMPORT_BODY_BYTES, preHandler: requireConnectionRole("viewer") }, handler("export"));
}
