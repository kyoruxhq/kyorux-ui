import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import Fastify, { type FastifyInstance } from "fastify";
import { loadConfig } from "../src/config.js";
import { createDb, migrate, type Db } from "../src/lib/db.js";
import { bootstrapAdmin, hashPassword } from "../src/lib/auth.js";
import { Connections } from "../src/lib/connections.js";
import { REDACTED } from "../src/lib/entities.js";
import { buildApp, SESSION_COOKIE } from "../src/app.js";
import { readFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { describeCert } from "../src/lib/certs.js";
import { MetricsCollector } from "../src/lib/collector.js";

const PEM = (f: string) => readFileSync(new URL(`./fixtures/${f}`, import.meta.url), "utf8");

const DB_URL = process.env.KYUI_TEST_DATABASE_URL ?? "postgres://kyui:kyui@127.0.0.1:55432/kyui_test";
const ADMIN = { email: "admin@example.test", password: "admin-password-123" };

// Kong's session plugin: the gateway generates a random default for the encrypted secret.
const SESSION_SCHEMA = { fields: [{ config: { type: "record", fields: [
  { secret: { type: "string", encrypted: true, referenceable: true, default: "generated-session-secret" } },
  { cookie_name: { type: "string", default: "session" } },
] } }] };

// ---- A small in-memory Admin API.
type Doc = Record<string, unknown> & { id: string };
let store: Record<string, Map<string, Doc>>;
let seen: { method: string; url: string; body: unknown; actor: unknown }[];
let readOnlyToken: boolean;
let dbLess: boolean;
let failValidation: boolean;
let failRouteCreate: boolean;
let fake: FastifyInstance;
let db: Db;
let connId = "";
let seq = 0;
let marks: Record<string, string> = {};
/** What the fake gateway serves on /metrics: status 404 = plugin not loaded. */
let metricsText = "";
let metricsStatus = 200;

const SECRET_PLUGIN_SCHEMA = { fields: [{ config: { type: "record", fields: [
  { api_key: { type: "string", encrypted: true } },
  { nested: { type: "record", fields: [{ password: { type: "string", encrypted: true } }, { user: { type: "string" } }] } },
  { url: { type: "string" } },
] } }] };

function reset() {
  seq = 0;
  marks = {};
  metricsText = "";
  metricsStatus = 200;
  readOnlyToken = false;
  dbLess = false;
  failValidation = false;
  failRouteCreate = false;
  seen = [];
  store = {
    services: new Map([["s1", { id: "s1", name: "orders", host: "orders.internal" }], ["s2", { id: "s2", name: "billing", host: "billing.internal" }]]),
    certificates: new Map([["c1", { id: "c1", cert: "-----BEGIN CERTIFICATE-----", key: "-----BEGIN PRIVATE KEY-----secret", key_alt: null }]]),
    "key-auths": new Map([["k1", { id: "k1", key: "super-secret-key", consumer: { id: "u1" } }]]),
    plugins: new Map([
      ["p1", { id: "p1", name: "secret-plugin", config: { api_key: "abc123", nested: { password: "pw", user: "bob" }, url: "https://x.test" } }],
      ["p2", { id: "p2", name: "broken", config: { token: "t0ps3cret" } }],
    ]),
    targets: new Map([["t1", { id: "t1", target: "10.0.0.1:80", upstream: { id: "up1" } }]]),
  };
}

beforeAll(async () => {
  fake = Fastify();
  fake.addHook("preHandler", async (req, reply) => {
    seen.push({ method: req.method, url: req.url, body: req.body, actor: req.headers["x-kyorux-actor"] });
    if (readOnlyToken && req.method !== "GET") return reply.code(403).send({ message: "Forbidden" });
  });
  fake.get("/schemas/plugins/:name", async (req, reply) => {
    const { name } = req.params as { name: string };
    if (name === "secret-plugin") return SECRET_PLUGIN_SCHEMA;
    if (name === "session") return SESSION_SCHEMA;
    if (name === "request-transformer" || name === "response-transformer") {
      return { fields: [{ config: { type: "record", fields: [{ add: { type: "record", fields: [
        { body: { type: "array", default: ["hidden-default"] } },
        { json: { type: "array", default: ["hidden-default"] } },
        { uri: { type: "string", default: "hidden-default" } },
        { querystring: { type: "array", default: ["hidden-default"] } },
      ] } }] } }] };
    }
    if (name === "legacy" || name === "pre-function") return { fields: [{ config: { type: "record", fields: [
      { pin: { type: "string", referenceable: true, default: "hidden-pin" } },
      { accessToken: { type: "string", default: "hidden-default" } },
      { nested: { type: "record", default: { passwd: "hidden-nested" } } },
      { auth_methods: { type: "set", default: ["bearer"] } },
      { max_token_size: { type: "integer", default: 16384 } },
      { unauth_redirect_methods: { type: "set", default: ["GET", "HEAD"] } },
      { records: { type: "array", elements: { type: "record", fields: [{ value: { encrypted: true } }] } } },
      { options: { type: "map", values: { referenceable: true } } },
    ] } }] };
    return reply.code(500).send({ message: "boom" });
  });
  fake.get("/", async () => ({ configuration: { database: dbLess ? "off" : "postgres", kyorux_admin_auth: true },
    plugins: { available_on_server: { "key-auth": {}, cors: {}, "my-custom": {} } } }));
  fake.post("/schemas/:name/validate", async (req, reply) => {
    if (failValidation && (req.params as { name: string }).name === "routes") {
      return reply.code(400).send({ message: "The router rejected the path." });
    }
    return { message: "Schema validation successful." };
  });
  fake.get("/schemas/:name", async (req) => ({ fields: [{ name: { type: "string" } }], schema: (req.params as { name: string }).name }));
  const list = (coll: string, size: number, offset?: string, tag?: string) => {
    const all = [...(store[coll] ?? new Map()).values()].filter((row) => !tag || (Array.isArray(row.tags) && row.tags.includes(tag)));
    const start = offset ? Number(offset) : 0;
    const page = all.slice(start, start + size);
    return { data: page, next: start + size < all.length ? `/${coll}?offset=${start + size}&size=${size}` : null };
  };
  fake.get("/:coll", async (req) => {
    const q = req.query as { size?: string; offset?: string; tags?: string };
    return list((req.params as { coll: string }).coll, Number(q.size ?? 100), q.offset, q.tags);
  });
  fake.get("/upstreams/:u/targets", async (req) => ({
    data: [...store.targets!.values()].filter((t) => (t.upstream as { id: string }).id === (req.params as { u: string }).u), next: null,
  }));
  fake.get("/metrics", async (_req, reply) => reply.code(metricsStatus).type("text/plain").send(metricsText));
  fake.get("/upstreams/:u/health", async (req) => {
    if ((req.query as { balancer_health?: string }).balancer_health === "1") return { data: { health: "HEALTHY" } };
    return { data: [...store.targets!.values()].map((t) => ({ ...t, health: marks[t.id] ?? "HEALTHY", data: { addresses: [{ ip: "10.0.0.1", port: 80, health: "HEALTHY" }] } })), next: null };
  });
  fake.put("/upstreams/:u/targets/:t/:state", async (req, reply) => {
    const { t, state } = req.params as { t: string; state: string };
    if (!store.targets!.has(t)) return reply.code(404).send({ message: "Not found" });
    marks[t] = state.toUpperCase();
    return reply.code(204).send();
  });
  fake.get("/:coll/:id", async (req, reply) => {
    const { coll, id } = req.params as { coll: string; id: string };
    return store[coll]?.get(id) ?? [...(store[coll]?.values() ?? [])].find((item) => item.name === id)
      ?? reply.code(404).send({ message: "Not found" });
  });
  fake.post("/:coll", async (req, reply) => {
    const { coll } = req.params as { coll: string };
    const body = req.body as Record<string, unknown>;
    if (body.name === "taken") return reply.code(409).send({ message: "UNIQUE violation detected on '{name=\"taken\"}'" });
    if (typeof body.name === "string" && [...(store[coll]?.values() ?? [])].some((item) => item.name === body.name)) {
      return reply.code(409).send({ message: "Name already exists." });
    }
    if (body.host === "") return reply.code(400).send({ message: "schema violation (host: required field missing)", fields: { host: "required field missing" } });
    if (failRouteCreate && coll === "routes" && String(body.paths).includes("[^#?/]+")) return reply.code(500).send({ message: "Route store unavailable." });
    const doc = { id: coll === "services" || coll === "routes" ? randomUUID() : `new${++seq}`, ...body };
    (store[coll] ??= new Map()).set(doc.id, doc);
    return reply.code(201).send(doc);
  });
  fake.post("/consumers/:c/key-auth", async (req, reply) => {
    const doc = { id: `new${++seq}`, ...(req.body as object), consumer: { id: (req.params as { c: string }).c } };
    store["key-auths"]!.set(doc.id, doc);
    return reply.code(201).send(doc);
  });
  fake.get("/consumers/:c/key-auth/:id", async (req, reply) => {
    const { id } = req.params as { id: string };
    return store["key-auths"]!.get(id) ?? reply.code(404).send({ message: "Not found" });
  });
  fake.post("/consumers/:c/basic-auth", async (req, reply) =>
    reply.code(201).send({ id: `new${++seq}`, username: "u", password: "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8", consumer: { id: (req.params as { c: string }).c } }));
  fake.patch("/:coll/:id", async (req, reply) => {
    const { coll, id } = req.params as { coll: string; id: string };
    const cur = store[coll]?.get(id);
    if (!cur) return reply.code(404).send({ message: "Not found" });
    const body = req.body as Record<string, unknown>;
    const next: Doc = { ...cur, ...body, id };
    if (body.config && cur.config) next.config = { ...(cur.config as object), ...(body.config as object) };
    store[coll]!.set(id, next);
    return next;
  });
  fake.delete("/:coll/:id", async (req, reply) => {
    const { coll, id } = req.params as { coll: string; id: string };
    store[coll]?.delete(id);
    return reply.code(204).send();
  });
  await fake.listen({ port: 0, host: "127.0.0.1" });

  db = createDb(DB_URL);
  await db.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public;");
  await migrate(db);
});

afterAll(async () => {
  await fake.close();
  await db.end();
});

const cfg = (overrides = {}) => loadConfig({
  KYUI_DATABASE_URL: DB_URL,
  KYUI_COOKIE_SECURE: "false",
  KYUI_KYORUX_URL: `http://127.0.0.1:${(fake.server.address() as { port: number }).port}`,
  KYUI_KYORUX_TOKEN: "console-token-0123456789abcdefghijklmnop",
  KYUI_MASTER_KEY: Buffer.alloc(32, 7).toString("base64"),
  ...overrides,
});

beforeEach(async () => {
  reset();
  await db.query("TRUNCATE users, sessions, audit, connections CASCADE");
  await bootstrapAdmin(db, ADMIN);
  const c = cfg();
  await new Connections(db, c.masterKey, c.gatewayPolicy).bootstrap({ ...c.bootstrapConnection!, readOnly: false });
  connId = (await db.query("SELECT id FROM connections")).rows[0].id;
});

type S = { a: FastifyInstance; cookie: string; csrf: string };
async function as(role: "viewer" | "editor" | "admin", connectionScopedAccess = false, overrides = {}): Promise<S> {
  const c = { ...cfg(overrides), connectionScopedAccess };
  const a = await buildApp({ config: c, db, connections: new Connections(db, c.masterKey, c.gatewayPolicy) });
  let email = ADMIN.email, password = ADMIN.password;
  if (role !== "admin") {
    email = `${role}@example.test`; password = `${role}-password-1`;
    await db.query("INSERT INTO users (email, password_hash, role) VALUES ($1, $2, $3)", [email, await hashPassword(password), role]);
  }
  const res = await a.inject({ method: "POST", url: "/api/auth/login", payload: { email, password } });
  return { a, cookie: res.cookies.find((x) => x.name === SESSION_COOKIE)!.value, csrf: res.json().csrfToken };
}
const get = (s: S, path: string) => s.a.inject({ method: "GET", url: `/api/connections/${connId}${path}`, cookies: { [SESSION_COOKIE]: s.cookie } });
const send = (s: S, method: "POST" | "PATCH" | "DELETE", path: string, payload?: object, headers: Record<string, string> = {}) =>
  s.a.inject({ method, url: `/api/connections/${connId}${path}`, cookies: { [SESSION_COOKIE]: s.cookie },
    headers: { "x-csrf-token": s.csrf, ...headers }, ...(payload === undefined ? {} : { payload }) });
const toKong = () => seen.filter((r) => !r.url.startsWith("/schemas/"));
const lastAudit = async () => (await db.query("SELECT action, user_email, detail FROM audit WHERE action LIKE 'entity.%' ORDER BY id DESC LIMIT 1")).rows[0];

describe("entities: reading", () => {
  it("lists with paging, returning only the offset (never an Admin API URL)", async () => {
    const s = await as("viewer");
    const p1 = await get(s, "/entities/services?size=1");
    expect(p1.statusCode).toBe(200);
    expect(p1.json()).toEqual({ data: [{ id: "s1", name: "orders", host: "orders.internal" }], next: "1" });
    const p2 = await get(s, "/entities/services?size=1&offset=1");
    expect(p2.json().data[0].id).toBe("s2");
    expect(p2.json().next).toBeNull();
    expect(seen.at(-1)!.url).toBe("/services?size=1&offset=1");
  });

  it("masks secrets: certificate keys, credentials and encrypted plugin fields", async () => {
    const s = await as("viewer");
    const cert = (await get(s, "/entities/certificates/c1")).json();
    expect(cert.key).toBe(REDACTED);
    expect(cert.key_alt).toBeNull();
    expect(cert.cert).toContain("BEGIN CERTIFICATE");
    const keys = (await get(s, "/entities/key-auths")).json();
    expect(keys.data[0].key).toBe(REDACTED);
    const plugin = (await get(s, "/entities/plugins/p1")).json();
    expect(plugin.config).toEqual({ api_key: REDACTED, nested: { password: REDACTED, user: "bob" }, url: "https://x.test" });
  });

  it("masks unmarked plugin settings, maps, nested records and defaults in reads, edits and audit", async () => {
    const viewer = await as("viewer");
    const editor = await as("editor");
    const sensitive = ["password", "bind_passwd", "clientSecret", "accessToken", "provision_key",
      "credentials", "privatePem", "AUTH", "bearer", "passphrase", "pin"];
    const config = {
      ...Object.fromEntries(sensitive.map(k => [k, "hidden-" + k])),
      records: [{ value: "hidden-value", apiKey: "hidden-key", label: "public" }],
      options: { a: "hidden-map" }, add: { headers: ["hidden-header"], querystring: ["hidden-query"] },
      host: "public", token: null, auth_methods: ["bearer"], hide_credentials: true,
    };
    store.plugins!.set("p3", { id: "p3", name: "legacy", config });
    for (const path of ["/entities/plugins", "/entities/plugins/p3", "/schemas/plugins/legacy"]) {
      const res = await get(viewer, path);
      expect(res.statusCode).toBe(200);
      expect(res.body).not.toContain("hidden-");
    }
    const schema = (await get(viewer, "/schemas/plugins/legacy")).json();
    expect(schema.fields[0].config.fields).toEqual(expect.arrayContaining([
      { max_token_size: { type: "integer", default: 16384 } },
      { unauth_redirect_methods: { type: "set", default: ["GET", "HEAD"] } },
    ]));
    const shown = (await get(editor, "/entities/plugins/p3")).json().config;
    for (const key of sensitive) expect(shown[key]).toBe(REDACTED);
    expect(shown).toMatchObject({ host: "public", token: null, auth_methods: ["bearer"], hide_credentials: true, records: [{ label: "public", value: REDACTED, apiKey: REDACTED }] });
    const saved = await send(editor, "PATCH", "/entities/plugins/p3", { config: { ...shown, host: "changed" } });
    expect(saved.statusCode).toBe(200);
    expect(saved.body).not.toContain("hidden-");
    expect(store.plugins!.get("p3")!.config).toEqual({ ...config, host: "changed" });
    const { detail } = await lastAudit();
    expect(JSON.stringify(detail)).not.toContain("hidden-");
    expect(detail.before.config.host).toBe("public");
    expect(detail.after.config.host).toBe("changed");
    store.plugins!.set("p4", { id: "p4", name: "bad/name", config });
    expect((await get(viewer, "/entities/plugins/p4")).json().config).toBe(REDACTED);
  });

  it("supports explicit legacy plugin settings while keeping encrypted fields masked", async () => {
    const editor = await as("editor", false, { KYUI_MASK_PLUGIN_FIELDS: "false", KYUI_ADMIN_ONLY_PLUGINS: "" });
    const saved = await send(editor, "POST", "/entities/plugins", { name: "pre-function", config: { accessToken: "legacy" } });
    expect(saved.statusCode).toBe(201);
    expect(saved.json().config.accessToken).toBe("legacy");
    expect((await get(editor, "/entities/plugins/p1")).json().config.api_key).toBe(REDACTED);
  });

  it("masks healthcheck headers and transformer values on rw connections and preserves edits", async () => {
    const viewer = await as("viewer");
    const editor = await as("editor");
    const admin = await as("admin");
    const cases = [
      { entity: "upstreams", row: { name: "upstream", healthchecks: { active: { headers: { Authorization: ["hidden-header"] }, timeout: 2 } } },
        masked: { healthchecks: { active: { headers: REDACTED, timeout: 2 } } } },
      { entity: "plugins", row: { name: "request-transformer", config: {
        add: { body: ["hidden-body"], querystring: ["hidden-query"] }, append: { body: ["hidden-append"] }, replace: { uri: "hidden-uri", body: ["hidden-replace"] },
      } }, masked: { config: { add: { body: REDACTED, querystring: REDACTED }, append: { body: REDACTED }, replace: { uri: REDACTED, body: REDACTED } } } },
      { entity: "plugins", row: { name: "response-transformer", config: {
        add: { json: ["hidden-add"] }, append: { json: ["hidden-append"] }, replace: { json: ["hidden-replace"] },
      } }, masked: { config: { add: { json: REDACTED }, append: { json: REDACTED }, replace: { json: REDACTED } } } },
    ];
    for (const [i, { entity, row, masked }] of cases.entries()) {
      const id = "mask" + i;
      (store[entity] ??= new Map()).set(id, { id, ...row });
      const path = "/entities/" + entity;
      const detail = await get(viewer, path + "/" + id);
      expect(detail.statusCode).toBe(200);
      expect(detail.json()).toMatchObject(masked);
      expect((await get(viewer, path)).body).not.toContain("hidden-");
      if (entity === "plugins") {
        const schema = await get(viewer, "/schemas/plugins/" + row.name);
        expect(schema.statusCode).toBe(200);
        expect(schema.body).not.toContain("hidden-default");
      }
      const saved = await send(editor, "PATCH", path + "/" + id, masked);
      expect(saved.statusCode).toBe(200);
      expect(saved.json()).toMatchObject(masked);
      expect(store[entity]!.get(id)).toEqual({ id, ...row });
      expect((await lastAudit()).detail).toMatchObject({ before: masked, after: masked });
      expect(JSON.stringify(await lastAudit())).not.toContain("hidden-");
      await db.query("INSERT INTO audit (action, detail) VALUES ('entity.updated', $1)", [{ entity, before: row, after: row }]);
      const audit = await admin.a.inject({ url: "/api/audit", cookies: { [SESSION_COOKIE]: admin.cookie } });
      expect(audit.body).not.toContain("hidden-");
      expect(audit.json().data[0].detail).toMatchObject({ before: masked, after: masked });
    }
  });

  it("redacts a whole plugin configuration when its schema cannot be read (fail closed)", async () => {
    const s = await as("viewer");
    expect((await get(s, "/entities/plugins/p2")).json().config).toBe(REDACTED);
  });

  it("reaches only allowed entities and paths", async () => {
    const s = await as("admin");
    for (const path of ["/entities/status", "/entities/__proto__", "/entities/targets", "/entities/services/..",
      "/entities/routes/r1/services", "/entities/services/s1/key-auth", "/entities/clustering/x/data-planes"]) {
      expect((await get(s, path)).statusCode, path).toBe(404);
    }
    expect(toKong()).toEqual([]);
    expect((await get(s, "/entities/upstreams/up1/targets")).json().data[0].target).toBe("10.0.0.1:80");
    expect(seen.at(-1)!.url).toBe("/upstreams/up1/targets?size=100");
  });

  it("serves entity and plugin schemas", async () => {
    const s = await as("viewer");
    expect((await get(s, "/schemas/entities/key-auths")).json().schema).toBe("keyauth_credentials");
    expect((await get(s, "/schemas/plugins/secret-plugin")).json()).toEqual(SECRET_PLUGIN_SCHEMA);
    // a generated default of an encrypted field never reaches the browser; other defaults do
    const session = JSON.stringify((await get(s, "/schemas/plugins/session")).json());
    expect(session).not.toContain("generated-session-secret");
    expect(session).toContain('"default":"session"');
    expect((await get(s, "/schemas/entities/status")).statusCode).toBe(404);
    expect((await get(s, "/schemas/plugins/..%2Fstatus")).statusCode).toBe(404);
  });

  it("requires a session", async () => {
    const s = await as("viewer");
    const res = await s.a.inject({ method: "GET", url: `/api/connections/${connId}/entities/services` });
    expect(res.statusCode).toBe(401);
  });
});

describe("entities: writing", () => {
  it("lets editors write and viewers only read", async () => {
    const viewer = await as("viewer");
    expect((await send(viewer, "POST", "/entities/services", { name: "x", host: "x.internal" })).statusCode).toBe(403);
    const editor = await as("editor");
    const res = await send(editor, "POST", "/entities/services", { name: "x", host: "x.internal" });
    expect(res.statusCode).toBe(201);
    expect(res.json().name).toBe("x");
    expect((await send(editor, "DELETE", "/entities/services/s2")).statusCode).toBe(204);
    expect(store.services!.has("s2")).toBe(false);
  });

  it("checks both the stored and proposed plugin name, including nested creates and enable-only edits", async () => {
    const editor = await as("editor");
    const admin = await as("admin");
    for (const name of ["pre-function", "post-function", "serverless-functions", "aws-lambda", "azure-functions", "http-log"]) {
      expect((await send(editor, "POST", "/entities/plugins", { name })).statusCode).toBe(403);
      expect((await send(editor, "POST", "/entities/services/s1/plugins", { name })).statusCode).toBe(403);
    }
    expect(toKong()).toEqual([]);
    const created = await send(admin, "POST", "/entities/plugins", { name: "pre-function", enabled: false, config: { access: ["private source"] } });
    expect(created.statusCode).toBe(201);
    expect((await lastAudit()).detail.after.config).toBe(REDACTED);
    const path = "/entities/plugins/" + created.json().id;
    expect((await get(editor, path)).json().config).toBe(REDACTED);
    expect((await get(admin, path)).json().config.access).toEqual(["private source"]);
    for (const change of [{ enabled: true }, { config: {} }, { name: "cors" }]) {
      expect((await send(editor, "PATCH", path, change)).statusCode).toBe(403);
    }
    expect((await send(editor, "PATCH", "/entities/plugins/p1", { name: "post-function" })).statusCode).toBe(403);
    expect(toKong().filter(r => r.method === "PATCH")).toHaveLength(0);
    expect((await send(admin, "PATCH", path, { enabled: true })).statusCode).toBe(200);
    expect((await send(editor, "POST", "/entities/plugins", { name: "cors", config: {} })).statusCode).toBe(201);
  });

  it("uses the connection grant and configurable plugin list", async () => {
    const s = await as("admin", true, { KYUI_ADMIN_ONLY_PLUGINS: "custom, cors" });
    await db.query(`INSERT INTO connection_grants (connection_id, kind, principal, user_id, role)
      SELECT $1, 'user', id::text, id, 'editor' FROM users WHERE email = $2`, [connId, ADMIN.email]);
    const create = (name: string) => send(s, "POST", "/entities/plugins", { name });
    expect((await create("custom")).statusCode).toBe(403);
    expect((await create("cors")).statusCode).toBe(403);
    expect((await create("pre-function")).statusCode).toBe(201);
    await db.query("UPDATE connection_grants SET role = 'admin'");
    expect((await create("custom")).statusCode).toBe(201);
  });

  it("requires the CSRF token", async () => {
    const s = await as("editor");
    const res = await s.a.inject({ method: "POST", url: `/api/connections/${connId}/entities/services`,
      cookies: { [SESSION_COOKIE]: s.cookie }, payload: { name: "x", host: "x.internal" } });
    expect(res.statusCode).toBe(403);
    expect(toKong()).toEqual([]);
  });

  it("audits writes with before/after and the result, secrets masked", async () => {
    const s = await as("editor");
    await send(s, "PATCH", "/entities/plugins/p1", { config: { url: "https://y.test" } });
    const a = await lastAudit();
    expect(a.action).toBe("entity.updated");
    expect(a.user_email).toBe("editor@example.test");
    expect(a.detail).toMatchObject({ entity: "plugins", id: "p1", status: 200, connection: { id: connId, name: "default" } });
    expect(a.detail.before.config.api_key).toBe(REDACTED);
    expect(a.detail.after.config).toMatchObject({ api_key: REDACTED, url: "https://y.test" });
    expect(JSON.stringify(a.detail)).not.toContain("abc123");

    await send(s, "POST", "/entities/consumers/u1/key-auths", { key: "brand-new-secret" });
    const b = await lastAudit();
    expect(b.detail).toMatchObject({ entity: "key-auths", parent: { entity: "consumers", id: "u1" }, status: 201 });
    expect(JSON.stringify(b.detail)).not.toContain("brand-new-secret");
    expect(seen.at(-1)!.url).toBe("/consumers/u1/key-auth");
  });

  it("never overwrites a secret with the mask sent back by an edit (even with a shallow merge)", async () => {
    const s = await as("editor");
    const shown = (await get(s, "/entities/plugins/p1")).json();
    await send(s, "PATCH", "/entities/plugins/p1", { config: { ...shown.config, url: "https://z.test" } });
    const stored = store.plugins!.get("p1")!.config as Record<string, unknown>;
    expect(stored).toEqual({ api_key: "abc123", nested: { password: "pw", user: "bob" }, url: "https://z.test" });
    expect(JSON.stringify(seen.at(-1)!.body)).not.toContain(REDACTED);
    // a new entity has no stored value: the mask is dropped, never sent
    await send(s, "POST", "/entities/services", { name: "m", host: "m.internal", path: REDACTED });
    expect(seen.at(-1)!.body).toEqual({ name: "m", host: "m.internal" });
  });

  it("forwards the gateway's validation and conflict errors", async () => {
    const s = await as("editor");
    const bad = await send(s, "POST", "/entities/services", { name: "y", host: "" });
    expect(bad.statusCode).toBe(400);
    expect(bad.json().fields).toEqual({ host: "required field missing" });
    expect((await send(s, "POST", "/entities/services", { name: "taken", host: "t" })).statusCode).toBe(409);
    expect((await lastAudit()).detail.status).toBe(409);
    expect((await send(s, "PATCH", "/entities/services/nope", { host: "t" })).statusCode).toBe(404);
  });

  it("rejects bodies that are not objects", async () => {
    const s = await as("editor");
    expect((await send(s, "POST", "/entities/services", ["x"])).statusCode).toBe(400);
  });

  it("explains a read-only token", async () => {
    readOnlyToken = true;
    const s = await as("editor");
    const res = await send(s, "POST", "/entities/services", { name: "x", host: "x" });
    expect(res.statusCode).toBe(403);
    expect(res.json().message).toMatch(/read-only/);
  });

  it("refuses writes to a connection marked read-only, without calling the gateway", async () => {
    await db.query("UPDATE connections SET read_only = true, updated_at = now()");
    const s = await as("admin");
    expect((await send(s, "DELETE", "/entities/services/s1")).statusCode).toBe(403);
    expect(toKong()).toEqual([]);
    expect(store.services!.has("s1")).toBe(true);
  });

  it("requires confirming the connection name to change a live connection", async () => {
    await db.query("UPDATE connections SET env = 'live', updated_at = now()");
    const s = await as("editor");
    const res = await send(s, "DELETE", "/entities/services/s1");
    expect(res.statusCode).toBe(428);
    expect(toKong()).toEqual([]);
    expect((await send(s, "DELETE", "/entities/services/s1", undefined, { "x-kyui-confirm": "wrong" })).statusCode).toBe(428);
    expect((await send(s, "DELETE", "/entities/services/s1", undefined, { "x-kyui-confirm": "default" })).statusCode).toBe(204);
  });
});

describe("OpenAPI import", () => {
  const document = {
    openapi: "3.0.4", info: { title: "Inventory" }, servers: [{ url: "https://suggestion.example.test/old" }],
    paths: {
      "/items/current": { get: {}, post: {} },
      "/items/{id}": { get: {} },
      "/items/summary": { get: {} },
      "/remote": { $ref: "https://reference.example.test/path.json" },
    },
  };
  const target = { kind: "new", name: "inventory", url: "https://confirmed.example.test/v1" };
  const selected = ["GET /items/current", "GET /items/{id}", "GET /items/summary"];
  const input = { document, target, selected };
  const gatewayWrites = () => seen.filter(({ method, url }) => method === "POST" && ["/services", "/routes", "/config"].includes(url));

  it("keeps a successful subset, retries missing routes, and preserves existing settings", async () => {
    const s = await as("editor");
    const initial = await send(s, "POST", "/openapi-import/preview", { document, target });
    expect(initial.statusCode).toBe(200);
    expect(initial.json()).toMatchObject({
      suggestedUrl: "https://suggestion.example.test/old", canApply: true,
      service: { upstreamUrl: "https://confirmed.example.test/v1", status: "create" },
      operations: expect.arrayContaining([expect.objectContaining({ method: "GET", path: "/items/{id}", backendPath: "/v1/items/{id}" })]),
      warnings: expect.arrayContaining([expect.stringContaining("/remote")]),
    });
    expect(gatewayWrites()).toEqual([]);

    failRouteCreate = true;
    const partial = await send(s, "POST", "/openapi-import/apply", input);
    expect(partial.statusCode).toBe(200);
    expect(partial.json().results.map((result: { status: string }) => result.status)).toEqual(["created", "created", "failed", "pending"]);
    const service = [...store.services!.values()].find((row) => row.name === target.name)!;
    service.read_timeout = 1234;
    expect(store.routes?.size).toBe(1);
    expect(gatewayWrites().every(({ actor }) => actor === "editor@example.test")).toBe(true);

    failRouteCreate = false;
    const retry = await send(s, "POST", "/openapi-import/apply", input);
    expect(retry.statusCode).toBe(200);
    expect(retry.json().results.map((result: { status: string }) => result.status)).toEqual(["skipped", "skipped", "created", "created"]);
    const again = await send(s, "POST", "/openapi-import/apply", input);
    expect(again.json().results.map((result: { status: string }) => result.status)).toEqual(["skipped", "skipped", "skipped", "skipped"]);

    const existing = await send(s, "POST", "/openapi-import/apply", { document,
      target: { kind: "existing", id: service.id }, selected: ["POST /items/current"] });
    expect(existing.json().results.map((result: { status: string }) => result.status)).toEqual(["skipped", "created"]);
    expect(store.services!.size).toBe(3);
    expect(store.routes?.size).toBe(4);
    expect(store.services!.get(service.id)?.read_timeout).toBe(1234);
    const audit = await lastAudit();
    expect(audit).toMatchObject({ action: "entity.created", user_email: "editor@example.test", detail: { entity: "routes", status: 201,
      connection: { id: connId }, after: { methods: ["POST"], service: { id: service.id } } } });
  });

  it("rejects malformed or oversized input, schema violations, and conflicts added after preview", async () => {
    const s = await as("editor");
    expect((await send(s, "POST", "/openapi-import/preview", { document: { openapi: "2.0" } })).statusCode).toBe(400);
    const maxSize = 8 * 1024 * 1024;
    const padded = { ...document, "x-padding": "" };
    padded["x-padding"] = "a".repeat(maxSize - Buffer.byteLength(JSON.stringify(padded)));
    const fullSize = await send(s, "POST", "/openapi-import/preview", { document: padded, target });
    expect(fullSize.statusCode).toBe(200);
    padded["x-padding"] += "a";
    expect((await send(s, "POST", "/openapi-import/preview", { document: padded, target })).statusCode).toBe(413);
    const preview = await send(s, "POST", "/openapi-import/preview", { document, target });
    expect(preview.json().operations[0].status).toBe("create");

    failValidation = true;
    const invalid = await send(s, "POST", "/openapi-import/apply", input);
    expect(invalid.statusCode).toBe(400);
    expect(invalid.json().message).toContain("rejected the path");
    failValidation = false;

    const prior = { id: "earlier-route", name: "earlier-prefix", paths: ["/items"], methods: ["GET"] };
    store.routes = new Map(Array.from({ length: 1_000 }, (_, i) => [`other-${i}`, { id: `other-${i}`, paths: [`/unrelated/${i}`] }]));
    store.routes.set(prior.id, prior);
    const conflict = await send(s, "POST", "/openapi-import/apply", input);
    expect(conflict.statusCode).toBe(409);
    expect(conflict.json().preview.operations[0]).toMatchObject({ status: "conflict", message: "Conflicts with route earlier-prefix." });
    expect(conflict.json().preview.operations.find((row: { method: string }) => row.method === "POST").status).toBe("create");
    expect(gatewayWrites()).toEqual([]);
  });

  it("limits apply to a connection editor with live confirmation and a writable token", async () => {
    const viewer = await as("viewer");
    expect((await send(viewer, "POST", "/openapi-import/preview", { document })).json().canApply).toBe(false);
    expect((await send(viewer, "POST", "/openapi-import/apply", input)).statusCode).toBe(403);

    const s = await as("editor", true);
    expect((await send(s, "POST", "/openapi-import/preview", { document })).statusCode).toBe(404);
    await db.query(`INSERT INTO connection_grants (connection_id, kind, principal, user_id, role)
      SELECT $1, 'user', id::text, id, 'viewer' FROM users WHERE email = 'editor@example.test'`, [connId]);
    expect((await send(s, "POST", "/openapi-import/preview", { document })).json().canApply).toBe(false);
    expect((await send(s, "POST", "/openapi-import/apply", input)).statusCode).toBe(403);

    await db.query("UPDATE connection_grants SET role = 'editor'");
    await db.query("UPDATE connections SET env = 'live', updated_at = now()");
    expect((await send(s, "POST", "/openapi-import/apply", input)).statusCode).toBe(428);
    readOnlyToken = true;
    const confirm = { "x-kyui-confirm": "default" };
    expect((await send(s, "POST", "/openapi-import/apply", input, confirm)).statusCode).toBe(403);
    expect(gatewayWrites()).toEqual([]);
    readOnlyToken = false;
    expect((await send(s, "POST", "/openapi-import/apply", input, confirm)).statusCode).toBe(200);
    expect((await lastAudit()).detail.connection).toMatchObject({ id: connId, env: "live" });
  });

  it("exports DB-less and KIC fragments without submitting gateway writes", async () => {
    const s = await as("editor");
    dbLess = true;
    const preview = await send(s, "POST", "/openapi-import/preview", { document, target });
    expect(preview.json()).toMatchObject({ mode: "dbless", canApply: false, canExport: true });
    expect((await send(s, "POST", "/openapi-import/apply", input)).statusCode).toBe(409);
    const config = await send(s, "POST", "/openapi-import/export", { ...input, selected: ["GET /items/current"] });
    expect(config.json()).toMatchObject({ _format_version: "3.0", services: [{ name: "inventory", path: "/v1", routes: [{ methods: ["GET"] }] }] });
    expect(config.json().services[0].routes).toHaveLength(1);

    const id = randomUUID();
    store.services!.set(id, { id, name: "cluster-inventory", protocol: "https", host: "cluster.example.test", port: 443,
      path: "/kic", tags: ["managed-by-ingress-controller"], read_timeout: 777 });
    const existing = { kind: "existing", id };
    const kic = await send(s, "POST", "/openapi-import/preview", { document, target: existing });
    expect(kic.json()).toMatchObject({ mode: "kic", canApply: false, canExport: true });
    const fragment = await send(s, "POST", "/openapi-import/export", { document, target: existing, selected: ["POST /items/current"] });
    expect(fragment.json()).toMatchObject({ _format_version: "3.0", routes: [{ service: "cluster-inventory", methods: ["POST"] }] });
    expect(fragment.json()).not.toHaveProperty("services");
    expect(gatewayWrites()).toEqual([]);
  });
});

describe("credential secrets", () => {
  it("shows a new credential's secret once to its creator, never in the audit", async () => {
    const s = await as("editor");
    const res = await send(s, "POST", "/entities/consumers/u1/key-auths", { ttl: 3600 });
    expect(res.statusCode).toBe(201);
    expect(res.json()).toMatchObject({ ttl: 3600 });
    const created = await send(s, "POST", "/entities/consumers/u1/key-auths", { key: "shown-once-key" });
    expect(created.json().key).toBe("shown-once-key");
    expect(JSON.stringify((await lastAudit()).detail)).not.toContain("shown-once-key");
    // listed afterwards: masked again
    expect((await get(s, `/entities/consumers/u1/key-auths/${created.json().id}`)).json().key).toBe(REDACTED);
    // basic-auth: the gateway returns a hash, which is not revealed
    expect((await send(s, "POST", "/entities/consumers/u1/basic-auths", { username: "u", password: "p" })).json().password).toBe(REDACTED);
  });

  it("reveals a stored secret to admins only, and audits it", async () => {
    const viewer = await as("viewer");
    expect((await send(viewer, "POST", "/entities/consumers/u1/key-auths/k1/reveal")).statusCode).toBe(403);
    const editor = await as("editor");
    expect((await send(editor, "POST", "/entities/consumers/u1/key-auths/k1/reveal")).statusCode).toBe(403);
    const admin = await as("admin");
    const res = await send(admin, "POST", "/entities/consumers/u1/key-auths/k1/reveal");
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ key: "super-secret-key" });
    const a = (await db.query("SELECT action, detail FROM audit WHERE action = 'credential.revealed'")).rows[0];
    expect(a.detail).toMatchObject({ entity: "key-auths", id: "k1", parent: { entity: "consumers", id: "u1" }, status: 200 });
    expect(JSON.stringify(a.detail)).not.toContain("super-secret-key");
    expect((await send(admin, "POST", "/entities/consumers/u1/basic-auths/b1/reveal")).statusCode).toBe(404);
    expect((await send(admin, "POST", "/entities/consumers/u1/services/s1/reveal")).statusCode).toBe(404);
    expect((await send(admin, "POST", "/entities/consumers/u1/key-auths/nope/reveal")).statusCode).toBe(404);
  });

  it("never shows the gateway's mask for a read-only token as the secret", async () => {
    // Kyorux replaces credential secrets with "<redacted>" for ro Admin API tokens.
    store["key-auths"]!.get("k1")!.key = "<redacted>";
    const admin = await as("admin");
    const res = await send(admin, "POST", "/entities/consumers/u1/key-auths/k1/reveal");
    expect(res.statusCode).toBe(409);
    expect(res.body).not.toContain("<redacted>");
  });
});

describe("certificates", () => {
  it("reads subject, SANs and expiry from a PEM, and nothing from junk", () => {
    const api = describeCert(PEM("test-api.crt"))!;
    expect(api).toMatchObject({
      subject: "CN=api.example.test, O=KyUI tests", notAfter: "2036-12-31T00:00:00.000Z",
      sans: ["DNS:api.example.test", "DNS:*.example.test"], selfSigned: true, ca: false,
    });
    expect(describeCert(PEM("test-ca.crt"))).toMatchObject({ ca: true, notAfter: "2025-01-01T00:00:00.000Z" });
    expect(describeCert("not a certificate")).toBeNull();
    expect(describeCert(null)).toBeNull();
    expect(describeCert("x".repeat(70_000))).toBeNull();
  });

  it("lists certificates and CA certificates with their details, never the key", async () => {
    store.certificates = new Map([["c1", { id: "c1", cert: PEM("test-api.crt"), key: "-----BEGIN PRIVATE KEY-----secret", snis: ["api.example.test"] }]]);
    store.ca_certificates = new Map([["ca1", { id: "ca1", cert: PEM("test-ca.crt") }]]);
    const res = await get(await as("viewer"), "/certificates/overview");
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.certificates[0]).toMatchObject({ id: "c1", snis: ["api.example.test"], certAlt: null, cert: { notAfter: "2036-12-31T00:00:00.000Z" } });
    expect(body.caCertificates[0].cert.ca).toBe(true);
    expect(body.truncated).toBe(false);
    expect(res.body).not.toContain("PRIVATE KEY");
  });
});

describe("upstream health", () => {
  it("shows the live health of targets and of the balancer", async () => {
    const viewer = await as("viewer");
    const res = await get(viewer, "/upstreams/up1/health");
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ health: "HEALTHY", targets: [
      { id: "t1", target: "10.0.0.1:80", health: "HEALTHY", addresses: [{ ip: "10.0.0.1", port: 80, health: "HEALTHY" }] },
    ] });
    expect((await get(viewer, "/upstreams/..%2Fservices/health")).statusCode).toBe(400);
  });

  it("lets editors mark a target, audited, confirmed on live connections", async () => {
    const viewer = await as("viewer");
    expect((await send(viewer, "PUT" as "PATCH", "/upstreams/up1/targets/t1/unhealthy")).statusCode).toBe(403);
    const editor = await as("editor");
    expect((await send(editor, "PUT" as "PATCH", "/upstreams/up1/targets/t1/broken")).statusCode).toBe(400);
    expect((await send(editor, "PUT" as "PATCH", "/upstreams/up1/targets/t1/unhealthy")).statusCode).toBe(204);
    expect(marks.t1).toBe("UNHEALTHY");
    const a = (await db.query("SELECT detail FROM audit WHERE action = 'target.marked'")).rows[0];
    expect(a.detail).toMatchObject({ upstream: "up1", target: "t1", state: "unhealthy", status: 204 });
    expect((await send(editor, "PUT" as "PATCH", "/upstreams/up1/targets/nope/healthy")).statusCode).toBe(404);
    await db.query("UPDATE connections SET env = 'live', updated_at = now()");
    expect((await send(editor, "PUT" as "PATCH", "/upstreams/up1/targets/t1/healthy")).statusCode).toBe(428);
    expect(marks.t1).toBe("UNHEALTHY");
  });
});

describe("console audit view", () => {
  const auditGet = (s: S, qs = "") => s.a.inject({ method: "GET", url: `/api/audit${qs}`, cookies: { [SESSION_COOKIE]: s.cookie } });

  it("is for admins only", async () => {
    expect((await auditGet(await as("viewer"))).statusCode).toBe(403);
    expect((await auditGet(await as("editor"))).statusCode).toBe(403);
    expect((await auditGet(await as("admin"))).statusCode).toBe(200);
  });

  it("masks legacy plugin snapshots on read without rewriting audit history", async () => {
    const admin = await as("admin");
    const row = { name: "legacy", config: { redis_password: "hidden-value", host: "redis" } };
    await db.query("INSERT INTO audit (action, detail) VALUES ('entity.updated', $1)", [
      { entity: "plugins", before: row, after: { ...row, name: "pre-function" } },
    ]);
    const result = await auditGet(admin, "?entity=plugins");
    expect(result.body).not.toContain("hidden-value");
    expect(result.json().data[0].detail.before.config).toEqual({ redis_password: REDACTED, host: "redis" });
    expect(result.json().data[0].detail.after.config).toBe(REDACTED);
  });

  it("lists newest first with filters and keyset paging", async () => {
    const editor = await as("editor");
    await send(editor, "POST", "/entities/services", { name: "a1", host: "a.internal" });
    await send(editor, "PATCH", "/entities/services/s1", { host: "b.internal" });
    await send(editor, "DELETE", "/entities/services/s2");
    const admin = await as("admin");

    const all = (await auditGet(admin, "?action=entity")).json();
    expect(all.data.map((r: { action: string }) => r.action)).toEqual(["entity.deleted", "entity.updated", "entity.created"]);
    expect(all.data[1]).toMatchObject({ user: "editor@example.test", detail: { entity: "services", id: "s1", connection: { id: connId } } });
    expect(all.data[1].detail.after.host).toBe("b.internal");

    const one = (await auditGet(admin, "?action=entity.updated")).json();
    expect(one.data).toHaveLength(1);
    expect((await auditGet(admin, `?connection=${connId}&entity=services&user=editor@example.test`)).json().data).toHaveLength(3);
    expect((await auditGet(admin, "?user=nobody@example.test")).json().data).toHaveLength(0);
    expect((await auditGet(admin, "?from=2999-01-01T00:00:00Z")).json().data).toHaveLength(0);

    const p1 = (await auditGet(admin, "?action=entity&size=2")).json();
    expect(p1.data).toHaveLength(2);
    expect(p1.next).toBe(p1.data[1].id);
    const p2 = (await auditGet(admin, `?action=entity&size=2&before=${p1.next}`)).json();
    expect(p2.data.map((r: { action: string }) => r.action)).toEqual(["entity.created"]);
    expect(p2.next).toBeNull();
  });

  it("rejects unknown or malformed filters", async () => {
    const admin = await as("admin");
    for (const qs of ["?action=DROP TABLE", "?connection=x", "?before=1;", "?size=1000", "?sort=ts", "?from=yesterday"]) {
      expect((await auditGet(admin, qs)).statusCode, qs).toBe(400);
    }
  });

  it("offers the values for the filters", async () => {
    await send(await as("editor"), "DELETE", "/entities/services/s2");
    const f = (await (await as("admin")).a.inject({ method: "GET", url: "/api/audit/facets",
      cookies: { [SESSION_COOKIE]: (await as("admin")).cookie } })).json();
    expect(f.actions).toEqual(expect.arrayContaining(["entity.deleted", "login"]));
    expect(f.users).toEqual(expect.arrayContaining(["admin@example.test", "editor@example.test"]));
    expect(f.connections).toEqual([{ id: connId, name: "default" }]);
  });
});

describe("traffic metrics", () => {
  /** A scrape of node `node` with these request counters (route "orders"), 5 ms latencies and some bytes. */
  const scrape = (node: string, ok: number, err5: number, opts: { consumer?: string } = {}) => [
    `kong_node_info{node_id="${node}",version="3.9.4"} 1`,
    `kong_http_requests_total{service="orders-api",route="orders",code="200",source="service",workspace="default",consumer="${opts.consumer ?? ""}"} ${ok}`,
    `kong_http_requests_total{service="orders-api",route="orders",code="503",source="kong",workspace="default",consumer="${opts.consumer ?? ""}"} ${err5}`,
    `kong_request_latency_ms_bucket{service="orders-api",route="orders",workspace="default",le="5"} ${ok + err5}`,
    `kong_request_latency_ms_bucket{service="orders-api",route="orders",workspace="default",le="+Inf"} ${ok + err5}`,
    `kong_request_latency_ms_sum{service="orders-api",route="orders",workspace="default"} ${(ok + err5) * 4}`,
    `kong_bandwidth_bytes{service="orders-api",route="orders",direction="ingress",workspace="default",consumer=""} ${ok * 100}`,
    `kong_bandwidth_bytes{service="orders-api",route="orders",direction="egress",workspace="default",consumer=""} ${ok * 1000}`,
  ].join("\n");
  const collector = (opts = {}) => new MetricsCollector(db, new Connections(db, cfg().masterKey, cfg().gatewayPolicy), { warn: () => undefined } as never, opts);
  const T0 = Date.now() - 10 * 60_000;
  const at = (s: number) => new Date(T0 + s * 1000);
  const totals = async (s: S, qs = "") => (await get(s, `/metrics?range=1h${qs}`)).json().totals;

  beforeEach(async () => { await db.query("TRUNCATE metric_requests, metric_bandwidth, metric_latency, metric_state, metric_status"); });

  it("stores the increments between two scrapes of the same node", async () => {
    const c = collector();
    metricsText = scrape("n1", 100, 2);
    await c.collect(connId, at(0)); // baseline: nothing counted yet
    const viewer = await as("viewer");
    expect((await totals(viewer)).requests).toBe(0);
    metricsText = scrape("n1", 130, 5);
    await c.collect(connId, at(30));
    const t = await totals(viewer);
    expect(t).toMatchObject({ requests: 33, c5: 3, c4: 0, ingress: 3000, egress: 30000 });
    expect(t.p95).toBeGreaterThan(2);
    expect(t.p95).toBeLessThanOrEqual(5);
    const series = (await get(viewer, "/metrics?range=1h")).json();
    expect(series.requests.at(-1)).toMatchObject({ c2: 30, c5: 3 });
    expect(series.latency.request.at(-1).p50).toBeLessThanOrEqual(5);
  });

  it("is correct when a load balancer sends each scrape to a different node", async () => {
    const c = collector();
    metricsText = scrape("n1", 100, 0); await c.collect(connId, at(0));
    metricsText = scrape("n2", 500, 0); await c.collect(connId, at(30));
    metricsText = scrape("n1", 110, 0); await c.collect(connId, at(60));
    metricsText = scrape("n2", 520, 0); await c.collect(connId, at(90));
    expect((await totals(await as("viewer"))).requests).toBe(30); // 10 on n1 + 20 on n2
  });

  it("counts everything after a node restart, and ignores increments over a long gap", async () => {
    const c = collector();
    metricsText = scrape("n1", 100, 0); await c.collect(connId, at(0));
    metricsText = scrape("n1", 7, 0); await c.collect(connId, at(30)); // restarted
    metricsText = scrape("n1", 1000, 0); await c.collect(connId, at(30 + 600)); // 10 min later: baseline again
    expect((await totals(await as("viewer"))).requests).toBe(7);
  });

  it("reports why nothing is collected", async () => {
    const c = collector({ maxSeries: 3 });
    const viewer = await as("viewer");
    const status = async () => (await get(viewer, "/metrics/status")).json();
    metricsStatus = 404;
    await c.collect(connId, at(0));
    expect((await status()).error).toMatch(/prometheus plugin not loaded/);
    metricsStatus = 200;
    metricsText = scrape("n1", 1, 1);
    await c.collect(connId, at(30));
    expect((await status()).error).toMatch(/Too many series/);
    await collector().collect(connId, at(60));
    const ok = await status();
    expect(ok).toMatchObject({ error: null, series: 7, collect: true, plugin: null });
  });

  it("says which plugin options are missing", async () => {
    store.plugins!.set("prom", { id: "prom", name: "prometheus", service: null, route: null, consumer: null,
      config: { status_code_metrics: true, latency_metrics: false, bandwidth_metrics: true, upstream_health_metrics: false, per_consumer: false } });
    const st = (await get(await as("viewer"), "/metrics/status")).json();
    expect(st.plugin).toEqual({ id: "prom", enabled: true, missing: ["latency_metrics", "upstream_health_metrics"], perConsumer: false });
  });

  it("filters by route and lists top routes and consumers", async () => {
    const c = collector();
    metricsText = scrape("n1", 0, 0, { consumer: "mobile-app" }); await c.collect(connId, at(0));
    metricsText = scrape("n1", 40, 10, { consumer: "mobile-app" }); await c.collect(connId, at(30));
    const viewer = await as("viewer");
    expect((await totals(viewer, "&route=orders")).requests).toBe(50);
    expect((await totals(viewer, "&route=other")).requests).toBe(0);
    const top = (await get(viewer, "/metrics/top?range=1h")).json();
    expect(top.routes[0]).toMatchObject({ service: "orders-api", route: "orders", requests: 50, c5: 10, c4: 0 });
    expect(top.consumers).toEqual([{ consumer: "mobile-app", requests: 50, c5: 10 }]);
    expect((await get(viewer, "/metrics?range=2y")).statusCode).toBe(400);
  });

  it("only one replica collects a connection at a time", async () => {
    const holder = await db.connect();
    await holder.query("BEGIN");
    await holder.query("SELECT pg_advisory_xact_lock(hashtext('kyui-metrics:' || $1))", [connId]);
    metricsText = scrape("n1", 1, 0);
    expect(await collector().collect(connId, at(0))).toBe(false);
    await holder.query("ROLLBACK");
    holder.release();
    expect(await collector().collect(connId, at(0))).toBe(true);
  });

  it("deletes data older than the retention, and admins switch collection off (audited)", async () => {
    await db.query(`INSERT INTO metric_requests VALUES ($1, now() - interval '8 days', 's', 'r', '', 2, 5), ($1, now(), 's', 'r', '', 2, 1)`, [connId]);
    await collector().retention();
    expect((await db.query("SELECT count(*)::int AS n FROM metric_requests")).rows[0].n).toBe(1);
    expect((await send(await as("editor"), "PATCH", "/metrics", { collect: false })).statusCode).toBe(403);
    expect((await send(await as("admin"), "PATCH", "/metrics", { collect: false })).statusCode).toBe(200);
    expect((await db.query("SELECT metrics_collect FROM connections")).rows[0].metrics_collect).toBe(false);
    expect((await db.query("SELECT detail FROM audit WHERE action = 'metrics.collection'")).rows[0].detail).toMatchObject({ collect: false });
  });
});

describe("plugins available on the node", () => {
  it("lists the plugins the node has enabled, sorted, for any session", async () => {
    const s = await as("viewer");
    const res = await get(s, "/plugins/available");
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ enabled: ["cors", "key-auth", "my-custom"] });
  });
});

describe("entity catalog", () => {
  it("lists the allowed entities and their parents", async () => {
    const s = await as("viewer");
    const res = await s.a.inject({ method: "GET", url: "/api/entities", cookies: { [SESSION_COOKIE]: s.cookie } });
    expect(res.json().data.targets).toEqual({ parents: ["upstreams"], nestedOnly: true });
    expect(res.json().data["key-auths"].parents).toEqual(["consumers"]);
  });
});
