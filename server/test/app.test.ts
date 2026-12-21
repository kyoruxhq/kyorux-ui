import dns from "node:dns/promises";
import { vi, afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import Fastify, { type FastifyInstance } from "fastify";
import { loadConfig, type Config } from "../src/config.js";
import { createDb, migrate, type Db } from "../src/lib/db.js";
import { bootstrapAdmin, hashPassword } from "../src/lib/auth.js";
import { createKyoruxClient } from "../src/lib/kyorux.js";
import { Connections } from "../src/lib/connections.js";
import { MetricsCollector } from "../src/lib/collector.js";
import { decryptSecret, encryptSecret, parseMasterKey } from "../src/lib/secrets.js";
import { buildApp, SESSION_COOKIE } from "../src/app.js";
import { expirePasswordFailures } from "../src/lib/login-failures.js";

const DB_URL = process.env.KYUI_TEST_DATABASE_URL ?? "postgres://kyui:kyui@127.0.0.1:55432/kyui_test";
const ADMIN = { email: "admin@example.test", password: "admin-password-123" };

let db: Db;
let fakeKyorux: FastifyInstance;
let kyoruxRequests: { url: string; headers: Record<string, unknown> }[] = [];
let kyoruxStatus = 200;
let redirectLocation: string | undefined;
let kyoruxReadOnlyToken = false;
const MASTER_KEY = Buffer.alloc(32, 7).toString("base64");
const TOKEN = "console-token-0123456789abcdefghijklmnop";
let connId = "";

function config(overrides: Record<string, string> = {}): Config {
  return loadConfig({
    KYUI_DATABASE_URL: DB_URL,
    KYUI_COOKIE_SECURE: "false",
    KYUI_KYORUX_URL: `http://127.0.0.1:${(fakeKyorux.server.address() as { port: number }).port}`,
    KYUI_KYORUX_TOKEN: TOKEN,
    KYUI_MASTER_KEY: MASTER_KEY,
    ...overrides,
  });
}

async function app(overrides: Record<string, string> = {}) {
  const cfg = config(overrides);
  return buildApp({ config: cfg, db, connections: new Connections(db, cfg.masterKey, cfg.gatewayPolicy) });
}

async function login(a: FastifyInstance, email = ADMIN.email, password = ADMIN.password) {
  const res = await a.inject({ method: "POST", url: "/api/auth/login", payload: { email, password } });
  const cookie = res.cookies.find((c) => c.name === SESSION_COOKIE)?.value;
  return { res, cookie, csrf: res.json().csrfToken as string | undefined };
}

beforeAll(async () => {
  fakeKyorux = Fastify();
  fakeKyorux.addHook("onRequest", async (req, reply) => {
    kyoruxRequests.push({ url: req.url, headers: req.headers });
    if (redirectLocation) reply.header("Location", redirectLocation);
    if (kyoruxStatus !== 200) return reply.code(kyoruxStatus).send({ message: "nope" });
    if (kyoruxReadOnlyToken && req.method !== "GET") return reply.code(403).send({ message: "Forbidden" });
  });
  fakeKyorux.get("/prefix/redirect", async (_req, reply) => reply.redirect("/status"));
  fakeKyorux.post("/schemas/services/validate", async (_req, reply) => reply.code(400).send({ message: "schema violation" }));
  fakeKyorux.get("/", async () => ({
    version: "3.9.4", hostname: "kyorux-1", node_id: "n1",
    configuration: { database: "postgres", role: "traditional", kyorux_admin_auth: true, kyorux_admin_exposure: "warn",
      kyorux_credential_encryption: true, kyorux_credential_encryption_mode: "encrypt" },
    plugins: { available_on_server: { "key-auth": {}, acl: {}, cors: {} } },
  }));
  fakeKyorux.get("/status", async () => ({ database: { reachable: true }, server: { connections_active: 3 } }));
  fakeKyorux.get("/:entity", async (req) => {
    const { entity } = req.params as { entity: string };
    const offset = (req.query as { offset?: string }).offset;
    if (entity === "services" && !offset) return { data: Array(1000).fill({}), next: "/services?size=1000&offset=abc" };
    if (entity === "services") return { data: [{}, {}], next: null };
    return { data: [{}], next: null };
  });
  await fakeKyorux.listen({ port: 0, host: "127.0.0.1" });

  db = createDb(DB_URL);
  await db.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public;");
  await migrate(db);
});

afterAll(async () => {
  await fakeKyorux.close();
  await db.end();
});

beforeEach(async () => {
  kyoruxRequests = [];
  kyoruxStatus = 200;
  kyoruxReadOnlyToken = false;
  await db.query("TRUNCATE users, sessions, audit, connections, password_failures CASCADE");
  await bootstrapAdmin(db, ADMIN);
  const cfg = config();
  await new Connections(db, cfg.masterKey, cfg.gatewayPolicy).bootstrap({ ...cfg.bootstrapConnection!, readOnly: false });
  connId = (await db.query("SELECT id FROM connections")).rows[0].id;
});

describe("configuration", () => {
  it("defaults to direct connections and rejects invalid proxy settings", () => {
    expect(config().trustProxy).toBe(false);
    for (const value of ["", "false", "0"]) expect(config({ KYUI_TRUST_PROXY: value }).trustProxy).toBe(false);
    for (const value of ["-1", "1.5", "all", "192.0.2.0/33", "10.0.0.1,", "1, 10.0.0.1"]) {
      expect(() => config({ KYUI_TRUST_PROXY: value })).toThrow("KYUI_TRUST_PROXY");
    }
  });

  it("refuses to start without the database URL or with half a bootstrap admin", () => {
    expect(() => loadConfig({ KYUI_MASTER_KEY: MASTER_KEY })).toThrow(/KYUI_DATABASE_URL/);
    expect(() => loadConfig({ KYUI_DATABASE_URL: "postgres://x" })).toThrow(/KYUI_MASTER_KEY/);
    expect(() => loadConfig({ KYUI_DATABASE_URL: "postgres://x", KYUI_MASTER_KEY: "c2hvcnQ=" })).toThrow(/32 bytes/);
    expect(() => loadConfig({ KYUI_DATABASE_URL: "postgres://x", KYUI_MASTER_KEY: MASTER_KEY, KYUI_BOOTSTRAP_ADMIN_EMAIL: "first@example.test" }))
      .toThrow(/both KYUI_BOOTSTRAP_ADMIN_EMAIL/);
    expect(() => loadConfig({ KYUI_DATABASE_URL: "postgres://x", KYUI_MASTER_KEY: MASTER_KEY,
      KYUI_BOOTSTRAP_ADMIN_EMAIL: "first@example.test", KYUI_BOOTSTRAP_ADMIN_PASSWORD: "short" })).toThrow(/at least 12/);
  });

  it("validates bootstrap URLs, literal addresses and configured allowlists", async () => {
    for (const url of ["ftp://host", "http://user:pw@host", "http://host/?", "http://host/#",
      "http://169.254.0.1", "http://0xa9fea9fe", "http://[::ffff:169.254.1.1]", "http://[fe80::1]",
      "http://[fd00:ec2::254]", "http://[fd00:ec2::23]", "http://[64:ff9b::169.254.169.254]",
      "http://[64:ff9b:1::1]", "http://[::169.254.169.254]", "http://[::ffff:0:169.254.169.254]",
      "http://[2002:a9fe:a9fe::1]", "http://100.100.100.200", "http://168.63.129.16"]) {
      expect(() => config({ KYUI_KYORUX_URL: url }), url).toThrow();
    }
    for (const cidr of ["127.0.0.1", "10.0.0.0/33", "::/129", "bad/8", "10.0.0.0/8,"]) {
      expect(() => config({ KYUI_ALLOWED_GATEWAY_CIDRS: cidr })).toThrow(/CIDRS/);
    }
    expect(() => config({ KYUI_ALLOWED_GATEWAY_ORIGINS: "https://example.test/admin" })).toThrow(/ORIGINS/);
    const policy = config({ KYUI_ALLOWED_GATEWAY_ORIGINS: "https://example.test:8443",
      KYUI_ALLOWED_GATEWAY_CIDRS: "127.0.0.0/8, 2001:db8::/32,169.254.12.1/32" }).gatewayPolicy;
    expect(policy.parse("https://example.test:8443/admin").pathname).toBe("/admin");
    expect(await policy.validate("http://[2001:db8::1]/admin/")).toBe("http://[2001:db8::1]/admin");
    expect(await policy.validate("http://169.254.12.1")).toBe("http://169.254.12.1");
    expect(() => policy.parse("http://169.254.12.2")).toThrow();
    expect(() => policy.parse("http://10.0.0.1")).toThrow();
    expect(() => config({ KYUI_ALLOWED_GATEWAY_CIDRS: "0.0.0.0/0", KYUI_KYORUX_URL: "http://169.254.1.1" })).toThrow();
    expect(() => config({ KYUI_ALLOWED_GATEWAY_CIDRS: "::/0", KYUI_KYORUX_URL: "http://[fd00:ec2::23]" })).toThrow();
    expect(config({ KYUI_ALLOWED_GATEWAY_ORIGINS: "http://[fd00:ec2::23]", KYUI_KYORUX_URL: "http://[fd00:ec2::23]" }).bootstrapConnection).toBeTruthy();
    expect(config({ KYUI_KYORUX_URL: "http://[::1]" }).bootstrapConnection).toBeTruthy();
  });

  it("refuses to start with no users and no bootstrap admin", async () => {
    await db.query("TRUNCATE users CASCADE");
    await expect(bootstrapAdmin(db, null)).rejects.toThrow(/no users yet/);
  });

  it("creates the bootstrap admin only once", async () => {
    expect(await bootstrapAdmin(db, { email: "other@example.test", password: "another-password-1" })).toBe("exists");
  });
});

describe("security headers", () => {
  it("only asks to upgrade insecure requests when served over TLS", async () => {
    const plain = await (await app()).inject({ method: "GET", url: "/healthz" });
    expect(plain.headers["content-security-policy"]).not.toContain("upgrade-insecure-requests");
    const tls = await (await app({ KYUI_COOKIE_SECURE: "true" })).inject({ method: "GET", url: "/healthz" });
    expect(tls.headers["content-security-policy"]).toContain("upgrade-insecure-requests");
    expect(tls.headers["content-security-policy"]).toContain("frame-ancestors 'none'");
  });
});

describe("authentication", () => {
  it("logs in with a session cookie (httpOnly, SameSite=Strict) and a CSRF token", async () => {
    const a = await app();
    const { res, cookie, csrf } = await login(a);
    expect(res.statusCode).toBe(200);
    expect(cookie).toBeTruthy();
    expect(csrf).toBeTruthy();
    const c = res.cookies.find((x) => x.name === SESSION_COOKIE)!;
    expect(c.httpOnly).toBe(true);
    expect(c.sameSite).toBe("Strict");
    // only the hash is stored
    const { rows } = await db.query("SELECT id_hash FROM sessions");
    expect(rows[0].id_hash).not.toBe(cookie);
  });

  it("rejects wrong passwords and unknown users with the same answer", async () => {
    const a = await app();
    const wrong = await login(a, ADMIN.email, "wrong-password");
    const unknown = await login(a, "nobody@example.test", "wrong-password");
    expect(wrong.res.statusCode).toBe(401);
    expect(unknown.res.json()).toEqual(wrong.res.json());
    const { rows } = await db.query("SELECT count(*)::int AS n FROM audit WHERE action = 'login.failed'");
    expect(rows[0].n).toBe(2);
  });

  it("uses the peer for login limits and audits despite changing forwarded addresses", async () => {
    const a = await app();
    for (let i = 0; i < 11; i++) {
      const res = await a.inject({ method: "POST", url: "/api/auth/login", remoteAddress: "192.0.2.1",
        headers: { "x-forwarded-for": `198.51.100.${i + 1}` }, payload: { email: ADMIN.email, password: "wrong" } });
      expect(res.statusCode).toBe(i < 10 ? 401 : 429);
    }
    expect((await db.query("SELECT DISTINCT client_ip FROM audit")).rows).toEqual([{ client_ip: "192.0.2.1" }]);
  });

  it.each([
    ["10.0.0.0/24, 2001:db8::/32", "10.0.0.1", "198.51.100.1"],
    ["10.0.0.0/24", "192.0.2.1", "192.0.2.1"],
    ["1", "10.0.0.1", "2001:db8::1"],
    ["2", "10.0.0.1", "198.51.100.1"],
    ["true", "10.0.0.1", "192.0.2.70"],
  ])("resolves the audit IP with proxy setting %s and peer %s", async (setting, remoteAddress, expected) => {
    const a = await app({ KYUI_TRUST_PROXY: setting });
    const res = await a.inject({ method: "POST", url: "/api/auth/login", remoteAddress,
      headers: { "x-forwarded-for": "192.0.2.70, 198.51.100.1, 2001:db8::1" }, payload: ADMIN });
    expect(res.statusCode).toBe(200);
    expect((await db.query("SELECT client_ip FROM audit WHERE action = 'login'")).rows).toEqual([{ client_ip: expected }]);
  });

  it("limits MFA separately for clients behind a trusted proxy", async () => {
    const a = await app({ KYUI_TRUST_PROXY: "10.0.0.1" });
    const attempt = (ip: string) => a.inject({ method: "POST", url: "/api/auth/mfa", remoteAddress: "10.0.0.1",
      headers: { "x-forwarded-for": ip }, payload: { challengeToken: "a".repeat(43), code: "invalid" } });
    for (let i = 0; i < 10; i++) expect((await attempt("192.0.2.1")).statusCode).toBe(401);
    expect((await attempt("192.0.2.1")).statusCode).toBe(429);
    expect((await attempt("192.0.2.2")).statusCode).toBe(401);
  });

  it("shares address locks across replicas without locking the account from another address", async () => {
    const first = await app();
    const second = await app();
    const state = async () => (await db.query(`SELECT failures, locked_until,
      extract(epoch FROM locked_until - last_failed_at)::int AS seconds FROM password_failures
      WHERE client = '127.0.0.1' AND account_key IN (SELECT id::text FROM users)`)).rows[0];
    for (let i = 0; i < 5; i++) {
      const pair = await Promise.all([login(first, ADMIN.email, "wrong"), login(second, ADMIN.email.toUpperCase(), "wrong")]);
      expect(pair.map(({ res }) => res.statusCode)).toEqual([401, 401]);
    }
    const initial = await state();
    expect(initial).toMatchObject({ failures: 10, seconds: 30 });
    const locked = await login(first);
    const unknown = await login(second, "unknown@example.test");
    expect(locked.res.statusCode).toBe(401);
    expect(locked.res.statusCode).toBe(unknown.res.statusCode);
    expect(locked.res.body).toBe(unknown.res.body);
    expect(locked.res.headers["cache-control"]).toBe(unknown.res.headers["cache-control"]);
    expect(locked.cookie).toBeUndefined();
    const otherIp = await second.inject({ method: "POST", url: "/api/auth/login", remoteAddress: "192.0.2.35", payload: ADMIN });
    expect(otherIp.statusCode).toBe(200);
    expect(await state()).toEqual(initial);
    await db.query("UPDATE password_failures SET locked_until = now() - interval '1 second'");
    expect((await login(second, ADMIN.email, "wrong")).res.statusCode).toBe(401);
    expect(await state()).toMatchObject({ failures: 11, seconds: 60 });
    await db.query("UPDATE password_failures SET locked_until = NULL, failures = 15");
    await login(first, ADMIN.email, "wrong");
    expect(await state()).toMatchObject({ failures: 15, seconds: 900 });
    await db.query("UPDATE password_failures SET locked_until = now() - interval '1 second'");
    expect((await login(first)).res.statusCode).toBe(200);
    expect(await state()).toBeUndefined();
  });

  it("slows distributed password attempts across replicas and accepts a correct password", async () => {
    const first = await app({ KYUI_ACCOUNT_FAILURE_LIMIT: "1" });
    const second = await app({ KYUI_ACCOUNT_FAILURE_LIMIT: "1" });
    const attempt = (a: FastifyInstance, i: number, password: string, unknown = false) => a.inject({ method: "POST",
      url: "/api/auth/login", remoteAddress: unknown ? `198.51.100.${i}` : `192.0.2.${i}`,
      payload: { email: unknown ? "unknown@example.test" : ADMIN.email, password } });
    for (let i = 1; i <= 10; i++) {
      const replica = i % 2 ? first : second;
      const [known, unknown] = await Promise.all([attempt(replica, i, "wrong"), attempt(replica, i, "wrong", true)]);
      expect(known.statusCode).toBe(401);
      expect(unknown.statusCode).toBe(401);
      expect(known.body).toBe(unknown.body);
    }
    const start = performance.now();
    const failed = await attempt(second, 11, "wrong");
    expect(failed.statusCode).toBe(401);
    expect(performance.now() - start).toBeGreaterThanOrEqual(950);
    const unknownStart = performance.now();
    const unknown = await attempt(first, 11, "wrong", true);
    expect(unknown.statusCode).toBe(401);
    expect(unknown.body).toBe(failed.body);
    expect(performance.now() - unknownStart).toBeGreaterThanOrEqual(950);
    expect((await attempt(first, 12, ADMIN.password)).statusCode).toBe(200);
  });

  it("expires old failures, normalizes IPv6 clients and supports disabling lockout", async () => {
    const a = await app({ KYUI_ACCOUNT_FAILURE_LIMIT: "1" });
    const attempt = (remoteAddress: string, password: string, replica = a) => replica.inject({ method: "POST",
      url: "/api/auth/login", remoteAddress, payload: { email: ADMIN.email, password } });
    expect((await attempt("2001:db8::1", "wrong")).statusCode).toBe(401);
    expect((await attempt("2001:db8::2", ADMIN.password)).statusCode).toBe(401);
    expect((await attempt("2001:db8:0:1::1", ADMIN.password)).statusCode).toBe(200);
    expect((await attempt("192.0.2.1", "wrong")).statusCode).toBe(401);
    expect((await attempt("::ffff:192.0.2.1", ADMIN.password)).statusCode).toBe(401);
    await db.query("UPDATE password_failures SET last_failed_at = now() - interval '31 minutes', locked_until = now() - interval '1 second'");
    expect((await attempt("192.0.2.1", "wrong")).statusCode).toBe(401);
    expect((await db.query("SELECT failures FROM password_failures WHERE client = '192.0.2.1'")).rows[0].failures).toBe(1);
    const legacy = await app({ KYUI_LOGIN_LOCKOUT: "false" });
    expect((await attempt("192.0.2.1", ADMIN.password, legacy)).statusCode).toBe(200);
    await expirePasswordFailures(db);
    expect((await db.query("SELECT client FROM password_failures WHERE client <> ''")).rows).toEqual([{ client: "192.0.2.1" }]);
  });

  it("bounds password failure records per account", async () => {
    const a = await app();
    await db.query(`INSERT INTO password_failures (account_key, client, failures, last_failed_at)
      SELECT id::text, '192.0.2.' || n, 1, now() - interval '1 minute'
      FROM users CROSS JOIN generate_series(1, 128) n`);
    expect((await login(a, ADMIN.email, "wrong")).res.statusCode).toBe(401);
    expect((await db.query("SELECT count(*)::int AS count FROM password_failures WHERE client <> ''")).rows[0].count).toBe(128);
    expect((await db.query("SELECT client FROM password_failures WHERE client = '127.0.0.1'")).rowCount).toBe(1);
  });

  it("works across replicas and restarts (sessions live in the database)", async () => {
    const a1 = await app();
    const { cookie } = await login(a1);
    await a1.close();
    const a2 = await app();
    const res = await a2.inject({ method: "GET", url: "/api/me", cookies: { [SESSION_COOKIE]: cookie! } });
    expect(res.statusCode).toBe(200);
    expect(res.json().user.email).toBe(ADMIN.email);
  });

  it.each([
    ["last_seen_at", "idle_timeout"],
    ["expires_at", "absolute_timeout"],
  ])("expires sessions past %s and records the reason once", async (field, reason) => {
    const a = await app();
    const { cookie } = await login(a);
    await db.query(`UPDATE sessions SET ${field} = now() - interval '2 hours'`);
    const requests = await Promise.all([1, 2].map(() => a.inject({ url: "/api/me", cookies: { [SESSION_COOKIE]: cookie! } })));
    expect(requests.map((request) => request.statusCode)).toEqual([401, 401]);
    const { rows } = await db.query("SELECT detail FROM audit WHERE action = 'session.expired'");
    expect(rows).toHaveLength(1);
    expect(rows[0].detail).toMatchObject({ reason, method: "local", sessionId: expect.any(String) });
  });

  it("logout revokes the session and requires the CSRF token", async () => {
    const a = await app();
    const { cookie, csrf } = await login(a);
    expect((await a.inject({ method: "POST", url: "/api/auth/logout", cookies: { [SESSION_COOKIE]: cookie! } })).statusCode).toBe(403);
    expect((await a.inject({ method: "POST", url: "/api/auth/logout", cookies: { [SESSION_COOKIE]: cookie! }, headers: { "x-csrf-token": csrf! } })).statusCode).toBe(204);
    expect((await a.inject({ method: "GET", url: "/api/me", cookies: { [SESSION_COOKIE]: cookie! } })).statusCode).toBe(401);
  });
});

describe("authorization", () => {
  it("requires a session for the API", async () => {
    const a = await app();
    for (const url of ["/api/me", "/api/connections", `/api/connections/${connId}/dashboard`]) {
      expect((await a.inject({ method: "GET", url })).statusCode).toBe(401);
    }
  });

  it("does not let a user change their own role or email (privilege escalation)", async () => {
    await db.query("INSERT INTO users (email, password_hash, role) VALUES ($1, $2, 'viewer')",
      ["viewer@example.test", await hashPassword("viewer-password-1")]);
    const a = await app();
    const { cookie, csrf } = await login(a, "viewer@example.test", "viewer-password-1");
    const res = await a.inject({ method: "POST", url: "/api/me/password", cookies: { [SESSION_COOKIE]: cookie! }, headers: { "x-csrf-token": csrf! },
      payload: { currentPassword: "viewer-password-1", newPassword: "new-password-123", role: "admin", email: ADMIN.email } });
    expect(res.statusCode).toBe(400);
    const { rows } = await db.query("SELECT role FROM users WHERE email = 'viewer@example.test'");
    expect(rows[0].role).toBe("viewer");
  });

  it("changes the own password and revokes the other sessions", async () => {
    const a = await app();
    const s1 = await login(a);
    const s2 = await login(a);
    const res = await a.inject({ method: "POST", url: "/api/me/password", cookies: { [SESSION_COOKIE]: s1.cookie! }, headers: { "x-csrf-token": s1.csrf! },
      payload: { currentPassword: ADMIN.password, newPassword: "a-new-admin-password" } });
    expect(res.statusCode).toBe(204);
    expect((await a.inject({ method: "GET", url: "/api/me", cookies: { [SESSION_COOKIE]: s2.cookie! } })).statusCode).toBe(401);
    expect((await a.inject({ method: "GET", url: "/api/me", cookies: { [SESSION_COOKIE]: s1.cookie! } })).statusCode).toBe(200);
  });
});

describe("dashboard", () => {
  it("rejects Admin API redirects for reads, writes and metrics before contacting the destination", async () => {
    const destination = Fastify();
    let received = 0;
    destination.addHook("onRequest", async () => { received++; });
    const cfg = config();
    const connections = new Connections(db, cfg.masterKey, cfg.gatewayPolicy);
    const a = await buildApp({ config: cfg, db, connections });
    try {
      redirectLocation = await destination.listen({ port: 0, host: "127.0.0.1" }) + "/private-target";
      const { cookie } = await login(a);
      kyoruxStatus = 302;
      const res = await a.inject({ url: `/api/connections/${connId}/dashboard`, cookies: { [SESSION_COOKIE]: cookie! } });
      expect(res.statusCode).toBe(502);
      expect(res.json().message).toMatch(/302.*redirect/i);
      expect(res.body).not.toContain(redirectLocation);

      const { client } = (await connections.client(connId))!;
      kyoruxStatus = 307;
      await expect(client.request("POST", "/services", ADMIN.email, { name: "test" }))
        .rejects.toMatchObject({ status: 502, message: expect.stringMatching(/307.*redirect/i) });

      kyoruxStatus = 308;
      await new MetricsCollector(db, connections, a.log).collect(connId);
      const { rows } = await db.query("SELECT last_ok, error FROM metric_status WHERE connection_id = $1", [connId]);
      expect(rows[0].last_ok).toBeNull();
      expect(rows[0].error).toMatch(/308.*redirect/i);
      expect(rows[0].error).not.toContain(redirectLocation);
      expect(kyoruxRequests.map((r) => r.url)).toEqual(["/", "/services", "/metrics"]);
      expect(kyoruxRequests.every((r) => r.headers["kong-admin-token"] === TOKEN)).toBe(true);
      expect(received).toBe(0);

      redirectLocation = undefined;
      for (const status of [300, 304, 399]) {
        kyoruxStatus = status;
        await expect(client.get("/", ADMIN.email)).rejects.toMatchObject({ status: 502 });
      }
    } finally {
      redirectLocation = undefined;
      await a.close();
      await connections.close();
      await destination.close();
    }
  });

  it("summarizes the Kyorux node and sends the token and the actor", async () => {
    const a = await app();
    const { cookie } = await login(a);
    const res = await a.inject({ method: "GET", url: `/api/connections/${connId}/dashboard`, cookies: { [SESSION_COOKIE]: cookie! } });
    expect(res.statusCode).toBe(200);
    const d = res.json();
    expect(d.node.version).toBe("3.9.4");
    expect(d.mode).toBe("db");
    expect(d.kyorux.adminAuth).toBe(true);
    expect(d.counts.services).toBe(1002);   // follows pagination
    expect(d.counts.routes).toBe(1);
    expect(d.plugins).toBe(3);
    expect(kyoruxRequests[0]!.headers["kong-admin-token"]).toBe(TOKEN);
    expect(kyoruxRequests[0]!.headers["x-kyorux-actor"]).toBe(ADMIN.email);
  });

  it("never returns the Admin API token or URL to the browser", async () => {
    const a = await app();
    const { cookie } = await login(a);
    const body = (await a.inject({ method: "GET", url: `/api/connections/${connId}/dashboard`, cookies: { [SESSION_COOKIE]: cookie! } })).body;
    expect(body).not.toContain("console-token");
    expect(body).not.toContain("127.0.0.1");
  });

  it("explains a rejected token without leaking details", async () => {
    kyoruxStatus = 401;
    const a = await app();
    const { cookie } = await login(a);
    const res = await a.inject({ method: "GET", url: `/api/connections/${connId}/dashboard`, cookies: { [SESSION_COOKIE]: cookie! } });
    expect(res.statusCode).toBe(502);
    expect(res.json().message).toMatch(/rejected the connection's Admin API token/);
  });
});

describe("connections", () => {
  const as = async (role: "viewer" | "editor" | "admin") => {
    const a = await app();
    if (role === "admin") return { a, ...(await login(a)) };
    const email = `${role}@example.test`;
    await db.query("INSERT INTO users (email, password_hash, role) VALUES ($1, $2, $3)", [email, await hashPassword(`${role}-password-1`), role]);
    return { a, ...(await login(a, email, `${role}-password-1`)) };
  };
  const send = (s: { a: FastifyInstance; cookie?: string; csrf?: string }, method: "POST" | "PATCH" | "DELETE", url: string, payload?: object) =>
    s.a.inject({ method, url, cookies: { [SESSION_COOKIE]: s.cookie! }, headers: { "x-csrf-token": s.csrf! }, ...(payload === undefined ? {} : { payload }) });
  const kyoruxUrl = () => `http://127.0.0.1:${(fakeKyorux.server.address() as { port: number }).port}`;
  const body = (extra: Record<string, unknown> = {}) => ({ name: "staging", url: kyoruxUrl(), env: "work", token: "staging-token-0123456789abcdef", ...extra });

  it("stores the token encrypted and bound to its row", async () => {
    const { rows } = await db.query("SELECT id, token_enc FROM connections");
    expect(rows[0].token_enc).not.toContain(TOKEN);
    const key = parseMasterKey(MASTER_KEY);
    expect(decryptSecret(key, rows[0].token_enc, `connection:${rows[0].id}`)).toBe(TOKEN);
    expect(() => decryptSecret(key, rows[0].token_enc, "connection:another-row")).toThrow();
    expect(() => decryptSecret(parseMasterKey(Buffer.alloc(32, 9).toString("base64")), rows[0].token_enc, `connection:${rows[0].id}`)).toThrow();
    expect(encryptSecret(key, "same", "aad")).not.toBe(encryptSecret(key, "same", "aad"));   // random IV
  });

  it("creates the bootstrap connection only once", async () => {
    const cfg = config();
    expect(await new Connections(db, cfg.masterKey, cfg.gatewayPolicy).bootstrap({ ...cfg.bootstrapConnection!, readOnly: false })).toBe("exists");
  });

  it("lets only admins create, edit and delete connections", async () => {
    for (const role of ["viewer", "editor"] as const) {
      const s = await as(role);
      expect((await send(s, "POST", "/api/connections", body())).statusCode).toBe(403);
      expect((await send(s, "PATCH", `/api/connections/${connId}`, body())).statusCode).toBe(403);
      expect((await send(s, "DELETE", `/api/connections/${connId}`)).statusCode).toBe(403);
      expect((await send(s, "POST", "/api/connections/test", body())).statusCode).toBe(403);
      expect((await s.a.inject({ method: "GET", url: "/api/connections", cookies: { [SESSION_COOKIE]: s.cookie! } })).statusCode).toBe(200);
    }
  });

  it("never returns a token to the browser", async () => {
    const s = await as("admin");
    const created = await send(s, "POST", "/api/connections", body());
    expect(created.statusCode).toBe(201);
    expect(created.json().hasToken).toBe(true);
    const list = await s.a.inject({ method: "GET", url: "/api/connections", cookies: { [SESSION_COOKIE]: s.cookie! } });
    for (const res of [created, list]) {
      expect(res.body).not.toContain("staging-token");
      expect(res.body).not.toContain(TOKEN);
      expect(res.body).not.toContain("token_enc");
    }
    const { rows } = await db.query("SELECT detail::text AS d FROM audit WHERE action = 'connection.created'");
    expect(rows[0].d).not.toContain("staging-token");
  });

  it("rejects unknown fields, bad URLs and duplicate names", async () => {
    const s = await as("admin");
    expect((await send(s, "POST", "/api/connections", body({ role: "admin" }))).statusCode).toBe(400);
    expect((await send(s, "POST", "/api/connections", body({ url: "file:///etc/passwd" }))).statusCode).toBe(400);
    expect((await send(s, "POST", "/api/connections", body({ env: "Live!" }))).statusCode).toBe(400);
    expect((await send(s, "POST", "/api/connections", body({ name: "default" }))).statusCode).toBe(409);
  });

  it("keeps the token when an edit omits it and removes it with null", async () => {
    const s = await as("admin");
    const edit = { name: "default", url: kyoruxUrl(), env: "live", tlsInsecure: false, readOnly: false };
    expect((await send(s, "PATCH", `/api/connections/${connId}`, edit)).json().hasToken).toBe(true);
    kyoruxRequests = [];
    await s.a.inject({ method: "GET", url: `/api/connections/${connId}/dashboard`, cookies: { [SESSION_COOKIE]: s.cookie! } });
    expect(kyoruxRequests[0]!.headers["kong-admin-token"]).toBe(TOKEN);
    expect((await send(s, "PATCH", `/api/connections/${connId}`, { ...edit, token: null })).json().hasToken).toBe(false);
    kyoruxRequests = [];
    await s.a.inject({ method: "GET", url: `/api/connections/${connId}/dashboard`, cookies: { [SESSION_COOKIE]: s.cookie! } });
    expect(kyoruxRequests[0]!.headers["kong-admin-token"]).toBeUndefined();
  });

  it("picks up an edit made on another replica", async () => {
    const s1 = await as("admin");
    const a2 = await app();
    const dash = (a: FastifyInstance) => a.inject({ method: "GET", url: `/api/connections/${connId}/dashboard`, cookies: { [SESSION_COOKIE]: s1.cookie! } });
    await dash(a2);
    await send(s1, "PATCH", `/api/connections/${connId}`, { name: "default", url: kyoruxUrl(), env: "play", tlsInsecure: false, readOnly: false, token: "rotated-token-0123456789abcdef" });
    kyoruxRequests = [];
    await dash(a2);
    expect(kyoruxRequests[0]!.headers["kong-admin-token"]).toBe("rotated-token-0123456789abcdef");
  });

  it("detects a read-only token without writing anything", async () => {
    const s = await as("admin");
    const dash = async () => (await s.a.inject({ method: "GET", url: `/api/connections/${connId}/dashboard`, cookies: { [SESSION_COOKIE]: s.cookie! } })).json();
    let d = await dash();
    expect(d.tokenRole).toBe("rw");
    expect(d.writable).toBe(true);
    const probe = kyoruxRequests.filter((r) => r.url.startsWith("/schemas/"));
    expect(probe.map((r) => r.url)).toEqual(["/schemas/services/validate"]);
    kyoruxReadOnlyToken = true;
    d = await dash();
    expect(d.tokenRole).toBe("ro");
    expect(d.writable).toBe(false);
  });

  it("is not writable when marked read-only", async () => {
    const s = await as("admin");
    await send(s, "PATCH", `/api/connections/${connId}`, { name: "default", url: kyoruxUrl(), env: "live", tlsInsecure: false, readOnly: true });
    const d = (await s.a.inject({ method: "GET", url: `/api/connections/${connId}/dashboard`, cookies: { [SESSION_COOKIE]: s.cookie! } })).json();
    expect(d.writable).toBe(false);
    expect(d.connection.readOnly).toBe(true);
  });

  it("applies the same URL rules to create, edit and both tests without auditing credentials", async () => {
    const s = await as("admin");
    for (const url of ["http://u:private-value@localhost", kyoruxUrl() + "/?private-value", kyoruxUrl() + "/#", "http://169.254.1.2"]) {
      const input = body({ url });
      expect((await send(s, "POST", "/api/connections", input)).statusCode).toBe(400);
      expect((await send(s, "PATCH", `/api/connections/${connId}`, input)).statusCode).toBe(400);
      expect((await send(s, "POST", "/api/connections/test", input)).statusCode).toBe(400);
      expect((await send(s, "POST", `/api/connections/${connId}/test`, input)).statusCode).toBe(400);
    }
    expect(kyoruxRequests).toHaveLength(0);
    const { rows } = await db.query("SELECT detail FROM audit WHERE action = 'connection.test'");
    expect(rows).toHaveLength(8);
    expect(JSON.stringify(rows)).not.toMatch(/private-value|staging-token/);
  });

  it("checks all DNS answers before saving and again on the actual socket", async () => {
    const url = kyoruxUrl().replace("127.0.0.1", "gateway.example.test");
    const a = await app({ KYUI_ALLOWED_GATEWAY_ORIGINS: [url, kyoruxUrl()].join(",") });
    const s = { a, ...await login(a) };
    const good = { address: "127.0.0.1", family: 4 };
    const blocked = { address: "64:ff9b::a9fe:102", family: 6 };
    const resolver: { lookup(host: string, options: { all: true }): Promise<typeof good[]> } = dns;
    const lookup = vi.spyOn(resolver, "lookup");
    try {
      for (const address of [{ address: "169.254.1.2", family: 4 }, { address: "fd00:ec2::23", family: 6 }, blocked]) {
        lookup.mockResolvedValueOnce([good, address]);
        expect((await send(s, "POST", "/api/connections", body({ url }))).statusCode).toBe(400);
      }
      lookup.mockResolvedValueOnce([good]).mockResolvedValueOnce([blocked]);
      expect((await send(s, "POST", "/api/connections/test", body({ url }))).statusCode).toBe(502);
      expect(lookup).toHaveBeenCalledTimes(5);
      expect(kyoruxRequests).toHaveLength(0);
      lookup.mockResolvedValue([good]);
      expect((await send(s, "POST", "/api/connections/test", body({ url }))).statusCode).toBe(200);
      expect((await send(s, "POST", "/api/connections/test", body({ url: url.replace("http:", "https:") }))).statusCode).toBe(400);
      const { rows } = await db.query("SELECT detail FROM audit WHERE action = 'connection.test' ORDER BY id");
      expect(rows.map(r => r.detail.status)).toEqual([502, 200, 400]);
      expect(rows[1].detail.url).toBe(url);
      expect(JSON.stringify(rows)).not.toContain("staging-token");
    } finally {
      lookup.mockRestore();
    }
  });

  it("preserves base paths and query parameters and stops redirects for JSON and text", async () => {
    const client = createKyoruxClient({ url: kyoruxUrl() + "/prefix/", tlsInsecure: false, token: TOKEN, caPem: null },
      config().gatewayPolicy);
    try {
      await expect(client.get("/redirect?size=2", ADMIN.email)).rejects.toThrow();
      await expect(client.text("/redirect", ADMIN.email, 1024)).rejects.toThrow();
      expect(kyoruxRequests.map(r => r.url)).toEqual(["/prefix/redirect?size=2", "/prefix/redirect"]);
    } finally {
      await client.close();
    }
  });

  it("keeps a replacement token bound to its destination during a stale edit", async () => {
    const cfg = config();
    const connections = new Connections(db, cfg.masterKey, cfg.gatewayPolicy);
    const original = (await connections.get(connId))!;
    const url = kyoruxUrl() + "/prefix";
    await connections.update(connId, { ...original, url, token: "replacement" });
    expect(await connections.update(connId, original)).toBeNull();
    expect(await connections.storedTarget(connId)).toEqual({ url, token: "replacement" });
  });

  it("enforces new destination rules on previously stored gateways", async () => {
    const a = await app({ KYUI_KYORUX_URL: "https://gateway.example.test", KYUI_ALLOWED_GATEWAY_ORIGINS: "https://gateway.example.test" });
    const { cookie } = await login(a);
    const res = await a.inject({ url: `/api/connections/${connId}/dashboard`, cookies: { [SESSION_COOKIE]: cookie! } });
    expect(res.statusCode).toBe(400);
    expect(kyoruxRequests).toHaveLength(0);
  });

  it("tests a connection before saving it", async () => {
    const s = await as("admin");
    const res = await send(s, "POST", "/api/connections/test", body());
    expect(res.statusCode).toBe(200);
    expect(res.json()).toMatchObject({ version: "3.9.4", mode: "db", tokenRole: "rw", adminAuth: true });
    expect((await db.query("SELECT count(*)::int AS n FROM connections")).rows[0].n).toBe(1);
  });

  it("deletes a connection and audits it", async () => {
    const s = await as("admin");
    expect((await send(s, "DELETE", `/api/connections/${connId}`)).statusCode).toBe(204);
    expect((await send(s, "DELETE", `/api/connections/${connId}`)).statusCode).toBe(404);
    expect((await s.a.inject({ method: "GET", url: `/api/connections/${connId}/dashboard`, cookies: { [SESSION_COOKIE]: s.cookie! } })).statusCode).toBe(404);
    const { rows } = await db.query("SELECT count(*)::int AS n FROM audit WHERE action = 'connection.deleted'");
    expect(rows[0].n).toBe(1);
  });
});

describe("connection test on edit", () => {
  it("uses the stored token when the edit keeps it", async () => {
    const a = await app();
    const { cookie, csrf } = await login(a);
    kyoruxRequests = [];
    const url = `http://127.0.0.1:${(fakeKyorux.server.address() as { port: number }).port}`;
    const res = await a.inject({ method: "POST", url: `/api/connections/${connId}/test`, cookies: { [SESSION_COOKIE]: cookie! }, headers: { "x-csrf-token": csrf! },
      payload: { name: "default", url, env: "play", tlsInsecure: false, readOnly: false } });
    expect(res.statusCode).toBe(200);
    expect(kyoruxRequests[0]!.headers["kong-admin-token"]).toBe(TOKEN);
    expect(res.body).not.toContain(TOKEN);
  });
});

describe("stored token never follows a new URL", () => {
  it("refuses to test or save a changed URL without the token again", async () => {
    const a = await app();
    const { cookie, csrf } = await login(a);
    const req = (method: "POST" | "PATCH", url: string, payload: object) =>
      a.inject({ method, url, cookies: { [SESSION_COOKIE]: cookie! }, headers: { "x-csrf-token": csrf! }, payload });
    const evil = { name: "default", url: "https://other-origin.example.test", env: "play", tlsInsecure: false, readOnly: false };
    kyoruxRequests = [];
    const t = await req("POST", `/api/connections/${connId}/test`, evil);
    expect(t.statusCode).toBe(400);
    expect(t.json().message).toMatch(/token again/);
    const p = await req("PATCH", `/api/connections/${connId}`, evil);
    expect(p.statusCode).toBe(400);
    const { rows } = await db.query("SELECT url FROM connections WHERE id = $1", [connId]);
    expect(rows[0].url).not.toContain("attacker");
    // with a new token the change is allowed
    expect((await req("PATCH", `/api/connections/${connId}`, { ...evil, url: rows[0].url + "/", token: "new-token-0123456789abcdef" })).statusCode).toBe(200);
  });
});

describe("connection-scoped access", () => {
  it("requires explicit local grants and audits their lifecycle without contacting inaccessible gateways", async () => {
    const a = await app({ KYUI_CONNECTION_SCOPED_ACCESS: "true" });
    try {
      const { cookie, csrf, res } = await login(a);
      const userId = res.json().user.id as string;
      const cookies = { [SESSION_COOKIE]: cookie! };
      const headers = { "x-csrf-token": csrf! };
      const data = `/api/connections/${connId}`;
      const grantUrl = `/api/connection-settings/${connId}/grants`;
      expect((await a.inject({ url: "/api/connections", cookies })).json()).toEqual({ data: [] });
      expect((await a.inject({ url: "/api/connection-settings", cookies })).json().data).toHaveLength(1);
      expect((await a.inject({ url: data + "/dashboard", cookies })).statusCode).toBe(404);
      expect((await a.inject({ method: "POST", url: data + "/test", cookies, headers })).statusCode).toBe(404);
      expect(kyoruxRequests).toHaveLength(0);

      const grant = (role: string) => a.inject({
        method: "PUT", url: grantUrl, cookies, headers, payload: { kind: "user", principal: userId, role },
      });
      expect((await grant("viewer")).statusCode).toBe(200);
      expect((await a.inject({ url: "/api/connections", cookies })).json().data[0].effectiveRole).toBe("viewer");
      expect((await a.inject({ url: data + "/dashboard", cookies })).json().writable).toBe(false);
      let count = kyoruxRequests.length;

      await db.query("UPDATE connections SET env = 'live', updated_at = clock_timestamp() WHERE id = $1", [connId]);
      const write = (extraHeaders = {}) => a.inject({
        method: "POST", url: data + "/entities/services", cookies, headers: { ...headers, ...extraHeaders }, payload: {},
      });
      expect((await write()).statusCode).toBe(403);
      expect(kyoruxRequests).toHaveLength(count);
      const updated = await grant("editor");
      expect(updated.statusCode).toBe(200);
      expect((await write()).statusCode).toBe(428);
      expect(kyoruxRequests).toHaveLength(count);
      await db.query("UPDATE connections SET read_only = true, updated_at = clock_timestamp() WHERE id = $1", [connId]);
      expect((await write({ "x-kyui-confirm": "default" })).statusCode).toBe(403);
      count = kyoruxRequests.length;

      expect((await a.inject({ method: "DELETE", url: grantUrl + "/" + updated.json().id, cookies, headers })).statusCode).toBe(204);
      expect((await a.inject({ url: data + "/dashboard", cookies })).statusCode).toBe(404);
      expect(kyoruxRequests).toHaveLength(count);
      const rows = (await db.query("SELECT action, detail FROM audit WHERE action LIKE 'connection.%' ORDER BY id")).rows;
      expect(rows.map(({ action }) => action)).toEqual([
        "connection.access_denied", "connection.access_denied", "connection.grant_created", "connection.access_denied",
        "connection.grant_updated", "connection.grant_removed", "connection.access_denied",
      ]);
      for (const row of rows) {
        expect(row.detail).toMatchObject({ connection: { id: connId }, requestId: expect.any(String), sessionId: expect.any(String) });
      }
      expect(new Set(rows.map((row) => row.detail.sessionId)).size).toBe(1);
      const audit = await a.inject({ url: "/api/audit?connection=" + connId, cookies });
      expect(audit.json().data).toHaveLength(rows.length);
    } finally {
      await a.close();
    }
  });
});
