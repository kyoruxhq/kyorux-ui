import { createHash, generateKeyPairSync, sign } from "node:crypto";
import type { FastifyInstance } from "fastify";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { buildApp, SESSION_COOKIE } from "../src/app.js";
import { loadConfig, OIDC_CALLBACK_PATH } from "../src/config.js";
import { bootstrapAdmin, expireSessions, hashPassword, sha256 } from "../src/lib/auth.js";
import { Connections } from "../src/lib/connections.js";
import { createDb, migrate } from "../src/lib/db.js";
import { totpAad } from "../src/lib/mfa.js";
import { encryptSecret } from "../src/lib/secrets.js";
import { decodeBase32, generateTotpSecret, totpAtStep } from "../src/lib/totp.js";

const issuer = "https://idp.example.test";
const clientId = "kyui-test";
const clientSecret = "synthetic-client-secret";
const callback = "https://console.example.test" + OIDC_CALLBACK_PATH;
const linked = { id: "33333333-3333-4333-8333-333333333333", email: "member@example.test", subject: "linked-user" };
const admin = { email: "admin@example.test", password: "test-admin-password" };
const provider = generateKeyPairSync("rsa", { modulusLength: 2048 });
const untrusted = generateKeyPairSync("rsa", { modulusLength: 2048 });
const dbUrl = process.env.KYUI_TEST_DATABASE_URL ?? "postgres://kyui:kyui@127.0.0.1:55432/kyui_test";
const db = createDb(dbUrl);
const otherDb = createDb(dbUrl);
const env = { KYUI_DATABASE_URL: dbUrl, KYUI_MASTER_KEY: Buffer.alloc(32, 42).toString("base64") };
const oidcEnv = {
  ...env,
  KYUI_OIDC_ISSUER: issuer, KYUI_OIDC_CLIENT_ID: clientId, KYUI_OIDC_CLIENT_SECRET: clientSecret,
  KYUI_OIDC_CALLBACK_URL: callback, KYUI_OIDC_SUBJECTS: JSON.stringify([{ subject: linked.subject, userId: linked.id }]),
};
const config = loadConfig(oidcEnv);
const browserCookie = "kyui_oidc_browser";
const mfaCookie = "kyui_oidc_mfa";
const reauthCookie = "kyui_oidc_reauth";
const apps: FastifyInstance[] = [];
const logs: string[] = [];
const codes = new Map<string, { authorization: URL; claims: Record<string, unknown>; invalidSignature: boolean }>();
const secrets: string[] = [];

async function replica(pool = db, settings = config) {
  const app = await buildApp({
    config: settings, db: pool, connections: new Connections(pool, settings.masterKey, settings.gatewayPolicy),
    logStream: { write: (line) => { logs.push(line); } },
  });
  apps.push(app);
  return app;
}

const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
function tokenResponse(entry: { authorization: URL; claims: Record<string, unknown>; invalidSignature: boolean }) {
  const now = Math.floor(Date.now() / 1000);
  const payload = encode({
    iss: issuer, sub: linked.subject, aud: clientId, iat: now, exp: now + 300, email: linked.email,
    nonce: entry.authorization.searchParams.get("nonce"), ...entry.claims,
  });
  const content = encode({ alg: "RS256", kid: "test-key" }) + "." + payload;
  const key = entry.invalidSignature ? untrusted.privateKey : provider.privateKey;
  const idToken = content + "." + sign("RSA-SHA256", Buffer.from(content), key).toString("base64url");
  const accessToken = "synthetic-provider-access-token";
  secrets.push(idToken, accessToken);
  return Response.json({ id_token: idToken, access_token: accessToken, token_type: "Bearer" });
}

function providerFetch(input: URL | RequestInfo, init?: RequestInit) {
  const request = input instanceof Request ? input : new Request(input, init);
  const url = new URL(request.url);
  expect(url.origin).toBe(issuer);
  if (url.pathname === "/.well-known/openid-configuration") {
    return Response.json({
      issuer, authorization_endpoint: issuer + "/authorize", token_endpoint: issuer + "/token",
      jwks_uri: issuer + "/jwks", response_types_supported: ["code"], subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["RS256"], token_endpoint_auth_methods_supported: ["client_secret_basic"],
      code_challenge_methods_supported: ["S256"],
    });
  }
  if (url.pathname === "/jwks") {
    return Response.json({ keys: [{ ...provider.publicKey.export({ format: "jwk" }), alg: "RS256", kid: "test-key" }] });
  }
  return request.text().then((body) => {
    expect(url.pathname).toBe("/token");
    expect(request.method).toBe("POST");
    const authorization = request.headers.get("authorization") ?? "";
    expect(authorization.startsWith("Basic ")).toBe(true);
    const credentials = Buffer.from(authorization.slice(6), "base64").toString().split(":").map(decodeURIComponent);
    expect(credentials).toEqual([clientId, clientSecret]);
    const form = new URLSearchParams(body);
    const entry = codes.get(form.get("code") ?? "");
    const verifier = form.get("code_verifier");
    expect(verifier).toBeTruthy();
    expect(form.get("redirect_uri")).toBe(callback);
    if (!entry || !verifier || createHash("sha256").update(verifier).digest("base64url") !== entry.authorization.searchParams.get("code_challenge")) {
      return Response.json({ error: "invalid_grant", error_description: "synthetic-provider-error-must-not-leak" }, { status: 400 });
    }
    secrets.push(verifier);
    return tokenResponse(entry);
  });
}

async function start(app: FastifyInstance, claims = {}, invalidSignature = false, cookies: Record<string, string> = {}) {
  const response = await app.inject({ url: "/api/auth/oidc/start", cookies });
  expect(response.statusCode).toBe(302);
  const url = new URL(response.headers.location!);
  expect(url.searchParams.get("code_challenge_method")).toBe("S256");
  expect(url.searchParams.get("redirect_uri")).toBe(callback);
  expect(url.searchParams.get("response_type")).toBe("code");
  const browser = response.cookies.find((cookie) => cookie.name === browserCookie)!;
  expect(browser).toMatchObject({ httpOnly: true, secure: true, sameSite: "Lax", path: OIDC_CALLBACK_PATH });
  const code = "synthetic-authorization-code-" + codes.size;
  codes.set(code, { authorization: url, claims, invalidSignature });
  const state = url.searchParams.get("state")!;
  secrets.push(code, state, browser.value, url.searchParams.get("nonce")!, url.searchParams.get("code_challenge")!);
  return { code, state, authorization: url, cookie: browser.value, url: OIDC_CALLBACK_PATH + "?" + new URLSearchParams({ code, state }) };
}

const complete = (app: FastifyInstance, attempt: Awaited<ReturnType<typeof start>>) =>
  app.inject({ url: attempt.url, cookies: { [browserCookie]: attempt.cookie },
    headers: { "request-id": "untrusted-request-id" } });

function denied(response: Awaited<ReturnType<typeof complete>>) {
  expect(response.headers.location).toBe("/?sso=failed");
  expect(response.cookies.some((cookie) => cookie.name === SESSION_COOKIE)).toBe(false);
}

beforeAll(async () => {
  await db.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public;");
  await migrate(db);
});
beforeEach(async () => {
  codes.clear();
  logs.length = 0;
  secrets.length = 0;
  vi.stubEnv("KYUI_LOG_LEVEL", "info");
  vi.stubGlobal("fetch", providerFetch);
  await db.query("TRUNCATE users, audit, oidc_login_attempts, connections, password_failures CASCADE");
  await bootstrapAdmin(db, admin);
  await db.query("INSERT INTO users (id, email, role, password_hash) VALUES ($1, $2, 'viewer', $3)",
    [linked.id, linked.email, await hashPassword("test-member-password")]);
});
afterEach(async () => {
  await Promise.all(apps.splice(0).map((app) => app.close()));
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});
afterAll(async () => Promise.all([db.end(), otherDb.end()]));

describe("enterprise OIDC sign-in", () => {
  it("validates configuration without echoing client credentials", async () => {
    expect(() => loadConfig({ ...env, KYUI_OIDC_CLIENT_SECRET: clientSecret })).toThrow("OIDC requires");
    expect(() => loadConfig({ ...oidcEnv, KYUI_COOKIE_SECURE: "false" })).toThrow("OIDC requires");
    expect(() => loadConfig({ ...oidcEnv, KYUI_OIDC_CALLBACK_URL: "https://console.example.test/other" })).toThrow("OIDC callback");
    expect(() => loadConfig({ ...oidcEnv, KYUI_OIDC_SUBJECTS: JSON.stringify([
      { subject: linked.subject, userId: linked.id }, { subject: linked.subject, userId: crypto.randomUUID() },
    ]) })).toThrow("Duplicate OIDC");
    const local = await replica(db, loadConfig(env));
    expect((await local.inject("/api/auth/options")).json()).toEqual({ oidcEnabled: false });
    expect((await local.inject("/api/auth/oidc/start")).statusCode).toBe(404);
  });

  it("allows federated sign-in while local password attempts are locked", async () => {
    const settings = { ...config, accountFailureLimit: 2 };
    const first = await replica(db, settings);
    const second = await replica(otherDb, settings);
    const login = (app: FastifyInstance, password: string) => app.inject({ method: "POST", url: "/api/auth/login",
      remoteAddress: "192.0.2.1", payload: { email: linked.email, password } });
    expect((await login(first, "wrong")).statusCode).toBe(401);
    expect((await login(second, "wrong")).statusCode).toBe(401);
    expect((await login(first, "test-member-password")).statusCode).toBe(401);
    const response = await complete(second, await start(first));
    expect(response.headers.location).toBe("/");
    expect(response.cookies.some(cookie => cookie.name === SESSION_COOKIE)).toBe(true);
    expect((await login(second, "test-member-password")).statusCode).toBe(401);
  });

  it("connects two replicas, preserves the local role and correlates a redacted audit", async () => {
    const first = await replica();
    const second = await replica(otherDb);
    expect((await first.inject("/api/auth/options")).json()).toEqual({ oidcEnabled: true });
    const attempt = await start(first, { groups: ["admins"] });
    const response = await complete(second, attempt);
    expect(response.headers.location).toBe("/");
    expect(response.headers["cache-control"]).toBe("no-store");
    expect(response.headers["referrer-policy"]).toBe("no-referrer");
    const session = response.cookies.find((cookie) => cookie.name === SESSION_COOKIE)!;
    expect(session).toMatchObject({ httpOnly: true, secure: true, sameSite: "Strict", path: "/" });
    const cookies = { [SESSION_COOKIE]: session.value };
    const me = await first.inject({ url: "/api/me", cookies });
    expect(me.json().user).toMatchObject({ id: linked.id, role: "viewer" });
    expect((await first.inject({ url: "/api/users", cookies })).statusCode).toBe(403);
    expect((await first.inject({ method: "POST", url: "/api/auth/logout", cookies })).statusCode).toBe(403);
    expect((await first.inject({ method: "POST", url: "/api/auth/logout", cookies,
      headers: { "x-csrf-token": me.json().csrfToken } })).statusCode).toBe(204);
    expect((await second.inject({ url: "/api/me", cookies })).statusCode).toBe(401);
    denied(await complete(first, attempt));
    const { rows } = await db.query("SELECT action, detail FROM audit ORDER BY id");
    const lifecycle = rows.filter((row) => ["login", "session.created", "session.logout"].includes(row.action));
    expect(lifecycle.map((row) => row.action)).toEqual(["login", "session.created", "session.logout"]);
    const sessionId = lifecycle[0]!.detail.sessionId;
    expect(sessionId).toMatch(/^[a-f0-9-]{36}$/);
    for (const entry of lifecycle) {
      expect(entry.detail).toMatchObject({ method: "oidc", provider: "configured-oidc", sessionId, requestId: expect.any(String) });
    }
    const sink = logs.join("") + JSON.stringify(rows);
    const callbackLog = logs.map((line) => JSON.parse(line)).find((line) => line.req?.url === OIDC_CALLBACK_PATH);
    const requestId = lifecycle[0]!.detail.requestId;
    expect(requestId).toMatch(/^[a-f0-9-]{36}$/);
    expect(callbackLog?.reqId).toBe(requestId);
    expect(lifecycle[2]!.detail.requestId).not.toBe(requestId);
    expect(sink).not.toContain("untrusted-request-id");
    for (const secret of [...secrets, session.value, sha256(session.value), me.json().csrfToken, clientSecret]) expect(sink).not.toContain(secret);
    expect(sink).not.toContain("?code=");
    expect(sink).not.toContain(linked.subject);
  });

  it.each([
    ["unknown subject with the linked email", { sub: "other-user" }, false, "unlinked_identity"],
    ["wrong issuer", { iss: "https://other.example.test" }, false, "invalid_provider_response"],
    ["wrong audience", { aud: "other-client" }, false, "invalid_provider_response"],
    ["expired token", { exp: 1 }, false, "invalid_provider_response"],
    ["wrong nonce", { nonce: "other-nonce" }, false, "invalid_provider_response"],
    ["wrong signature", {}, true, "invalid_provider_response"],
  ] as const)("rejects %s", async (_name, claims, invalidSignature, reason) => {
    const app = await replica();
    denied(await complete(app, await start(app, claims, invalidSignature)));
    expect((await db.query("SELECT detail FROM audit WHERE action = 'login.failed'")).rows[0]?.detail.reason).toBe(reason);
    expect((await db.query("SELECT 1 FROM sessions")).rowCount).toBe(0);
  });

  it("requests provider reauthentication after a federated logout and keeps local password changes behind local sign-in", async () => {
    const first = await replica();
    const second = await replica(otherDb);
    const initial = await start(first);
    expect(initial.authorization.searchParams.has("prompt")).toBe(false);
    const signedIn = await complete(second, initial);
    const cookies = { [SESSION_COOKIE]: signedIn.cookies.find((cookie) => cookie.name === SESSION_COOKIE)!.value };
    const me = await first.inject({ url: "/api/me", cookies });
    expect(me.json().canChangePassword).toBe(false);
    const headers = { "x-csrf-token": me.json().csrfToken };
    const deniedPasswordChange = await first.inject({ method: "POST", url: "/api/me/password", cookies, headers,
      payload: { currentPassword: "test-member-password", newPassword: "test-member-rotated-password" } });
    expect(deniedPasswordChange.statusCode).toBe(403);
    expect(deniedPasswordChange.json()).toEqual({ message: "Manage your SSO password with your identity provider" });

    const logout = await first.inject({ method: "POST", url: "/api/auth/logout", cookies, headers });
    const marker = logout.cookies.find((cookie) => cookie.name === reauthCookie)!;
    expect(marker).toMatchObject({ secure: true, httpOnly: true, path: "/api/auth/oidc/start", sameSite: "Lax" });
    const retry = await start(second, { sub: "unlinked" }, false, { [reauthCookie]: marker.value });
    expect(retry.authorization.searchParams.get("prompt")).toBe("login");
    const failed = await complete(first, retry);
    denied(failed);
    expect(failed.cookies.some((cookie) => cookie.name === reauthCookie)).toBe(false);
    const fresh = await start(second, {}, false, { [reauthCookie]: marker.value });
    expect(fresh.authorization.searchParams.get("prompt")).toBe("login");
    const completeAgain = await complete(first, fresh);
    expect(completeAgain.cookies.find((cookie) => cookie.name === reauthCookie)).toMatchObject({ value: "", path: "/api/auth/oidc/start" });

    const local = await second.inject({ method: "POST", url: "/api/auth/login",
      payload: { email: linked.email, password: "test-member-password" } });
    expect(local.statusCode).toBe(200);
    expect(local.json().canChangePassword).toBe(true);
    const localLogout = await second.inject({ method: "POST", url: "/api/auth/logout",
      cookies: { [SESSION_COOKIE]: local.cookies.find((cookie) => cookie.name === SESSION_COOKIE)!.value },
      headers: { "x-csrf-token": local.json().csrfToken } });
    expect(localLogout.cookies.some((cookie) => cookie.name === reauthCookie)).toBe(false);
  });

  it("rejects callback state and browser mismatches, and callback transaction expiry", async () => {
    const app = await replica();
    const attempt = await start(app);
    const second = await start(app);
    denied(await complete(app, { ...attempt, url: attempt.url.replace(attempt.state, second.state) }));
    denied(await complete(app, { ...attempt, cookie: second.cookie }));
    denied(await complete(app, { ...attempt, url: attempt.url + "&state=" + second.state }));
    await db.query("UPDATE oidc_login_attempts SET expires_at = clock_timestamp()");
    denied(await complete(app, attempt));
    expect((await db.query("SELECT 1 FROM sessions")).rowCount).toBe(0);
  });

  it("drops provider error text from Fastify output and audit records", async () => {
    const app = await replica();
    const attempt = await start(app);
    const providerError = "untrusted-provider-message";
    const url = OIDC_CALLBACK_PATH + "?" + new URLSearchParams({
      state: attempt.state, error: "access_denied", error_description: providerError,
    });
    denied(await complete(app, { ...attempt, url }));
    denied(await complete(app, attempt));
    const { rows } = await db.query("SELECT detail FROM audit WHERE action = 'login.failed' ORDER BY id");
    expect(rows.map((row) => row.detail.reason)).toEqual(["invalid_provider_response", "invalid_transaction"]);
    const sink = logs.join("") + JSON.stringify(rows);
    for (const value of [providerError, attempt.state, "error_description"]) expect(sink).not.toContain(value);
  });

  it("shares the account lockout between local and OIDC challenges", async () => {
    const settings = { ...config, accountFailureLimit: 1 };
    const first = await replica(db, settings);
    const second = await replica(otherDb, settings);
    const secret = generateTotpSecret();
    await db.query("UPDATE users SET totp_enabled_at = now(), totp_secret_enc = $2 WHERE id = $1",
      [linked.id, encryptSecret(config.masterKey, secret, totpAad(linked.id))]);
    const local = await first.inject({ method: "POST", url: "/api/auth/login",
      payload: { email: linked.email, password: "test-member-password" } });
    expect((await second.inject({ method: "POST", url: "/api/auth/login",
      payload: { email: linked.email, password: "wrong" } })).statusCode).toBe(401);
    expect((await db.query("SELECT failed_logins FROM users WHERE id = $1", [linked.id])).rows[0].failed_logins).toBe(0);
    const response = await complete(second, await start(first));
    expect(response.headers.location).toBe("/?sso=mfa");
    const challenge = response.cookies.find((cookie) => cookie.name === mfaCookie)!;
    const url = "/api/auth/mfa";
    const failed = await first.inject({ method: "POST", url, payload: { challengeToken: local.json().challengeToken, code: "bad" } });
    expect(failed.statusCode).toBe(401);
    const code = totpAtStep(decodeBase32(secret), Math.floor(Date.now() / 30_000));
    const denied = await second.inject({ method: "POST", url, cookies: { [mfaCookie]: challenge.value }, payload: { code } });
    expect(denied.statusCode).toBe(401);
    expect((await complete(second, await start(first))).headers.location).toBe("/?sso=failed");
    expect((await db.query("SELECT * FROM sessions")).rowCount).toBe(0);
  });

  it("preserves enrolled local MFA and password sign-in for the recovery administrator", async () => {
    const first = await replica();
    const second = await replica(otherDb);
    const secret = generateTotpSecret();
    await db.query("UPDATE users SET totp_enabled_at = now(), totp_secret_enc = $2 WHERE id = $1",
      [linked.id, encryptSecret(config.masterKey, secret, totpAad(linked.id))]);
    const response = await complete(second, await start(first, { amr: ["mfa"] }));
    expect(response.headers.location).toBe("/?sso=mfa");
    expect(response.cookies.some((cookie) => cookie.name === SESSION_COOKIE)).toBe(false);
    const challenge = response.cookies.find((cookie) => cookie.name === mfaCookie)!;
    expect(challenge).toMatchObject({ httpOnly: true, secure: true, sameSite: "Strict", path: "/api/auth/mfa" });
    const url = "/api/auth/mfa";
    const code = totpAtStep(decodeBase32(secret), Math.floor(Date.now() / 30_000));
    expect((await first.inject({ method: "POST", url, payload: { challengeToken: challenge.value, code } })).statusCode).toBe(401);
    const verified = await first.inject({ method: "POST", url, cookies: { [mfaCookie]: challenge.value }, payload: { code } });
    expect(verified.statusCode).toBe(200);
    expect(verified.json()).toMatchObject({ user: { id: linked.id, role: "viewer" }, mfaEnabled: true });
    const local = await second.inject({ method: "POST", url: "/api/auth/login", payload: admin });
    expect(local.statusCode).toBe(200);
    expect(local.json().user.role).toBe("admin");
    expect((await db.query("SELECT auth_method FROM sessions ORDER BY auth_method")).rows).toEqual([
      { auth_method: "local" }, { auth_method: "oidc" },
    ]);
  });
});

describe("OIDC connection grants", () => {
  it("expires active federated access across replicas and uses fresh provider roles at the next sign-in", async () => {
    const scoped = loadConfig({ ...oidcEnv, KYUI_CONNECTION_SCOPED_ACCESS: "true" });
    const first = await replica(db, scoped);
    const second = await replica(otherDb, scoped);
    const { rows: [connection] } = await db.query<{ id: string }>(
      "INSERT INTO connections (name, url) VALUES ('test', 'http://localhost:1') RETURNING id");
    const local = await first.inject({ method: "POST", url: "/api/auth/login", payload: admin });
    const adminCookies = { [SESSION_COOKIE]: local.cookies.find((cookie) => cookie.name === SESSION_COOKIE)!.value };
    const grant = await first.inject({ method: "PUT", url: `/api/connection-settings/${connection!.id}/grants`,
      cookies: adminCookies, headers: { "x-csrf-token": local.json().csrfToken },
      payload: { kind: "role", principal: "Gateway.Reader", role: "viewer" } });
    expect(grant.statusCode).toBe(200);

    const sso = await complete(second, await start(first, { roles: ["Gateway.Reader"] }));
    const cookies = { [SESSION_COOKIE]: sso.cookies.find((cookie) => cookie.name === SESSION_COOKIE)!.value };
    expect((await first.inject({ url: "/api/connections", cookies })).json().data).toMatchObject([{ id: connection!.id }]);
    const { rows: [session] } = await db.query<{ audit_id: string }>(
      `UPDATE sessions SET oidc_verified_at = clock_timestamp() - interval '30 minutes 1 second',
         last_seen_at = clock_timestamp() WHERE id_hash = $1 RETURNING audit_id`, [sha256(cookies[SESSION_COOKIE])]);
    const [firstRequest, secondRequest] = await Promise.all([
      first.inject({ url: "/api/connections", cookies }), second.inject({ url: "/api/me", cookies }),
      expireSessions(otherDb, scoped.sessionIdleMs, scoped.oidcSessionMaxMs),
    ]);
    expect([firstRequest.statusCode, secondRequest.statusCode]).toEqual([401, 401]);
    const { rows } = await db.query("SELECT detail FROM audit WHERE action = 'session.expired' AND detail->>'sessionId' = $1", [session!.audit_id]);
    expect(rows).toHaveLength(1);
    expect(rows[0].detail).toMatchObject({ method: "oidc", reason: "federated_reauthentication_required" });

    const renewed = await complete(first, await start(second, { roles: [] }));
    const renewedCookies = { [SESSION_COOKIE]: renewed.cookies.find((cookie) => cookie.name === SESSION_COOKIE)!.value };
    expect((await second.inject({ url: "/api/connections", cookies: renewedCookies })).json()).toEqual({ data: [] });

    const unavailable = await start(first);
    vi.stubGlobal("fetch", () => Promise.reject(new Error("synthetic provider outage")));
    denied(await complete(second, unavailable));
    expect((await second.inject({ method: "POST", url: "/api/auth/login", payload: admin })).statusCode).toBe(200);
    expect((await first.inject({ url: "/api/me", cookies: adminCookies })).statusCode).toBe(200);
  });

  it("allows only a local administrator to revoke all sessions and pending sign-ins once across replicas", async () => {
    const first = await replica();
    const second = await replica(otherDb);
    await db.query("UPDATE users SET role = 'admin' WHERE id = $1", [linked.id]);
    const local = await first.inject({ method: "POST", url: "/api/auth/login", payload: admin });
    const password = await second.inject({ method: "POST", url: "/api/auth/login",
      payload: { email: linked.email, password: "test-member-password" } });
    const sso = await complete(second, await start(first));
    const cookie = (response: typeof local) => ({ [SESSION_COOKIE]: response.cookies.find((item) => item.name === SESSION_COOKIE)!.value });
    const adminCookies = cookie(local);
    const ssoCookies = cookie(sso);
    const passwordCookies = cookie(password);
    const remote = await second.inject({ url: "/api/me", cookies: ssoCookies });
    expect(remote.json().canRevokeSessions).toBe(false);
    const revoke = (app: FastifyInstance, cookies = adminCookies, csrfToken = local.json().csrfToken) =>
      app.inject({ method: "POST", url: `/api/users/${linked.id}/sessions/revoke`, cookies,
        headers: { "x-csrf-token": csrfToken } });
    expect((await revoke(second, ssoCookies, remote.json().csrfToken)).statusCode).toBe(403);
    expect((await revoke(second, adminCookies, "invalid")).statusCode).toBe(403);

    const secret = generateTotpSecret();
    await db.query("UPDATE users SET totp_enabled_at = now(), totp_secret_enc = $2 WHERE id = $1",
      [linked.id, encryptSecret(config.masterKey, secret, totpAad(linked.id))]);
    const pending = await complete(second, await start(first));
    const challenge = pending.cookies.find((item) => item.name === mfaCookie)!;
    const attempt = await start(first);
    const responses = await Promise.all([revoke(first), revoke(second)]);
    expect(responses.map((response) => response.statusCode)).toEqual([200, 200]);
    expect(responses.map((response) => response.json().revoked).sort()).toEqual([0, 2]);
    expect((await first.inject({ url: "/api/me", cookies: ssoCookies })).statusCode).toBe(401);
    expect((await second.inject({ url: "/api/me", cookies: passwordCookies })).statusCode).toBe(401);
    const code = totpAtStep(decodeBase32(secret), Math.floor(Date.now() / 30_000));
    expect((await first.inject({ method: "POST", url: "/api/auth/mfa", cookies: { [mfaCookie]: challenge.value }, payload: { code } })).statusCode).toBe(401);
    denied(await complete(second, attempt));
    expect((await complete(second, await start(first))).headers.location).toBe("/?sso=mfa");

    const { rows } = await db.query("SELECT detail FROM audit WHERE action = 'session.revoked' ORDER BY detail->>'method'");
    const details = rows.map((row) => row.detail);
    expect(details).toEqual(["local", "oidc"].map((method) => ({ method, reason: "administrator_revoked", outcome: "success",
      actorId: local.json().user.id, sessionId: expect.any(String), requestId: expect.any(String) })));
    expect(new Set(details.map((detail) => detail.sessionId)).size).toBe(2);
    const sink = logs.join("") + JSON.stringify(details);
    for (const value of [...secrets, ssoCookies[SESSION_COOKIE], passwordCookies[SESSION_COOKIE], challenge.value]) {
      expect(sink).not.toContain(value);
    }
  });

  it("keeps approved grants across replicas and MFA, rejects unmapped routes, and applies grant revocation", async () => {
    const scoped = loadConfig({ ...oidcEnv, KYUI_CONNECTION_SCOPED_ACCESS: "true" });
    const first = await replica(db, scoped);
    const second = await replica(otherDb, scoped);
    const staging = "11111111-1111-4111-8111-111111111111";
    const live = "22222222-2222-4222-8222-222222222222";
    const hidden = "44444444-4444-4444-8444-444444444444";
    await db.query("INSERT INTO connections (id, name, url, env) VALUES ($1, 'staging', 'http://localhost:1', 'work'), ($2, 'live', 'http://localhost:1', 'live'), ($3, 'hidden', 'http://localhost:1', 'play')",
      [staging, live, hidden]);

    const local = await first.inject({ method: "POST", url: "/api/auth/login", payload: admin });
    expect(local.statusCode).toBe(200);
    const adminCookies = { [SESSION_COOKIE]: local.cookies.find((cookie) => cookie.name === SESSION_COOKIE)!.value };
    const adminHeaders = { "x-csrf-token": local.json().csrfToken as string };
    const grant = async (id: string, kind: "role" | "group", principal: string, role: string) => {
      const result = await first.inject({ method: "PUT", url: `/api/connection-settings/${id}/grants`,
        cookies: adminCookies, headers: adminHeaders, payload: { kind, principal, role } });
      expect(result.statusCode).toBe(200);
      return result.json().id as string;
    };
    const stagingGroup = "synthetic-staging-editors";
    await grant(staging, "role", "Staging.Reader", "viewer");
    const editorGrant = await grant(staging, "group", stagingGroup, "editor");
    await grant(live, "role", "Live.Reader", "viewer");

    await db.query("UPDATE users SET role = 'admin' WHERE id = $1", [linked.id]);
    const secret = generateTotpSecret();
    await db.query("UPDATE users SET totp_enabled_at = now(), totp_secret_enc = $2 WHERE id = $1",
      [linked.id, encryptSecret(scoped.masterKey, secret, totpAad(linked.id))]);
    const claims = { roles: ["Staging.Reader", "Live.Reader", "Unmapped.Admin"], groups: [stagingGroup] };
    const res = await complete(second, await start(first, claims));
    expect(res.headers.location).toBe("/?sso=mfa");
    const challenge = res.cookies.find((cookie) => cookie.name === mfaCookie)!;
    const code = totpAtStep(decodeBase32(secret), Math.floor(Date.now() / 30_000));
    const login = await first.inject({ method: "POST", url: "/api/auth/mfa", cookies: { [mfaCookie]: challenge.value }, payload: { code } });
    expect(login.statusCode).toBe(200);
    const cookies = { [SESSION_COOKIE]: login.cookies.find((cookie) => cookie.name === SESSION_COOKIE)!.value };
    const headers = { "x-csrf-token": login.json().csrfToken as string };
    const list = async () => (await second.inject({ url: "/api/connections", cookies })).json().data.map(
      (value: { id: string; effectiveRole: string }) => [value.id, value.effectiveRole],
    ).sort();
    expect(await list()).toEqual([[staging, "editor"], [live, "viewer"]]);
    expect((await second.inject({ url: "/api/me", cookies })).json().canAdminister).toBe(false);
    expect((await second.inject({ url: "/api/users", cookies })).statusCode).toBe(403);
    expect((await second.inject({ url: "/api/connection-settings", cookies })).statusCode).toBe(403);
    for (const path of [
      "/dashboard", "/entities/services", "/entities/services/s/routes", "/schemas/entities/services",
      "/schemas/plugins/key-auth", "/plugins/available", "/certificates/overview", "/upstreams/u/health",
      "/metrics", "/metrics/status", "/metrics/top",
    ]) {
      expect((await second.inject({ url: `/api/connections/${hidden}${path}`, cookies })).statusCode).toBe(404);
    }
    expect((await second.inject({ method: "PUT", url: `/api/connections/${hidden}/upstreams/u/targets/t/healthy`, cookies, headers })).statusCode).toBe(404);
    expect((await second.inject({ method: "POST", url: `/api/connections/${live}/entities/services`, cookies, headers, payload: {} })).statusCode).toBe(403);
    expect((await second.inject({ method: "POST", url: `/api/connections/${staging}/entities/consumers/c/key-auth/k/reveal`, cookies, headers })).statusCode).toBe(403);
    for (const path of ["/metrics", "/metrics/top"]) {
      expect((await second.inject({ url: `/api/connections/${live}${path}`, cookies })).statusCode).toBe(200);
    }
    const metricsUpdate = { method: "PATCH" as const, url: `/api/connections/${staging}/metrics`, payload: { collect: false } };
    expect((await second.inject({ ...metricsUpdate, cookies, headers })).statusCode).toBe(403);
    expect((await first.inject({ ...metricsUpdate, cookies: adminCookies, headers: adminHeaders })).statusCode).toBe(404);
    const removed = await first.inject({ method: "DELETE", url: `/api/connection-settings/${staging}/grants/${editorGrant}`, cookies: adminCookies, headers: adminHeaders });
    expect(removed.statusCode).toBe(204);
    expect(await list()).toEqual([[staging, "viewer"], [live, "viewer"]]);
    const sink = logs.join("") + JSON.stringify((await db.query("SELECT detail FROM audit")).rows);
    expect(sink).not.toContain(stagingGroup);
    expect(sink).not.toContain("Unmapped.Admin");
  });

  it("ignores group overage and malformed claims while preserving independent app roles", async () => {
    const scoped = loadConfig({ ...oidcEnv, KYUI_CONNECTION_SCOPED_ACCESS: "true" });
    const a = await replica(db, scoped);
    const { rows: [conn] } = await db.query<{ id: string }>(
      "INSERT INTO connections (name, url) VALUES ('live', 'http://localhost:1') RETURNING id");
    const res = await a.inject({ method: "POST", url: "/api/auth/login", payload: admin });
    const adminCookies = { [SESSION_COOKIE]: res.cookies.find((item) => item.name === SESSION_COOKIE)!.value };
    for (const grant of [{ kind: "role", principal: "Reader", role: "viewer" }, { kind: "group", principal: "editors", role: "editor" }]) {
      const response = await a.inject({ method: "PUT", url: `/api/connection-settings/${conn!.id}/grants`, cookies: adminCookies,
        headers: { "x-csrf-token": res.json().csrfToken }, payload: grant });
      expect(response.statusCode).toBe(200);
    }
    for (const claims of [
      { roles: ["Reader"], groups: ["editors"], hasgroups: true },
      { roles: ["Reader"], groups: ["editors", 1] },
      { roles: ["Reader"], _claim_names: { groups: "source" }, _claim_sources: { source: { endpoint: "https://never-fetch.example.test" } } },
    ]) {
      const sso = await complete(a, await start(a, claims));
      const cookies = { [SESSION_COOKIE]: sso.cookies.find((item) => item.name === SESSION_COOKIE)!.value };
      const list = await a.inject({ url: "/api/connections", cookies });
      expect(list.json().data).toMatchObject([{ id: conn!.id, effectiveRole: "viewer" }]);
    }
    const unscoped = await replica(db);
    const legacy = await complete(unscoped, await start(unscoped, { roles: ["Reader"] }));
    const cookies = { [SESSION_COOKIE]: legacy.cookies.find((item) => item.name === SESSION_COOKIE)!.value };
    expect((await a.inject({ url: "/api/connections", cookies })).json()).toEqual({ data: [] });
  });
});
