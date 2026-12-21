import type { FastifyInstance } from "fastify";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { buildApp, SESSION_COOKIE } from "../src/app.js";
import { loadConfig } from "../src/config.js";
import { bootstrapAdmin, hashPassword, sha256, type Role } from "../src/lib/auth.js";
import { Connections } from "../src/lib/connections.js";
import { createDb, migrate } from "../src/lib/db.js";
import { decryptSecret } from "../src/lib/secrets.js";
import { decodeBase32, totpAtStep } from "../src/lib/totp.js";

const URL = process.env.KYUI_TEST_DATABASE_URL ?? "postgres://kyui:kyui@127.0.0.1:55432/kyui_test";
const config = loadConfig({
  KYUI_DATABASE_URL: URL, KYUI_COOKIE_SECURE: "false", KYUI_MASTER_KEY: Buffer.alloc(32, 8).toString("base64"),
});
const db = createDb(URL);
const ADMIN = { email: "admin@example.test", password: "test-admin-password" };
const MEMBER = { email: "member@example.test", password: "test-member-password" };
const RESET = "test-reset-password";
const STEP = 41152263;
const NOW = STEP * 30_000 + 1000;
const apps: FastifyInstance[] = [];
let app: FastifyInstance;

type Auth = { cookie: string; csrf: string };

async function replica(settings = config) {
  const a = await buildApp({ config: settings, db, connections: new Connections(db, settings.masterKey, settings.gatewayPolicy) });
  apps.push(a);
  return a;
}

function credentials(account = ADMIN, a = app) {
  return a.inject({ method: "POST", url: "/api/auth/login", payload: account });
}

function session(response: Awaited<ReturnType<typeof credentials>>): Auth {
  expect(response.statusCode).toBe(200);
  const cookie = response.cookies.find((c) => c.name === SESSION_COOKIE)?.value;
  const csrf = response.json().csrfToken;
  expect(Boolean(cookie && csrf)).toBe(true);
  return { cookie: cookie!, csrf };
}

function send(auth: Auth | undefined, method: "GET" | "POST" | "PATCH" | "DELETE", url: string, payload?: object, a = app) {
  return a.inject({
    method, url, ...(auth && { cookies: { [SESSION_COOKIE]: auth.cookie }, headers: { "x-csrf-token": auth.csrf } }),
    ...(payload !== undefined && { payload }),
  });
}

async function addUser(role: Role, account = MEMBER) {
  const { rows } = await db.query<{ id: string }>(
    "INSERT INTO users (email, password_hash, role) VALUES ($1, $2, $3) RETURNING id",
    [account.email, await hashPassword(account.password), role]);
  return rows[0]!.id;
}

async function findAdmin() {
  return (await db.query<{ id: string }>("SELECT id FROM users WHERE email = $1", [ADMIN.email])).rows[0]!.id;
}

async function setup(auth: Auth, currentPassword = MEMBER.password) {
  const response = await send(auth, "POST", "/api/me/mfa/setup", { currentPassword });
  expect(response.statusCode).toBe(200);
  expect(response.headers["cache-control"]).toBe("no-store");
  return response.json().secret as string;
}

function codeAt(secret: string, step = STEP) {
  return totpAtStep(decodeBase32(secret), step);
}

async function enroll(auth: Auth, currentPassword = MEMBER.password) {
  const secret = await setup(auth, currentPassword);
  const response = await send(auth, "POST", "/api/me/mfa/confirm", { currentPassword, code: codeAt(secret, STEP - 1) });
  expect(response.statusCode).toBe(200);
  const recoveryCodes = response.json().recoveryCodes as string[];
  expect(new Set(recoveryCodes).size).toBe(10);
  expect(response.headers["cache-control"]).toBe("no-store");
  return { secret, recoveryCodes };
}

async function challenge(account = MEMBER) {
  const response = await credentials(account);
  expect(response.statusCode).toBe(200);
  expect(response.cookies).toHaveLength(0);
  expect(Object.keys(response.json()).sort()).toEqual(["challengeToken", "mfaRequired"]);
  expect(response.json().mfaRequired).toBe(true);
  return response.json().challengeToken as string;
}

const mfa = (challengeToken: string, code: string, a = app) =>
  send(undefined, "POST", "/api/auth/mfa", { challengeToken, code }, a);

beforeAll(async () => {
  await db.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public;");
  const results = await Promise.all([migrate(db), migrate(db)]);
  expect(results.filter((applied) => applied.includes("004_users_mfa.sql"))).toHaveLength(1);
  expect(results.filter((applied) => applied.length === 0)).toHaveLength(1);
});
beforeEach(async () => {
  await db.query("TRUNCATE users, audit, password_failures CASCADE");
  await bootstrapAdmin(db, ADMIN);
  app = await replica();
  vi.spyOn(Date, "now").mockReturnValue(NOW);
});
afterEach(async () => {
  vi.restoreAllMocks();
  await Promise.all(apps.splice(0).map((a) => a.close()));
});
afterAll(async () => db.end());

describe("console user administration", () => {
  it.each([
    ["GET", "", undefined, 200],
    ["POST", "", { email: "other@example.test", role: "admin", password: MEMBER.password }, 201],
    ["PATCH", "/role", { role: "editor" }, 204],
    ["POST", "/password", { password: RESET }, 204],
    ["POST", "/mfa/reset", { currentPassword: ADMIN.password }, 204],
    ["DELETE", "", undefined, 204],
  ] as const)("authorizes %s /api/users…%s only for admins", async (method, suffix, payload, status) => {
    const target = await addUser("viewer");
    const editor = { ...MEMBER, email: "editor@example.test" };
    await addUser("editor", editor);
    const url = status === 200 || status === 201 ? "/api/users" : `/api/users/${target}${suffix}`;
    expect((await send(undefined, method, url, payload)).statusCode).toBe(401);
    for (const account of [MEMBER, editor]) {
      expect((await send(session(await credentials(account)), method, url, payload)).statusCode).toBe(403);
    }
    const admin = session(await credentials());
    if (method !== "GET") expect((await send({ ...admin, csrf: "wrong" }, method, url, payload)).statusCode).toBe(403);
    expect((await send(admin, method, url, payload)).statusCode).toBe(status);
  });

  it("normalizes email, rejects duplicates, and only returns a generated password at creation", async () => {
    const admin = session(await credentials());
    const create = (data: object) => send(admin, "POST", "/api/users", data);
    expect((await create({ email: MEMBER.email, role: "viewer", password: "short" })).statusCode).toBe(400);
    expect((await create({ email: MEMBER.email, role: "viewer", password: MEMBER.password, extra: true })).statusCode).toBe(400);
    const generated = await create({ email: MEMBER.email.toUpperCase(), role: "viewer", generatePassword: true });
    expect(generated.statusCode).toBe(201);
    expect(generated.headers["cache-control"]).toBe("no-store");
    const { id, email, generatedPassword, lastLoginAt } = generated.json();
    expect(email).toBe(MEMBER.email);
    expect(lastLoginAt).toBeNull();
    expect(typeof generatedPassword === "string" && generatedPassword.length >= 12).toBe(true);
    expect((await create({ email: MEMBER.email, role: "editor", password: MEMBER.password })).statusCode).toBe(409);
    session(await credentials({ email: MEMBER.email.toUpperCase(), password: generatedPassword }));
    const list = await send(admin, "GET", "/api/users");
    const member = list.json().data.find((user: { id: string }) => user.id === id);
    expect(Object.keys(member).sort()).toEqual(["createdAt", "email", "id", "lastLoginAt", "mfaEnabled", "role"]);
    expect(member.lastLoginAt).toEqual(expect.any(String));
    expect(list.body.includes(generatedPassword)).toBe(false);
    const audit = await db.query("SELECT detail FROM audit");
    expect(JSON.stringify(audit.rows).includes(generatedPassword)).toBe(false);
    expect((await db.query("SELECT password_hash FROM users WHERE id = $1", [id])).rows[0].password_hash.startsWith("$argon2id$")).toBe(true);
  });

  it("rejects self-role changes and self-deletion when another admin exists", async () => {
    await addUser("admin");
    const auth = session(await credentials());
    const id = await findAdmin();
    expect((await send(auth, "PATCH", `/api/users/${id}/role`, { role: "viewer" })).statusCode).toBe(403);
    expect((await send(auth, "DELETE", `/api/users/${id}`)).statusCode).toBe(403);
  });

  it("protects the last admin with a 409 when demoting or deleting it", async () => {
    const auth = session(await credentials());
    const url = `/api/users/${await findAdmin()}`;
    for (const response of [
      await send(auth, "PATCH", `${url}/role`, { role: "viewer" }),
      await send(auth, "DELETE", url),
    ]) {
      expect(response.statusCode).toBe(409);
      expect(response.json().message).toMatch(/last administrator/);
    }
  });

  it("keeps exactly one admin when two admins demote each other on separate replicas", async () => {
    const id = await findAdmin();
    const otherId = await addUser("admin");
    const first = session(await credentials());
    const second = session(await credentials(MEMBER));
    const otherApp = await replica();
    const responses = await Promise.all([
      send(first, "PATCH", `/api/users/${otherId}/role`, { role: "editor" }),
      send(second, "PATCH", `/api/users/${id}/role`, { role: "editor" }, otherApp),
    ]);
    const [success, denied] = responses.map((r) => r.statusCode).sort();
    expect(success).toBe(204);
    // A request that reaches the preHandler after revocation sees no session.
    expect([401, 403]).toContain(denied);
    expect((await db.query("SELECT id FROM users WHERE role = 'admin'")).rowCount).toBe(1);
  });

  it("serializes first-admin bootstrap across replicas", async () => {
    await db.query("TRUNCATE users CASCADE");
    expect((await Promise.all([bootstrapAdmin(db, ADMIN), bootstrapAdmin(db, ADMIN)])).sort()).toEqual(["created", "exists"]);
  });

  it("rejects unexpected fields on all account and administration writes", async () => {
    const id = await addUser("viewer");
    const viewer = session(await credentials(MEMBER));
    const admin = session(await credentials());
    for (const [path, payload] of [
      ["password", { currentPassword: MEMBER.password, newPassword: RESET }],
      ["mfa/setup", { currentPassword: MEMBER.password }], ["mfa/confirm", { currentPassword: MEMBER.password, code: "123456" }],
      ["mfa/disable", { currentPassword: MEMBER.password, code: "123456" }],
    ] as const) {
      expect((await send(viewer, "POST", `/api/me/${path}`, { ...payload, role: "admin" })).statusCode).toBe(400);
    }
    const user = `/api/users/${id}`;
    expect((await send(admin, "PATCH", `${user}/role`, { role: "editor", email: ADMIN.email })).statusCode).toBe(400);
    expect((await send(admin, "POST", `${user}/password`, { password: RESET, role: "admin" })).statusCode).toBe(400);
    expect((await send(admin, "POST", `${user}/mfa/reset`, { role: "admin" })).statusCode).toBe(400);
    expect((await send(admin, "DELETE", user, { role: "admin" })).statusCode).toBe(400);
  });

  it("revokes all sessions and outstanding challenges on role, password and MFA changes", async () => {
    const id = await addUser("viewer");
    const admin = session(await credentials());
    const auth = session(await credentials(MEMBER));
    const { recoveryCodes } = await enroll(auth);
    const root = `/api/users/${id}`;
    const previous = await challenge();
    expect((await send(admin, "PATCH", `${root}/role`, { role: "editor" })).statusCode).toBe(204);
    expect((await send(auth, "GET", "/api/me")).statusCode).toBe(401);
    expect((await mfa(previous, recoveryCodes[0]!)).statusCode).toBe(401);

    const asEditor = session(await mfa(await challenge(), recoveryCodes[0]!));
    const beforeReset = await challenge();
    await db.query("UPDATE users SET locked_until = now() + interval '1 minute' WHERE id = $1", [id]);
    expect((await send(admin, "POST", `${root}/password`, { password: RESET })).statusCode).toBe(204);
    expect((await send(asEditor, "GET", "/api/me")).statusCode).toBe(401);
    expect((await credentials(MEMBER)).statusCode).toBe(401);
    expect((await mfa(beforeReset, recoveryCodes[1]!)).statusCode).toBe(401);

    const changed = { ...MEMBER, password: RESET };
    const afterReset = session(await mfa(await challenge(changed), recoveryCodes[1]!));
    const beforeMfaReset = await challenge(changed);
    expect((await send(admin, "POST", `${root}/mfa/reset`, { currentPassword: ADMIN.password })).statusCode).toBe(204);
    expect((await send(afterReset, "GET", "/api/me")).statusCode).toBe(401);
    expect((await mfa(beforeMfaReset, recoveryCodes[2]!)).statusCode).toBe(401);
    expect((await credentials(changed)).json()).toMatchObject({ user: { role: "editor" }, mfaEnabled: false });
  });

  it("cascades deleted sessions and preserves the deleted user's email in audit", async () => {
    const id = await addUser("viewer");
    const admin = session(await credentials());
    const member = session(await credentials(MEMBER));
    expect((await send(admin, "DELETE", `/api/users/${id}`)).statusCode).toBe(204);
    expect((await send(member, "GET", "/api/me")).statusCode).toBe(401);
    const { rows } = await db.query("SELECT user_id, user_email, action, detail FROM audit ORDER BY id");
    expect(rows).toContainEqual(expect.objectContaining({ action: "login", user_id: null, user_email: MEMBER.email }));
    expect(rows).toContainEqual(expect.objectContaining({ action: "user.deleted", detail: { id, email: MEMBER.email } }));
  });
});

describe("TOTP enrollment and login", () => {
  it("checks the acting user's password before setup, confirmation and administrator reset", async () => {
    const id = await addUser("editor");
    const auth = session(await credentials(MEMBER));
    const admin = session(await credentials());
    const secret = await setup(auth);
    const code = codeAt(secret);
    for (const [url, payload] of [["/api/me/mfa/setup", {}], ["/api/me/mfa/confirm", { code }]] as const) {
      expect((await send(auth, "POST", url, payload)).statusCode).toBe(400);
      expect((await send(auth, "POST", url, { ...payload, currentPassword: "wrong" })).statusCode).toBe(403);
    }
    const confirmed = await send(auth, "POST", "/api/me/mfa/confirm", { code, currentPassword: MEMBER.password });
    expect(confirmed.statusCode).toBe(200);
    expect((await send(auth, "POST", "/api/me/mfa/setup", { currentPassword: MEMBER.password })).statusCode).toBe(409);
    const reset = `/api/users/${id}/mfa/reset`;
    expect((await send(admin, "POST", reset)).statusCode).toBe(400);
    expect((await send(admin, "POST", reset, { currentPassword: MEMBER.password })).statusCode).toBe(403);
    expect((await send(auth, "GET", "/api/me")).json().mfaEnabled).toBe(true);
    expect((await send(admin, "POST", reset, { currentPassword: ADMIN.password })).statusCode).toBe(204);
  });

  it("supports the explicit legacy enrollment setting", async () => {
    const legacy = await replica({ ...config, mfaRequirePassword: false });
    const auth = session(await credentials(ADMIN, legacy));
    const res = await send(auth, "POST", "/api/me/mfa/setup", undefined, legacy);
    expect(res.statusCode).toBe(200);
    expect((await send(auth, "POST", "/api/me/mfa/confirm", { code: codeAt(res.json().secret) }, legacy)).statusCode).toBe(200);
  });

  it("shares the lockout between password confirmation and MFA enrollment codes", async () => {
    const id = await addUser("editor");
    const settings = { ...config, accountFailureLimit: 2 };
    const a = await replica(settings);
    const b = await replica(settings);
    const auth = session(await credentials(MEMBER, a));
    const secret = await setup(auth);
    const confirm = (replica: FastifyInstance, currentPassword: string, code: string) =>
      send(auth, "POST", "/api/me/mfa/confirm", { currentPassword, code }, replica);
    expect((await confirm(a, "wrong", codeAt(secret))).statusCode).toBe(403);
    expect((await confirm(b, MEMBER.password, "wrong")).statusCode).toBe(400);
    expect((await confirm(a, MEMBER.password, codeAt(secret))).statusCode).toBe(403);
    expect((await send(auth, "GET", "/api/me", undefined, b)).json().mfaEnabled).toBe(false);
    await db.query("UPDATE users SET confirmation_locked_until = now() - interval '1 second' WHERE id = $1", [id]);
    expect((await confirm(b, MEMBER.password, codeAt(secret))).statusCode).toBe(200);
  });

  it("locks password attempts across replicas and clears failures on success or expiry", async () => {
    const a = await replica({ ...config, accountFailureLimit: 2 });
    const b = await replica({ ...config, accountFailureLimit: 2 });
    const wrong = { email: ADMIN.email.toUpperCase(), password: "wrong" };
    expect((await credentials(wrong, a)).statusCode).toBe(401);
    session(await credentials(ADMIN, b));
    await Promise.all([credentials(wrong, a), credentials(wrong, b)]);
    expect((await credentials(ADMIN, a)).statusCode).toBe(401);
    expect((await db.query("SELECT failures FROM password_failures WHERE client <> ''")).rows[0].failures).toBe(2);
    await db.query("UPDATE password_failures SET locked_until = now() - interval '1 second'");
    session(await credentials(ADMIN, b));
    expect((await db.query("SELECT 1 FROM password_failures")).rowCount).toBe(0);
  });

  it("allows an active session to confirm its password during a sign-in address lock", async () => {
    const settings = { ...config, accountFailureLimit: 2 };
    const first = await replica(settings);
    const second = await replica(settings);
    const auth = session(await credentials(ADMIN, first));
    const wrong = { ...ADMIN, password: "wrong" };
    expect((await credentials(wrong, first)).statusCode).toBe(401);
    expect((await credentials(wrong, second)).statusCode).toBe(401);
    expect((await credentials(ADMIN, second)).statusCode).toBe(401);
    expect((await send(auth, "POST", "/api/me/password", { currentPassword: ADMIN.password, newPassword: RESET }, second)).statusCode).toBe(204);
    expect((await db.query("SELECT 1 FROM password_failures")).rowCount).toBe(0);
    session(await credentials({ ...ADMIN, password: RESET }, first));
  });

  it("locks all outstanding MFA challenges across replicas until the account lock expires", async () => {
    const id = await addUser("editor");
    const { recoveryCodes } = await enroll(session(await credentials(MEMBER)));
    const other = await replica();
    const first = await challenge();
    const second = await challenge();
    const third = await challenge();
    for (let i = 0; i < 5; i++) {
      const pair = await Promise.all([mfa(first, "bad"), mfa(second, "bad", other)]);
      expect(pair.map(r => r.statusCode)).toEqual(i === 4 ? [429, 429] : [401, 401]);
    }
    expect((await credentials(MEMBER, other)).statusCode).toBe(401);
    expect((await mfa(third, recoveryCodes[0]!, await replica())).statusCode).toBe(401);
    expect((await db.query("SELECT failed_logins FROM users WHERE id = $1", [id])).rows[0].failed_logins).toBe(10);
    await db.query("UPDATE users SET locked_until = now() - interval '1 second' WHERE id = $1", [id]);
    session(await mfa(third, recoveryCodes[0]!, other));
    expect((await db.query("SELECT failed_logins FROM users WHERE id = $1", [id])).rows[0].failed_logins).toBe(0);
  });

  it("encrypts pending setup, binds it to the user and enables MFA only after confirmation", async () => {
    const id = await addUser("editor");
    const auth = session(await credentials(MEMBER));
    const other = session(await credentials(MEMBER));
    const secret = await setup(auth);
    const { rows: [stored] } = await db.query("SELECT totp_secret_enc, totp_enabled_at FROM users WHERE id = $1", [id]);
    expect(stored.totp_enabled_at).toBeNull();
    expect(stored.totp_secret_enc.includes(secret)).toBe(false);
    expect(decryptSecret(config.masterKey, stored.totp_secret_enc, `totp:${id}`) === secret).toBe(true);
    expect(() => decryptSecret(config.masterKey, stored.totp_secret_enc, `totp:unknown-user`)).toThrow();
    expect((await credentials(MEMBER)).json().mfaEnabled).toBe(false);
    expect((await send(auth, "POST", "/api/me/mfa/confirm", { currentPassword: MEMBER.password, code: "x" })).statusCode).toBe(400);
    const confirm = () => send(auth, "POST", "/api/me/mfa/confirm", { currentPassword: MEMBER.password, code: codeAt(secret) });
    expect((await confirm()).statusCode).toBe(200);
    expect((await confirm()).statusCode).toBe(409);
    expect((await send(other, "GET", "/api/me")).statusCode).toBe(401);
    expect((await send(auth, "GET", "/api/me")).json().mfaEnabled).toBe(true);
    expect((await mfa(await challenge(), codeAt(secret))).statusCode).toBe(401);
  });

  it("allows neither a challenge token as a session nor expired challenges to sign in", async () => {
    const id = await addUser("editor");
    const auth = session(await credentials(MEMBER));
    const { secret } = await enroll(auth);
    await db.query("UPDATE users SET last_login_at = NULL WHERE id = $1", [id]);
    const challengeToken = await challenge();
    expect((await send({ cookie: challengeToken, csrf: "" }, "GET", "/api/me")).statusCode).toBe(401);
    const rows = (await db.query(`SELECT id_hash, expires_at - clock_timestamp() AS remaining
      FROM mfa_challenges WHERE user_id = $1`, [id])).rows;
    expect(rows[0].id_hash === sha256(challengeToken)).toBe(true);
    expect(rows[0].remaining.minutes).toBe(4);
    expect(rows[0].remaining.seconds).toBeGreaterThanOrEqual(55);
    expect((await db.query("SELECT last_login_at FROM users WHERE id = $1", [id])).rows[0].last_login_at).toBeNull();
    await db.query("UPDATE mfa_challenges SET expires_at = now() - interval '1 second' WHERE user_id = $1", [id]);
    expect((await mfa(challengeToken, codeAt(secret))).statusCode).toBe(401);
  });

  it("uses TOTP only once across challenges and replicas, and consumes a successful challenge", async () => {
    await addUser("editor");
    const auth = session(await credentials(MEMBER));
    const { secret, recoveryCodes } = await enroll(auth);
    const first = await challenge();
    const second = await challenge();
    const a2 = await replica();
    const result = await Promise.all([mfa(first, codeAt(secret)), mfa(second, codeAt(secret), a2)]);
    expect(result.map((response) => response.statusCode).sort()).toEqual([200, 401]);
    const winner = result[0]!.statusCode === 200 ? first : second;
    expect((await mfa(winner, recoveryCodes[0]!)).statusCode).toBe(401);
    const older = await challenge();
    expect((await mfa(older, codeAt(secret, STEP - 1))).statusCode).toBe(401);
    expect((await mfa(older, recoveryCodes[0]!)).statusCode).toBe(200);
  });

  it("stores only salted recovery code hashes and consumes each code once across challenges", async () => {
    const id = await addUser("editor");
    const { recoveryCodes } = await enroll(session(await credentials(MEMBER)));
    const { rows } = await db.query("SELECT id, code_hash FROM mfa_recovery_codes WHERE user_id = $1", [id]);
    expect(rows).toHaveLength(10);
    for (const code of recoveryCodes) {
      expect(rows.filter((row) => row.code_hash === sha256(`${row.id}:${code}`))).toHaveLength(1);
      expect(JSON.stringify(rows).includes(code)).toBe(false);
    }
    const first = await challenge();
    const second = await challenge();
    const response = await Promise.all([mfa(first, recoveryCodes[0]!), mfa(second, recoveryCodes[0]!)]);
    expect(response.map((item) => item.statusCode).sort()).toEqual([200, 401]);
    expect((await db.query("SELECT id FROM mfa_recovery_codes WHERE used_at IS NOT NULL")).rowCount).toBe(1);
  });

  it("counts failed codes across challenges and replicas until a complete sign-in", async () => {
    const id = await addUser("editor");
    const { recoveryCodes } = await enroll(session(await credentials(MEMBER)));
    const second = await replica();
    await db.query("UPDATE users SET failed_logins = 8, last_failed_login_at = now() WHERE id = $1", [id]);
    expect((await mfa(await challenge(), "wrong")).statusCode).toBe(401);
    const next = await challenge();
    expect((await mfa(next, "wrong", second)).statusCode).toBe(401);
    expect((await credentials(MEMBER)).statusCode).toBe(401);
    expect((await mfa(next, recoveryCodes[0]!)).statusCode).toBe(401);
    session(await credentials(ADMIN));
    const failures = async () => (await db.query("SELECT failed_logins FROM users WHERE id = $1", [id])).rows[0].failed_logins;
    expect(await failures()).toBe(10);
    await db.query("UPDATE users SET locked_until = now() - interval '1 second' WHERE id = $1", [id]);
    session(await mfa(next, recoveryCodes[0]!, second));
    expect(await failures()).toBe(0);
  });

  it("invalidates a challenge after five failures and independently limits requests by peer IP", async () => {
    await addUser("editor");
    const { recoveryCodes } = await enroll(session(await credentials(MEMBER)));
    const challengeToken = await challenge();
    const next = await challenge();
    for (const expected of [401, 401, 401, 401, 429]) {
      expect((await mfa(challengeToken, "nope")).statusCode).toBe(expected);
    }
    expect((await mfa(challengeToken, recoveryCodes[0]!)).statusCode).toBe(401);
    for (let i = 0; i < 5; i++) {
      const res = await app.inject({ method: "POST", url: "/api/auth/mfa",
        headers: { "x-forwarded-for": `192.0.2.${i + 1}` }, payload: { challengeToken, code: "nope" } });
      expect(res.statusCode).toBe(i === 4 ? 429 : 401);
    }
    expect((await mfa(next, recoveryCodes[0]!)).statusCode).toBe(429);
  });

  it("requires a current password and a valid code to disable MFA and clears remaining credentials", async () => {
    const id = await addUser("editor");
    const auth = session(await credentials(MEMBER));
    const { secret, recoveryCodes } = await enroll(auth);
    const other = session(await mfa(await challenge(), codeAt(secret)));
    const pending = await challenge();
    const disable = (currentPassword: string, code: string) => send(auth, "POST", "/api/me/mfa/disable", { currentPassword, code });
    expect((await disable("wrong", recoveryCodes[0]!)).statusCode).toBe(403);
    expect((await disable(MEMBER.password, codeAt(secret))).statusCode).toBe(403);
    expect((await disable(MEMBER.password, recoveryCodes[0]!)).statusCode).toBe(204);
    expect((await send(other, "GET", "/api/me")).statusCode).toBe(401);
    expect((await send(auth, "GET", "/api/me")).json().mfaEnabled).toBe(false);
    expect((await mfa(pending, recoveryCodes[1]!)).statusCode).toBe(401);
    expect((await db.query("SELECT id FROM mfa_recovery_codes WHERE user_id = $1", [id])).rowCount).toBe(0);
    expect((await db.query("SELECT totp_secret_enc, totp_enabled_at, totp_last_step FROM users WHERE id = $1", [id])).rows[0])
      .toEqual({ totp_secret_enc: null, totp_enabled_at: null, totp_last_step: null });
  });

  it("records all account actions with only safe audit fields", async () => {
    const admin = session(await credentials());
    const created = await send(admin, "POST", "/api/users", { email: MEMBER.email, role: "viewer", password: MEMBER.password });
    expect(created.statusCode).toBe(201);
    const root = `/api/users/${created.json().id}`;
    expect((await send(admin, "PATCH", `${root}/role`, { role: "editor" })).statusCode).toBe(204);
    expect((await send(admin, "POST", `${root}/password`, { password: RESET })).statusCode).toBe(204);
    const member = { ...MEMBER, password: RESET };
    const auth = session(await credentials(member));
    const first = await enroll(auth, RESET);
    const challengeToken = await challenge(member);
    expect((await mfa(challengeToken, "invalid")).statusCode).toBe(401);
    expect((await mfa(challengeToken, first.recoveryCodes[0]!)).statusCode).toBe(200);
    expect((await send(auth, "POST", "/api/me/mfa/disable", { currentPassword: RESET, code: first.recoveryCodes[1]! })).statusCode).toBe(204);
    const second = await enroll(auth, RESET);
    expect((await send(admin, "POST", `${root}/mfa/reset`, { currentPassword: ADMIN.password })).statusCode).toBe(204);
    expect((await send(admin, "DELETE", root)).statusCode).toBe(204);

    const response = await send(admin, "GET", "/api/audit?size=200");
    expect(response.statusCode).toBe(200);
    const actions = ["user.created", "user.role_changed", "user.password_reset", "user.mfa_reset", "user.deleted",
      "mfa.enabled", "mfa.disabled", "mfa.recovery_used", "login.mfa_failed"];
    expect(response.json().data.map((entry: { action: string }) => entry.action)).toEqual(expect.arrayContaining(actions));
    const { rows } = await db.query("SELECT action, detail FROM audit ORDER BY id");
    expect(rows.find((row) => row.action === "user.role_changed")?.detail).toMatchObject({
      before: { role: "viewer" }, after: { role: "editor" },
    });
    const serialized = JSON.stringify(rows);
    for (const secret of [MEMBER.password, RESET, challengeToken, first.secret, second.secret, ...first.recoveryCodes, ...second.recoveryCodes]) {
      expect(serialized.includes(secret) || response.body.includes(secret)).toBe(false);
    }
  });
});
