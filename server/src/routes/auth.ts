import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";
import { OIDC_CALLBACK_PATH, type Config } from "../config.js";
import {
  audit, checkFactor, checkLoginPassword, checkPassword, createSession, deleteSession, revokeUserSessions, hashPassword, lockUser,
  publicUser, recordConfirmationFailure, recordLoginFailure, sessionIsActive, sha256, token, type AuthMethod, type AuthUser, type Role,
} from "../lib/auth.js";
import { inTransaction, type Db, type Transaction } from "../lib/db.js";
import { clearMfa, consumeMfaCode, createRecoveryCodes, matchUserTotp, totpAad } from "../lib/mfa.js";
import { connectionIdentity, connectionIdentityMatches, type ConnectionIdentity } from "../lib/connection-access.js";
import { createOidcLogin } from "../lib/oidc.js";
import { encryptSecret } from "../lib/secrets.js";
import { generateTotpSecret } from "../lib/totp.js";
import { delayPasswordAttempt, passwordGate } from "../lib/login-failures.js";

export const SESSION_COOKIE = "kyui_session";
const OIDC_BROWSER_COOKIE = "kyui_oidc_browser";
const OIDC_MFA_COOKIE = "kyui_oidc_mfa";
const OIDC_REAUTH_COOKIE = "kyui_oidc_reauth";
const OIDC_START_PATH = "/api/auth/oidc/start";
const oidcReauthCookie = { path: OIDC_START_PATH, sameSite: "lax", secure: true, httpOnly: true } as const;
export const NewPassword = z.string().min(12).max(1024);
export const EmptyBody = z.strictObject({}).default({});
export type RequireRole = (role: Role) => (req: FastifyRequest, reply: FastifyReply) => Promise<unknown>;

const Password = z.string().min(1).max(1024);
const Code = z.string().trim().min(1).max(64);
const Login = z.strictObject({ email: z.email(), password: Password });
const LoginToken = z.string().regex(/^[A-Za-z0-9_-]{43}$/);
const Challenge = z.strictObject({ challengeToken: LoginToken.optional(), code: Code });
const PasswordChange = z.strictObject({ currentPassword: Password, newPassword: NewPassword });
export const CurrentPassword = z.strictObject({ currentPassword: Password });
const DisableMfa = z.strictObject({ currentPassword: Password, code: Code });
const ATTEMPTS = 5;

export function registerAuthRoutes(app: FastifyInstance, db: Db, config: Config, requireRole: RequireRole) {
  const invalid = (reply: FastifyReply) => reply.code(400).send({ message: "Invalid request" });
  const invalidLogin = { message: "Invalid email or password" };
  const invalidMfa = { message: "Invalid or expired authentication code" };
  const limited = { config: { rateLimit: { max: 10, timeWindow: "1 minute" } } };
  const ownWrite = { ...limited, preHandler: requireRole("viewer") };
  const SetupMfa = config.mfaRequirePassword ? CurrentPassword : CurrentPassword.partial().default({});
  const ConfirmMfa = config.mfaRequirePassword ? DisableMfa : DisableMfa.partial({ currentPassword: true });
  const oidcUsers = new Set(config.oidc?.subjects.values());
  const failureLimit = config.loginLockout ? config.accountFailureLimit : 0;
  const locked = (user: AuthUser) => failureLimit > 0 && user.login_locked;

  const auditDetails = (req: FastifyRequest, method: AuthMethod) => ({
    method, requestId: req.id, ...(method === "oidc" ? { provider: "configured-oidc" } : {}),
  });
  const auditFailure = (req: FastifyRequest, method: AuthMethod, reason: string) => ({
    ...auditDetails(req, method), outcome: "failure", reason,
  });
  async function signIn(tx: Transaction, account: AuthUser, req: FastifyRequest, method: AuthMethod, identity: ConnectionIdentity | null = null, oidcVerifiedAt: Date | null = null) {
    const user = publicUser(account);
    const session = await createSession(tx, user.id, config.sessionMaxMs, method, identity, oidcVerifiedAt);
    await tx.query(`UPDATE users SET last_login_at = clock_timestamp(), failed_logins = 0,
      last_failed_login_at = NULL, locked_until = NULL WHERE id = $1`, [user.id]);
    const detail = { ...auditDetails(req, method), sessionId: session.auditId, outcome: "success" };
    await audit(tx, user, "login", detail, req.ip);
    await audit(tx, user, "session.created", detail, req.ip);
    return { kind: "session" as const, cookie: session.cookie,
      body: { user, csrfToken: session.csrfToken, mfaEnabled: Boolean(account.totp_enabled_at),
        mfaRequirePassword: config.mfaRequirePassword, canChangePassword: method === "local",
        canRevokeSessions: user.role === "admin" && method === "local",
        ...(config.connectionScopedAccess ? { canAdminister: user.role === "admin" && method === "local" } : {}) } };
  }

  function sendSession(reply: FastifyReply, session: Awaited<ReturnType<typeof signIn>>) {
    reply.setCookie(SESSION_COOKIE, session.cookie, {
      httpOnly: true, secure: config.cookieSecure, sameSite: "strict", path: "/", maxAge: config.sessionMaxMs / 1000,
    });
    if (!session.body.canChangePassword) reply.clearCookie(OIDC_REAUTH_COOKIE, oidcReauthCookie);
    return session.body;
  }

  async function startMfa(tx: Transaction, user: AuthUser, method: AuthMethod, identity: ConnectionIdentity | null = null, oidcVerifiedAt: Date | null = null) {
    const challengeToken = token();
    await tx.query("DELETE FROM mfa_challenges WHERE user_id = $1 AND expires_at <= clock_timestamp()", [user.id]);
    await tx.query(`INSERT INTO mfa_challenges (id_hash, user_id, expires_at, auth_method, connection_identity, oidc_verified_at)
      VALUES ($1, $2, clock_timestamp() + interval '5 minutes', $3, $4, $5)`,
      [sha256(challengeToken), user.id, method, identity, oidcVerifiedAt]);
    return challengeToken;
  }

  async function withOwnAccount<T>(
    req: FastifyRequest, reply: FastifyReply, run: (tx: Transaction, user: AuthUser, cookie: string) => Promise<T>,
  ) {
    return inTransaction(db, async (tx) => {
      const user = await lockUser(tx, req.session!.user.id);
      const cookie = req.cookies[SESSION_COOKIE]!;
      if (!user || !(await sessionIsActive(tx, cookie, config.sessionIdleMs, config.oidcSessionMaxMs))) {
        reply.code(401);
        return { message: "Unauthorized" };
      }
      return run(tx, user, cookie);
    });
  }

  app.post("/api/auth/login", limited, async (req, reply) => {
    const body = Login.safeParse(req.body);
    if (!body.success) return invalid(reply);
    // Keep Argon2 outside the row lock and recheck the account before accepting the result.
    const { account, passwordMatches } = await checkLoginPassword(db, body.data.email, body.data.password);
    let delay = false;
    const result = await inTransaction(db, async (tx) => {
      const user = await lockUser(tx, account?.id ?? null);
      const current = user && account && user.password_hash === account.password_hash
        && user.sessions_revoked_at === account.sessions_revoked_at;
      const gate = await passwordGate(tx, current ? user.id : null, body.data.email, req.ip, failureLimit,
        Boolean(current && passwordMatches), config.masterKey);
      delay = gate.delay;
      if (!current || !gate.allowed || (user.totp_enabled_at && locked(user))) {
        await audit(tx, null, "login.failed", auditFailure(req, "local", "invalid_credentials"), req.ip);
        reply.code(401);
        return invalidLogin;
      }
      if (!user.totp_enabled_at) return signIn(tx, user, req, "local");
      return { mfaRequired: true, challengeToken: await startMfa(tx, user, "local") };
    });
    if (delay) await delayPasswordAttempt();
    reply.header("Cache-Control", "no-store");
    return "kind" in result && result.kind === "session" ? sendSession(reply, result) : result;
  });

  app.post("/api/auth/mfa", limited, async (req, reply) => {
    const body = Challenge.safeParse(req.body);
    if (!body.success) return invalid(reply);
    const method = body.data.challengeToken ? "local" : "oidc";
    const challengeToken = LoginToken.safeParse(body.data.challengeToken ?? req.cookies[OIDC_MFA_COOKIE]);
    if (!challengeToken.success || (method === "oidc" && !config.oidc)) return invalid(reply);
    const hash = sha256(challengeToken.data);
    reply.header("Cache-Control", "no-store");
    const result = await inTransaction(db, async (tx) => {
      // Take the user lock first, as resets and session revocations do.
      const owner = (await tx.query<{ user_id: string }>("SELECT user_id FROM mfa_challenges WHERE id_hash = $1", [hash])).rows[0];
      const user = owner && await lockUser(tx, owner.user_id);
      const challenge = user?.totp_enabled_at && (await tx.query<{ attempts: number; expired: boolean; connection_identity: ConnectionIdentity | null; oidc_verified_at: Date | null }>(
        `SELECT attempts, connection_identity, oidc_verified_at,
          expires_at <= statement_timestamp() OR
          (auth_method = 'oidc' AND oidc_verified_at <= statement_timestamp() - ($3 || ' milliseconds')::interval) AS expired
          FROM mfa_challenges WHERE id_hash = $1 AND auth_method = $2`,
        [hash, method, String(config.oidcSessionMaxMs)])).rows[0];

      if (!user || locked(user) || !challenge || challenge.expired || challenge.attempts >= ATTEMPTS
          || (method === "oidc" && (!challenge.oidc_verified_at || !oidcUsers.has(user.id)
            || (config.connectionScopedAccess && !connectionIdentityMatches(challenge.connection_identity, config.oidc, user.id))))) {
        if (challenge?.expired) await tx.query("DELETE FROM mfa_challenges WHERE id_hash = $1", [hash]);
        await audit(tx, user ?? null, "login.mfa_failed", auditFailure(req, method, "challenge_unavailable"), req.ip);
        reply.code(401);
        return invalidMfa;
      }

      if (!(await consumeMfaCode(tx, config.masterKey, user, body.data.code, req.ip))) {
        if (failureLimit) await recordLoginFailure(tx, user, failureLimit);
        const attempts = challenge.attempts + 1;
        await tx.query("UPDATE mfa_challenges SET attempts = $2 WHERE id_hash = $1", [hash, attempts]);
        await audit(tx, user, "login.mfa_failed", auditFailure(req, method, "invalid_mfa_code"), req.ip);
        reply.code(attempts === ATTEMPTS ? 429 : 401);
        return attempts === ATTEMPTS ? { message: "Too many attempts. Sign in again." } : invalidMfa;
      }

      await tx.query("DELETE FROM mfa_challenges WHERE id_hash = $1", [hash]);
      return signIn(tx, user, req, method, challenge.connection_identity, challenge.oidc_verified_at);
    });
    if (!("kind" in result) || result.kind !== "session") return result;
    if (method === "oidc") reply.clearCookie(OIDC_MFA_COOKIE, { path: "/api/auth/mfa", sameSite: "strict", secure: true });
    return sendSession(reply, result);
  });

  app.post("/api/auth/logout", { preHandler: requireRole("viewer") }, async (req, reply) => {
    await inTransaction(db, async (tx) => {
      if (!await lockUser(tx, req.session!.user.id)) return;
      const session = await deleteSession(tx, req.cookies[SESSION_COOKIE]);
      if (session) await audit(tx, req.session!.user, "session.logout",
        { ...auditDetails(req, session.auth_method), sessionId: session.audit_id, outcome: "success", reason: "explicit_logout" }, req.ip);
    });
    reply.clearCookie(SESSION_COOKIE, { path: "/" });
    if (req.session!.method === "oidc" && config.oidc) reply.setCookie(OIDC_REAUTH_COOKIE, "1", oidcReauthCookie);
    return reply.code(204).send();
  });

  app.get("/api/auth/options", async (_req, reply) => {
    reply.header("Cache-Control", "no-store");
    return { oidcEnabled: Boolean(config.oidc) };
  });

  if (config.oidc) {
    const settings = config.oidc;
    const oidc = createOidcLogin(db, settings, config.masterKey);
    const temporary = { httpOnly: true, secure: true, maxAge: 300 } as const;
    const noStore = (reply: FastifyReply) => reply.header("Cache-Control", "no-store").header("Referrer-Policy", "no-referrer");
    const fail = async (req: FastifyRequest, reply: FastifyReply, reason: string) => {
      await audit(db, null, "login.failed", auditFailure(req, "oidc", reason), req.ip);
      return noStore(reply).redirect("/?sso=failed");
    };
    const options = {
      config: { rateLimit: { ...limited.config.rateLimit, max: 60 } },
      errorHandler(_error: unknown, req: FastifyRequest, reply: FastifyReply) {
        req.log.error({ reason: "oidc_request_failed" }, "OIDC sign-in failed");
        return noStore(reply).redirect("/?sso=failed");
      },
    };
    app.get(OIDC_START_PATH, options, async (req, reply) => {
      if (req.session) return noStore(reply).redirect("/");
      try {
        const { browser, url } = await oidc.start(req.cookies[OIDC_REAUTH_COOKIE] === "1");
        reply.setCookie(OIDC_BROWSER_COOKIE, browser,
          { ...temporary, sameSite: "lax", path: OIDC_CALLBACK_PATH });
        return noStore(reply).redirect(url.href);
      } catch {
        return fail(req, reply, "unable_to_start");
      }
    });
    app.get(OIDC_CALLBACK_PATH, options, async (req, reply) => {
      const browser = LoginToken.safeParse(req.cookies[OIDC_BROWSER_COOKIE]);
      reply.clearCookie(OIDC_BROWSER_COOKIE, { path: OIDC_CALLBACK_PATH, sameSite: "lax", secure: true });
      // Use the configured callback origin; request Host and forwarded headers are not trusted here.
      const response = new URL(settings.callbackUrl);
      if (req.url.length > 8192) return fail(req, reply, "invalid_transaction");
      const query = req.url.indexOf("?");
      if (query >= 0) response.search = req.url.slice(query);
      const states = response.searchParams.getAll("state");
      const state = LoginToken.safeParse(states[0]);
      if (!browser.success || states.length !== 1 || !state.success) return fail(req, reply, "invalid_transaction");
      const result = await oidc.complete(response, state.data, browser.data);
      if ("reason" in result) return fail(req, reply, result.reason);
      const step = await inTransaction(db, async (tx) => {
        const user = await lockUser(tx, result.userId);
        if (!user) return { kind: "unlinked" } as const;
        if (user.totp_enabled_at && locked(user)) return { kind: "locked" } as const;
        const { rows: [timing] } = await tx.query<{ verified_at: Date; valid: boolean }>(
          "SELECT clock_timestamp() AS verified_at, ($2::timestamptz IS NULL OR $1::timestamptz > $2::timestamptz) AS valid",
          [result.startedAt, user.sessions_revoked_at]);
        if (!timing!.valid) return { kind: "revoked" } as const;
        const identity = config.connectionScopedAccess
          ? await connectionIdentity(tx, settings, result.subject, result.claims) : null;
        if (user.totp_enabled_at) return { kind: "mfa", token: await startMfa(tx, user, "oidc", identity, timing!.verified_at) } as const;
        return signIn(tx, user, req, "oidc", identity, timing!.verified_at);
      });
      if (step.kind === "unlinked") return fail(req, reply, "unlinked_identity");
      if (step.kind === "locked") return fail(req, reply, "account_locked");
      if (step.kind === "revoked") return fail(req, reply, "sign_in_revoked");
      if (step.kind === "mfa") {
        reply.setCookie(OIDC_MFA_COOKIE, step.token, { ...temporary, sameSite: "strict", path: "/api/auth/mfa" });
        return noStore(reply).redirect("/?sso=mfa");
      }
      sendSession(reply, step);
      return noStore(reply).redirect("/");
    });
  }

  app.get("/api/me", { preHandler: requireRole("viewer") }, async (req, reply) => {
    const { user, csrfToken } = req.session!;
    const { rows } = await db.query<{ enabled: boolean }>("SELECT totp_enabled_at IS NOT NULL AS enabled FROM users WHERE id = $1", [user.id]);
    if (!rows[0]) return reply.code(401).send({ message: "Unauthorized" });
    return { user, csrfToken, mfaEnabled: rows[0].enabled,
      mfaRequirePassword: config.mfaRequirePassword, canChangePassword: req.session!.method === "local",
      canRevokeSessions: user.role === "admin" && req.session!.method === "local",
      ...(config.connectionScopedAccess ? { canAdminister: user.role === "admin" && req.session!.method === "local" } : {}) };
  });

  app.post("/api/me/password", ownWrite, async (req, reply) => {
    if (req.session!.method !== "local") {
      return reply.code(403).send({ message: "Manage your SSO password with your identity provider" });
    }
    const body = PasswordChange.safeParse(req.body);
    if (!body.success) return invalid(reply);
    return withOwnAccount(req, reply, async (tx, user, cookie) => {
      if (!(await checkPassword(tx, user, body.data.currentPassword, failureLimit))) {
        reply.code(403);
        return { message: "Current password is wrong" };
      }
      await tx.query("UPDATE users SET password_hash = $1, updated_at = now() WHERE id = $2",
        [await hashPassword(body.data.newPassword), user.id]);
      await revokeUserSessions(tx, user, "password_changed", { actor: user, requestId: req.id, ip: req.ip }, cookie);
      await audit(tx, user, "password.changed", {}, req.ip);
      reply.code(204);
    });
  });

  app.post("/api/me/mfa/setup", ownWrite, async (req, reply) => {
    const body = SetupMfa.safeParse(req.body);
    if (!body.success) return invalid(reply);
    reply.header("Cache-Control", "no-store");
    return withOwnAccount(req, reply, async (tx, user) => {
      if (user.totp_enabled_at) {
        reply.code(409);
        return { message: "MFA is already enabled" };
      }
      if (body.data.currentPassword && !(await checkPassword(tx, user, body.data.currentPassword, failureLimit))) {
        reply.code(403);
        return { message: "Current password is wrong" };
      }
      const secret = generateTotpSecret();
      await tx.query("UPDATE users SET totp_secret_enc = $1 WHERE id = $2",
        [encryptSecret(config.masterKey, secret, totpAad(user.id)), user.id]);
      return { secret };
    });
  });

  app.post("/api/me/mfa/confirm", ownWrite, async (req, reply) => {
    const body = ConfirmMfa.safeParse(req.body);
    if (!body.success) return invalid(reply);
    reply.header("Cache-Control", "no-store");
    return withOwnAccount(req, reply, async (tx, user, cookie) => {
      if (!user.totp_secret_enc || user.totp_enabled_at) {
        reply.code(409);
        return { message: "No MFA setup is pending" };
      }
      if (body.data.currentPassword && !(await checkPassword(tx, user, body.data.currentPassword, failureLimit))) {
        reply.code(403);
        return { message: "Current password is wrong" };
      }
      const step = failureLimit && user.confirmation_locked ? null : matchUserTotp(config.masterKey, user, body.data.code);
      if (step === null) {
        if (failureLimit && !user.confirmation_locked) await recordConfirmationFailure(tx, user, failureLimit);
        reply.code(400);
        return { message: "Invalid authentication code" };
      }
      await tx.query("UPDATE users SET totp_enabled_at = now(), totp_last_step = $2, updated_at = now() WHERE id = $1",
        [user.id, step]);
      const recoveryCodes = await createRecoveryCodes(tx, user.id);
      await revokeUserSessions(tx, user, "mfa_enabled", { actor: user, requestId: req.id, ip: req.ip }, cookie);
      await audit(tx, user, "mfa.enabled", {}, req.ip);
      return { recoveryCodes };
    });
  });

  app.post("/api/me/mfa/disable", ownWrite, async (req, reply) => {
    const body = DisableMfa.safeParse(req.body);
    if (!body.success) return invalid(reply);
    return withOwnAccount(req, reply, async (tx, user, cookie) => {
      if (!user.totp_enabled_at) {
        reply.code(409);
        return { message: "MFA is not enabled" };
      }
      if (!(await checkPassword(tx, user, body.data.currentPassword, failureLimit))) {
        reply.code(403);
        return { message: "Current password is wrong" };
      }
      if (!(await checkFactor(tx, user, failureLimit,
        () => consumeMfaCode(tx, config.masterKey, user, body.data.code, req.ip)))) {
        reply.code(403);
        return { message: "Invalid authentication or recovery code" };
      }
      await clearMfa(tx, user.id);
      await revokeUserSessions(tx, user, "mfa_disabled", { actor: user, requestId: req.id, ip: req.ip }, cookie);
      await audit(tx, user, "mfa.disabled", {}, req.ip);
      reply.code(204);
    });
  });
}
