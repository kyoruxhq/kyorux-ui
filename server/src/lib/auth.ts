import { createHash, randomBytes } from "node:crypto";
import type { ConnectionIdentity } from "./connection-access.js";
import argon2 from "argon2";
import { inTransaction, type Db, type Transaction } from "./db.js";
import { lockoutSeconds } from "./login-failures.js";

export type Role = "viewer" | "editor" | "admin";
export const ROLE_RANK: Record<Role, number> = { viewer: 1, editor: 2, admin: 3 };

export type User = { id: string; email: string; role: Role };
export type Session = {
  user: User;
  csrfToken: string;
  auditId: string;
  method: AuthMethod;
  connectionIdentity: ConnectionIdentity | null;
};

export type Queryable = Db | Transaction;

export const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
export const token = () => randomBytes(32).toString("base64url");

export const hashPassword = (password: string) =>
  argon2.hash(password, { type: argon2.argon2id });

// Same work for unknown users, so response time does not reveal which emails exist.
const DUMMY_HASH = await argon2.hash("kyui-dummy-password", { type: argon2.argon2id });

export type AuthUser = User & {
  password_hash: string;
  failed_logins: number;
  login_locked: boolean;
  confirmation_failures: number;
  confirmation_locked: boolean;
  sessions_revoked_at: string | null;
  totp_secret_enc: string | null;
  totp_enabled_at: Date | null;
  totp_last_step: string | null;
};

export function publicUser({ id, email, role }: User): User {
  return { id, email, role };
}

export async function checkLoginPassword(db: Db, email: string, password: string) {
  const { rows } = await db.query<Pick<AuthUser, "id" | "password_hash" | "sessions_revoked_at">>(
    "SELECT id, password_hash, sessions_revoked_at::text FROM users WHERE email = $1", [email.toLowerCase()]);
  const account = rows[0];
  const passwordMatches = await argon2.verify(account?.password_hash ?? DUMMY_HASH, password);
  return { account, passwordMatches };
}

// The caller holds the user row lock.
export async function checkFactor(tx: Transaction, user: AuthUser, limit: number, verify: () => boolean | Promise<boolean>) {
  if (limit && user.confirmation_locked) return false;
  if (await verify()) return true;
  if (limit) await recordConfirmationFailure(tx, user, limit);
  return false;
}

export async function checkPassword(tx: Transaction, user: AuthUser, password: string, limit: number) {
  return checkFactor(tx, user, limit, () => argon2.verify(user.password_hash, password));
}

export async function lockUser(tx: Transaction, id: string | null): Promise<AuthUser | undefined> {
  const { rows } = await tx.query<AuthUser>(
    `SELECT id, email, role, password_hash, sessions_revoked_at::text, totp_secret_enc, totp_enabled_at, totp_last_step,
       CASE WHEN last_failed_login_at > clock_timestamp() - interval '30 minutes' THEN failed_logins ELSE 0 END AS failed_logins,
       (locked_until > clock_timestamp()) IS TRUE AS login_locked,
       CASE WHEN confirmation_last_failed_at > clock_timestamp() - interval '30 minutes'
         THEN confirmation_failed_logins ELSE 0 END AS confirmation_failures,
       (confirmation_locked_until > clock_timestamp()) IS TRUE AS confirmation_locked
     FROM users WHERE id = $1 FOR UPDATE`,
    [id]);
  return rows[0];
}

// The original account columns now track only sign-in MFA failures.
export async function recordLoginFailure(tx: Transaction, user: AuthUser, limit: number) {
  const failures = Math.min(user.failed_logins + 1, limit + 5);
  const seconds = lockoutSeconds(failures, limit);
  await tx.query(`UPDATE users SET failed_logins = $2, last_failed_login_at = statement_timestamp(),
    locked_until = statement_timestamp() + $3 * interval '1 second' WHERE id = $1`, [user.id, failures, seconds]);
}

export async function recordConfirmationFailure(tx: Transaction, user: AuthUser, limit: number) {
  const failures = Math.min(user.confirmation_failures + 1, limit + 5);
  await tx.query(`UPDATE users SET confirmation_failed_logins = $2, confirmation_last_failed_at = statement_timestamp(),
    confirmation_locked_until = statement_timestamp() + $3 * interval '1 second' WHERE id = $1`,
    [user.id, failures, lockoutSeconds(failures, limit)]);
}

// Check again after locking the account in a mutation, in case another
// transaction revoked this session after the authorization preHandler.
export async function sessionIsActive(tx: Transaction, cookie: string, idleMs: number, oidcMaxMs: number): Promise<boolean> {
  const { rowCount } = await tx.query(`SELECT 1 FROM sessions s WHERE id_hash = $1 AND ${ACTIVE_SESSION}`,
    [sha256(cookie), String(idleMs), String(oidcMaxMs)]);
  return rowCount === 1;
}

export async function lockUserAdministration(tx: Transaction): Promise<void> {
  await tx.query("SELECT pg_advisory_xact_lock(727275)");
}

export async function bootstrapAdmin(db: Db, admin: { email: string; password: string } | null): Promise<"created" | "exists"> {
  return inTransaction(db, async (tx) => {
    await lockUserAdministration(tx);
    const { rowCount } = await tx.query("SELECT 1 FROM users LIMIT 1");
    if (rowCount) return "exists";
    if (!admin) {
      throw new Error("no users yet: set KYUI_BOOTSTRAP_ADMIN_EMAIL and KYUI_BOOTSTRAP_ADMIN_PASSWORD to create the first admin");
    }
    await tx.query("INSERT INTO users (email, password_hash, role) VALUES ($1, $2, 'admin')",
      [admin.email.toLowerCase(), await hashPassword(admin.password)]);
    return "created";
  });
}

export type AuthMethod = "local" | "oidc";
type SessionAudit = { audit_id: string; auth_method: AuthMethod };

// Keep request-time checks and background expiration on the same deadlines.
const ACTIVE_SESSION = `s.expires_at > statement_timestamp()
  AND s.last_seen_at > statement_timestamp() - ($2 || ' milliseconds')::interval
  AND (s.auth_method = 'local' OR s.oidc_verified_at >
    statement_timestamp() - ($3 || ' milliseconds')::interval)`;

export async function createSession(db: Queryable, userId: string, maxMs: number, method: AuthMethod, identity: ConnectionIdentity | null, oidcVerifiedAt: Date | null) {
  const cookie = token();
  const csrfToken = token();
  const { rows: [session] } = await db.query<SessionAudit>(
    `INSERT INTO sessions (id_hash, user_id, csrf_token, expires_at, auth_method, connection_identity, oidc_verified_at)
     VALUES ($1, $2, $3, statement_timestamp() + ($4 || ' milliseconds')::interval, $5, $6, $7) RETURNING audit_id, auth_method`,
    [sha256(cookie), userId, csrfToken, String(maxMs), method, identity, oidcVerifiedAt]);
  return { cookie, csrfToken, auditId: session!.audit_id };
}

/** Resolve a session cookie and refresh activity only while all its deadlines are valid. */
export async function getSession(db: Db, cookie: string | undefined, idleMs: number, oidcMaxMs: number, requestId: string): Promise<Session | null> {
  if (!cookie) return null;
  const hash = sha256(cookie);
  const { rows } = await db.query<{ id: string; email: string; role: Role; csrf_token: string; connection_identity: ConnectionIdentity | null } & SessionAudit>(
    `UPDATE sessions s SET last_seen_at = now()
       FROM users u
      WHERE s.id_hash = $1 AND u.id = s.user_id
        AND ${ACTIVE_SESSION}
      RETURNING u.id, u.email, u.role, s.csrf_token, s.audit_id, s.auth_method, s.connection_identity`,
    [hash, String(idleMs), String(oidcMaxMs)]);
  const r = rows[0];
  if (!r) await expireSessions(db, idleMs, oidcMaxMs, { hash, requestId });
  return r ? { user: { id: r.id, email: r.email, role: r.role }, csrfToken: r.csrf_token, auditId: r.audit_id, method: r.auth_method,
    connectionIdentity: r.connection_identity } : null;
}

export async function deleteSession(db: Queryable, cookie: string | undefined): Promise<SessionAudit | undefined> {
  if (!cookie) return;
  return (await db.query<SessionAudit>(
    "DELETE FROM sessions WHERE id_hash = $1 RETURNING audit_id, auth_method", [sha256(cookie)])).rows[0];
}

type RevokeReason = "administrator_revoked" | "role_changed" | "password_reset" | "password_changed"
  | "mfa_reset" | "mfa_enabled" | "mfa_disabled" | "account_deleted";

/** Called under the target user lock. Removing rows and writing audit entries share one transaction. */
export async function revokeUserSessions(
  tx: Transaction, target: User, reason: RevokeReason,
  context: { actor: User; requestId: string; ip: string }, exceptCookie?: string,
): Promise<number> {
  await tx.query("UPDATE users SET sessions_revoked_at = clock_timestamp() WHERE id = $1", [target.id]);
  if (reason === "password_reset" || reason === "password_changed" || reason === "mfa_reset" || reason === "account_deleted") {
    await tx.query(`UPDATE users SET failed_logins = 0, last_failed_login_at = NULL, locked_until = NULL,
      confirmation_failed_logins = 0, confirmation_last_failed_at = NULL, confirmation_locked_until = NULL WHERE id = $1`, [target.id]);
    await tx.query("DELETE FROM password_failures WHERE account_key = $1", [target.id]);
  }
  await tx.query("DELETE FROM mfa_challenges WHERE user_id = $1", [target.id]);
  const { rowCount } = await tx.query(`
    WITH revoked AS (
      DELETE FROM sessions WHERE user_id = $1 AND id_hash <> $2 RETURNING audit_id, auth_method
    )
    INSERT INTO audit (user_id, user_email, action, detail, client_ip)
    SELECT $1, $3, 'session.revoked',
      jsonb_build_object('sessionId', audit_id, 'method', auth_method, 'outcome', 'success',
        'reason', $4::text, 'actorId', $5::uuid, 'requestId', $6::text), $7
    FROM revoked`, [target.id, exceptCookie ? sha256(exceptCookie) : "", target.email,
    reason, context.actor.id, context.requestId, context.ip]);
  return rowCount ?? 0;
}

export async function expireSessions(
  db: Db, idleMs: number, oidcMaxMs: number, request?: { hash: string; requestId: string },
): Promise<void> {
  // Lock users before their session rows, as revocation does. Recheck expiry
  // at DELETE time in case another replica refreshed activity after selection.
  await db.query(`
    WITH candidates AS (
      SELECT s.id_hash, u.email FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE ${request ? "s.id_hash = $1" : "$1::text IS NULL"} AND (${ACTIVE_SESSION}) IS NOT TRUE
      ORDER BY s.expires_at LIMIT 100 FOR KEY SHARE OF u SKIP LOCKED
    ), expired AS (
      DELETE FROM sessions s USING candidates c
      WHERE s.id_hash = c.id_hash AND (${ACTIVE_SESSION}) IS NOT TRUE
      RETURNING s.user_id, c.email, s.audit_id, s.auth_method,
        CASE WHEN s.expires_at <= statement_timestamp() THEN 'absolute_timeout'
          WHEN s.auth_method = 'oidc' AND (s.oidc_verified_at IS NULL OR
            s.oidc_verified_at <= statement_timestamp() - ($3 || ' milliseconds')::interval)
            THEN 'federated_reauthentication_required'
          ELSE 'idle_timeout' END AS reason
    )
    INSERT INTO audit (user_id, user_email, action, detail)
    SELECT user_id, email, 'session.expired',
      jsonb_strip_nulls(jsonb_build_object('sessionId', audit_id, 'method', auth_method,
        'outcome', 'success', 'reason', reason, 'requestId', $4::text))
    FROM expired`, [request?.hash ?? null, String(idleMs), String(oidcMaxMs), request?.requestId ?? null]);
}

export async function audit(db: Queryable, user: User | null, action: string, detail: Record<string, unknown>, ip: string): Promise<void> {
  await db.query("INSERT INTO audit (user_id, user_email, action, detail, client_ip) VALUES ($1, $2, $3, $4, $5)",
    [user?.id ?? null, user?.email ?? null, action, JSON.stringify(detail), ip]);
}
