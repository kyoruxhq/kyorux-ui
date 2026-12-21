import { randomBytes } from "node:crypto";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";
import type { Config } from "../config.js";
import { audit, checkPassword, revokeUserSessions, hashPassword, lockUser, lockUserAdministration, sessionIsActive, type AuthUser, type User } from "../lib/auth.js";
import { inTransaction, type Db, type Transaction } from "../lib/db.js";
import { clearMfa } from "../lib/mfa.js";
import { CurrentPassword, EmptyBody, NewPassword, SESSION_COOKIE, type RequireRole } from "./auth.js";

const Role = z.enum(["viewer", "editor", "admin"]);
const Id = z.strictObject({ id: z.uuid() });
const Create = z.union([
  z.strictObject({ email: z.email(), role: Role, password: NewPassword }),
  z.strictObject({ email: z.email(), role: Role, generatePassword: z.literal(true) }),
]);
const ChangeRole = z.strictObject({ role: Role });
const ResetPassword = z.strictObject({ password: NewPassword });
const COLUMNS = 'id, email, role, created_at AS "createdAt", last_login_at AS "lastLoginAt", totp_enabled_at IS NOT NULL AS "mfaEnabled"';
type ListedUser = User & { createdAt: Date; lastLoginAt: Date | null; mfaEnabled: boolean };

export function registerUserRoutes(app: FastifyInstance, db: Db, config: Config, requireRole: RequireRole) {
  const adminOnly = { preHandler: requireRole("admin") };
  const invalid = (reply: FastifyReply) => reply.code(400).send({ message: "Invalid request" });

  function asAdmin<T>(req: FastifyRequest, reply: FastifyReply, run: (tx: Transaction, actor: AuthUser) => Promise<T>) {
    return inTransaction(db, async (tx) => {
      // Serialize admin writes, including the last-admin check. Recheck the
      // actor after waiting: another transaction may have demoted this admin.
      await lockUserAdministration(tx);
      const actor = await lockUser(tx, req.session!.user.id);
      if (actor?.role !== "admin") {
        reply.code(403);
        return { message: "Forbidden" };
      }
      if (!(await sessionIsActive(tx, req.cookies[SESSION_COOKIE]!, config.sessionIdleMs, config.oidcSessionMaxMs))) {
        reply.code(401);
        return { message: "Unauthorized" };
      }
      return run(tx, actor);
    });
  }

  function forTarget<T>(
    req: FastifyRequest, reply: FastifyReply, id: string, removesAdmin: boolean,
    run: (tx: Transaction, actor: AuthUser, target: AuthUser) => Promise<T>,
  ) {
    return asAdmin(req, reply, async (tx, actor) => {
      const target = id === actor.id ? actor : await lockUser(tx, id);
      if (!target) {
        reply.code(404);
        return { message: "User not found" };
      }
      if (target.role === "admin" && removesAdmin) {
        const { rows } = await tx.query<{ count: number }>("SELECT count(*)::int FROM users WHERE role = 'admin'");
        if (rows[0]!.count === 1) {
          reply.code(409);
          return { message: "The last administrator cannot be demoted or deleted" };
        }
      }
      if (actor.id === target.id) {
        reply.code(403);
        return { message: "You cannot perform this action on your own account" };
      }
      return run(tx, actor, target);
    });
  }

  const revocationContext = (req: FastifyRequest, actor: User) =>
    ({ actor, requestId: req.id, ip: req.ip });

  app.get("/api/users", adminOnly, async () => ({
    data: (await db.query<ListedUser>(`SELECT ${COLUMNS} FROM users ORDER BY email`)).rows,
  }));

  app.post("/api/users", adminOnly, async (req, reply) => {
    const body = Create.safeParse(req.body);
    if (!body.success) return invalid(reply);
    const generated = "generatePassword" in body.data;
    const password = "password" in body.data ? body.data.password : randomBytes(24).toString("base64url");
    const hash = await hashPassword(password);
    const email = body.data.email.toLowerCase();
    reply.header("Cache-Control", "no-store");
    return asAdmin(req, reply, async (tx, actor) => {
      const { rows } = await tx.query<ListedUser>(`INSERT INTO users (email, role, password_hash)
        VALUES ($1, $2, $3) ON CONFLICT (email) DO NOTHING RETURNING ${COLUMNS}`, [email, body.data.role, hash]);
      const created = rows[0];
      if (!created) {
        reply.code(409);
        return { message: "A user with that email already exists" };
      }
      await audit(tx, actor, "user.created", { id: created.id, email, role: created.role }, req.ip);
      reply.code(201);
      return generated ? { ...created, generatedPassword: password } : created;
    });
  });

  app.patch("/api/users/:id/role", adminOnly, async (req, reply) => {
    const params = Id.safeParse(req.params);
    const body = ChangeRole.safeParse(req.body);
    if (!params.success || !body.success) return invalid(reply);
    const role = body.data.role;
    return forTarget(req, reply, params.data.id, role !== "admin", async (tx, actor, target) => {
      if (target.role !== role) {
        await tx.query("UPDATE users SET role = $2, updated_at = now() WHERE id = $1", [target.id, role]);
        await revokeUserSessions(tx, target, "role_changed", revocationContext(req, actor));
        await audit(tx, actor, "user.role_changed", {
          id: target.id, email: target.email, before: { role: target.role }, after: { role },
        }, req.ip);
      }
      reply.code(204);
    });
  });

  app.post("/api/users/:id/password", adminOnly, async (req, reply) => {
    const params = Id.safeParse(req.params);
    const body = ResetPassword.safeParse(req.body);
    if (!params.success || !body.success) return invalid(reply);
    const hash = await hashPassword(body.data.password);
    return forTarget(req, reply, params.data.id, false, async (tx, actor, target) => {
      await tx.query("UPDATE users SET password_hash = $2, updated_at = now() WHERE id = $1", [target.id, hash]);
      await revokeUserSessions(tx, target, "password_reset", revocationContext(req, actor));
      await audit(tx, actor, "user.password_reset", { id: target.id, email: target.email }, req.ip);
      reply.code(204);
    });
  });

  const ResetMfa = config.mfaRequirePassword ? CurrentPassword : CurrentPassword.partial().default({});
  app.post("/api/users/:id/mfa/reset", adminOnly, async (req, reply) => {
    const params = Id.safeParse(req.params);
    const body = ResetMfa.safeParse(req.body);
    if (!params.success || !body.success) return invalid(reply);
    return forTarget(req, reply, params.data.id, false, async (tx, actor, target) => {
      if (body.data.currentPassword && !(await checkPassword(tx, actor, body.data.currentPassword,
        config.loginLockout ? config.accountFailureLimit : 0))) {
        reply.code(403);
        return { message: "Current password is wrong" };
      }
      await clearMfa(tx, target.id);
      await revokeUserSessions(tx, target, "mfa_reset", revocationContext(req, actor));
      await audit(tx, actor, "user.mfa_reset", { id: target.id, email: target.email }, req.ip);
      reply.code(204);
    });
  });

  app.post("/api/users/:id/sessions/revoke", adminOnly, async (req, reply) => {
    if (req.session?.method !== "local") return reply.code(403).send({ message: "Local administrator required" });
    const params = Id.safeParse(req.params);
    if (!params.success || !EmptyBody.safeParse(req.body).success) return invalid(reply);
    return forTarget(req, reply, params.data.id, false, async (tx, actor, target) => {
      const revoked = await revokeUserSessions(tx, target, "administrator_revoked", revocationContext(req, actor));
      await audit(tx, actor, "user.sessions_revoked", { id: target.id, revoked, requestId: req.id }, req.ip);
      return { revoked };
    });
  });

  app.delete("/api/users/:id", adminOnly, async (req, reply) => {
    const params = Id.safeParse(req.params);
    if (!params.success || !EmptyBody.safeParse(req.body).success) return invalid(reply);
    return forTarget(req, reply, params.data.id, true, async (tx, actor, target) => {
      await revokeUserSessions(tx, target, "account_deleted", revocationContext(req, actor));
      await tx.query("DELETE FROM users WHERE id = $1", [target.id]);
      await audit(tx, actor, "user.deleted", { id: target.id, email: target.email }, req.ip);
      reply.code(204);
    });
  });
}
