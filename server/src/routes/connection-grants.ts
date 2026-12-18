import type { FastifyInstance, FastifyRequest } from "fastify";
import { z } from "zod";
import type { Config } from "../config.js";
import { audit, lockUser, lockUserAdministration, sessionIsActive } from "../lib/auth.js";
import type { Connections } from "../lib/connections.js";
import { providerKey } from "../lib/connection-access.js";
import { inTransaction, type Db, type Transaction } from "../lib/db.js";
import { SESSION_COOKIE, type RequireRole } from "./auth.js";

const Connection = z.object({ id: z.uuid() });
const GrantParams = Connection.extend({ grantId: z.uuid() });
const Grant = z.discriminatedUnion("kind", [
  z.strictObject({ kind: z.literal("user"), principal: z.uuid(), role: z.enum(["viewer", "editor", "admin"]) }),
  z.strictObject({ kind: z.enum(["role", "group"]), principal: z.string().min(1).max(255), role: z.enum(["viewer", "editor", "admin"]) }),
]);
type GrantRow = z.infer<typeof Grant> & { id: string };

export function registerConnectionGrantRoutes(
  app: FastifyInstance, db: Db, config: Config, connections: Connections, requireRole: RequireRole,
): void {
  const admin = requireRole("admin");
  const localAdmin = { preHandler: async (...args: Parameters<typeof admin>) => {
    const result = await admin(...args);
    const [req, reply] = args;
    if (reply.sent) return result;
    if (req.session!.method !== "local") return reply.code(403).send({ message: "Local administrator required" });
  } };
  const base = "/api/connection-settings/:id/grants";
  const activeAdmin = async (tx: Transaction, req: FastifyRequest) => {
    await lockUserAdministration(tx);
    const user = await lockUser(tx, req.session!.user.id);
    return user?.role === "admin" && await sessionIsActive(tx, req.cookies[SESSION_COOKIE]!, config.sessionIdleMs, config.oidcSessionMaxMs);
  };

  app.get(base, localAdmin, async (req, reply) => {
    const params = Connection.safeParse(req.params);
    if (!params.success) return reply.code(400).send({ message: "Invalid request" });
    if (!await connections.get(params.data.id)) return reply.code(404).send({ message: "Not found" });
    const { rows } = await db.query<GrantRow>(
      "SELECT id, kind, principal, role FROM connection_grants WHERE connection_id = $1 ORDER BY kind, principal",
      [params.data.id]);
    return { data: rows };
  });

  app.put(base, localAdmin, async (req, reply) => {
    const params = Connection.safeParse(req.params);
    const input = Grant.safeParse(req.body);
    if (!params.success || !input.success) return reply.code(400).send({ message: "Invalid request" });
    const { id } = params.data;
    const { kind, role } = input.data;
    const principal = kind === "user" ? input.data.principal.toLowerCase() : input.data.principal;
    if (kind !== "user" && !config.oidc) return reply.code(400).send({ message: "Configure OIDC before adding provider grants" });
    const provider = kind === "user" ? "" : providerKey(config.oidc!);

    return inTransaction(db, async (tx) => {
      if (!await activeAdmin(tx, req)) return reply.code(403).send({ message: "Forbidden" });
      const { rows: [connection] } = await tx.query<{ name: string }>("SELECT name FROM connections WHERE id = $1 FOR UPDATE", [id]);
      if (!connection) return reply.code(404).send({ message: "Not found" });
      if (kind === "user") {
        const user = await tx.query("SELECT 1 FROM users WHERE id = $1 FOR KEY SHARE", [principal]);
        if (!user.rowCount) return reply.code(404).send({ message: "User not found" });
      }
      const { rows: [previous] } = await tx.query<GrantRow>(
        "SELECT id, kind, principal, role FROM connection_grants WHERE connection_id = $1 AND kind = $2 AND principal = $3 AND provider_key = $4",
        [id, kind, principal, provider]);
      if (previous?.role === role) return previous;
      const { rows: [grant] } = await tx.query<GrantRow>(`
        INSERT INTO connection_grants (connection_id, kind, principal, provider_key, user_id, role)
        VALUES ($1, $2, $3, $4, $5, $6)
        ON CONFLICT (connection_id, kind, principal, provider_key)
        DO UPDATE SET id = gen_random_uuid(), role = EXCLUDED.role
        RETURNING id, kind, principal, role`,
        [id, kind, principal, provider, kind === "user" ? principal : null, role]);
      await audit(tx, req.session!.user, previous ? "connection.grant_updated" : "connection.grant_created", {
        connection: { id, name: connection.name }, grantId: grant!.id, kind, role, previousRole: previous?.role ?? null,
        requestId: req.id, sessionId: req.session!.auditId,
      }, req.ip);
      return grant!;
    });
  });

  app.delete(base + "/:grantId", localAdmin, async (req, reply) => {
    const params = GrantParams.safeParse(req.params);
    if (!params.success) return reply.code(400).send({ message: "Invalid request" });
    const { id, grantId } = params.data;
    const removed = await inTransaction(db, async (tx) => {
      if (!await activeAdmin(tx, req)) return "forbidden";
      const { rows: [connection] } = await tx.query<{ name: string }>("SELECT name FROM connections WHERE id = $1 FOR UPDATE", [id]);
      if (!connection) return "missing";
      const { rows: [grant] } = await tx.query<GrantRow>(
        "DELETE FROM connection_grants WHERE connection_id = $1 AND id = $2 RETURNING id, kind, principal, role", [id, grantId]);
      if (!grant) return "missing";
      await audit(tx, req.session!.user, "connection.grant_removed", {
        connection: { id, name: connection.name }, grantId, kind: grant.kind, role: grant.role,
        requestId: req.id, sessionId: req.session!.auditId,
      }, req.ip);
      return "removed";
    });
    if (removed === "forbidden") return reply.code(403).send({ message: "Forbidden" });
    return removed === "removed" ? reply.code(204).send() : reply.code(404).send({ message: "Not found" });
  });
}
