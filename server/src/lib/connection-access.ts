import type { OidcConfig } from "../config.js";
import { ROLE_RANK, sha256, type Role, type Session } from "./auth.js";
import type { Db, Transaction } from "./db.js";

export type ConnectionIdentity = { key: string; grants: string[] };

export function providerKey(settings: OidcConfig): string {
  return sha256(JSON.stringify([settings.issuer, settings.clientId]));
}

function identityKey(settings: OidcConfig, subject: string): string {
  return sha256(JSON.stringify([providerKey(settings), subject]));
}

export function connectionIdentityMatches(identity: ConnectionIdentity | null, settings: OidcConfig | null | undefined, userId: string): boolean {
  return Boolean(identity && settings && [...settings.subjects].some(([subject, id]) =>
    id === userId && identity.key === identityKey(settings, subject)));
}

function claimValues(value: unknown): string[] {
  if (!Array.isArray(value) || value.length > 512) return [];
  if (value.some((item) => typeof item !== "string" || item.length === 0 || item.length > 255)) return [];
  return value;
}

export async function connectionIdentity(
  tx: Transaction, settings: OidcConfig, subject: string, claims: Record<string, unknown>,
): Promise<ConnectionIdentity> {
  const overage = claims.hasgroups === true || (typeof claims._claim_names === "object"
    && claims._claim_names !== null && Object.hasOwn(claims._claim_names, "groups"));
  const { rows } = await tx.query<{ id: string }>(
    `SELECT id FROM connection_grants WHERE provider_key = $1 AND (
      (kind = 'role' AND principal = ANY($2::text[])) OR
      (kind = 'group' AND principal = ANY($3::text[]))
    )`, [providerKey(settings), claimValues(claims.roles), overage ? [] : claimValues(claims.groups)]);
  return { key: identityKey(settings, subject), grants: rows.map(({ id }) => id) };
}

export async function connectionRoles(
  db: Db, session: Session, settings: OidcConfig | null | undefined, connectionId?: string,
): Promise<Map<string, Role>> {
  const local = session.method === "local";
  const identity = session.connectionIdentity;
  if (!local && !connectionIdentityMatches(identity, settings, session.user.id)) return new Map();

  const { rows } = await db.query<{ connection_id: string; role: Role }>(
    `SELECT connection_id, role FROM connection_grants
      WHERE ($1::uuid IS NULL OR connection_id = $1)
        AND (user_id = $2 OR id = ANY($3::uuid[]))`,
    [connectionId ?? null, local ? session.user.id : null, local ? [] : identity!.grants]);
  const roles = new Map<string, Role>();
  for (const { connection_id: id, role } of rows) {
    const previous = roles.get(id);
    if (!previous || ROLE_RANK[role] > ROLE_RANK[previous]) roles.set(id, role);
  }
  return roles;
}
