/**
 * Console audit view (spec section 7): what each record says, in words, and
 * which fields a change touched (before/after were masked when written).
 */

export type AuditRow = {
  id: string; ts: string; user: string | null; action: string; ip: string | null;
  detail: Record<string, unknown>;
};
export type Facets = { actions: string[]; users: string[]; connections: Array<{ id: string; name: string }> };
export type Change = { path: string; before: unknown; after: unknown };

const VERB: Record<string, string> = {
  "entity.created": "Created", "entity.updated": "Updated", "entity.deleted": "Deleted",
  "credential.revealed": "Revealed the secret of", "target.marked": "Marked target",
  "connection.test": "Tested connection",
  "connection.created": "Added connection", "connection.updated": "Changed connection", "connection.deleted": "Removed connection",
  "connection.grant_created": "Granted gateway access",
  "connection.grant_updated": "Changed gateway access",
  "connection.grant_removed": "Removed gateway access",
  "connection.access_denied": "Denied gateway access",
  "user.created": "Created user", "user.role_changed": "Changed the role of",
  "user.password_reset": "Reset the password of", "user.mfa_reset": "Reset multi-factor authentication for",
  "user.deleted": "Deleted user", "mfa.enabled": "Enabled multi-factor authentication",
  "mfa.disabled": "Disabled multi-factor authentication", "mfa.recovery_used": "Used a recovery code",
  "login.mfa_failed": "Failed the authentication code check",
  login: "Signed in", "login.failed": "Failed sign-in", "password.changed": "Changed their password",
  "session.created": "Started a session", "session.logout": "Signed out",
  "session.expired": "Session expired", "session.revoked": "Session revoked",
  "user.sessions_revoked": "Revoked user sessions",
};

const str = (v: unknown) => (typeof v === "string" || typeof v === "number" ? String(v) : "");
const obj = (v: unknown): Record<string, unknown> | null => (v && typeof v === "object" && !Array.isArray(v) ? v as Record<string, unknown> : null);

/** Singular entity name for a sentence ("services" -> "service", "key-auths" -> "key-auth"). */
export const singular = (entity: string) => entity === "oauth2" ? "oauth2 application"
  : entity.replace(/_/g, " ").replace(/ies$/, "y").replace(/s$/, "");

/** "Updated service orders", "Marked target 10.0.0.1:80 unhealthy", "Signed in". */
export function summary(r: AuditRow): string {
  const d = r.detail;
  const verb = VERB[r.action] ?? r.action;
  if (r.action === "target.marked") return `${verb} ${str(d.target)} ${str(d.state)}`;
  if (r.action.startsWith("entity.") || r.action === "credential.revealed") {
    const entity = str(d.entity);
    const shown = obj(d.after) ?? obj(d.before);
    const name = str(shown?.name) || str(shown?.username) || str(shown?.target) || str(d.id);
    return `${verb} ${singular(entity)}${name ? ` ${name}` : ""}`;
  }
  if (r.action === "user.sessions_revoked") return `${verb} (${str(d.revoked)})`;
  if (r.action.startsWith("user.")) return `${verb} ${str(d.email)}`.trim();
  if (r.action.startsWith("connection.")) return `${verb} ${str(obj(d.connection)?.name) || str(d.name)}`.trim();
  return verb;
}

/** Whether the call reached the gateway and it accepted it (no status: a console-only action). */
export function outcome(r: AuditRow): "ok" | "failed" | null {
  const s = r.detail.status;
  if (typeof s !== "number") return ["login.failed", "login.mfa_failed"].includes(r.action) ? "failed" : null;
  return s >= 200 && s < 300 ? "ok" : "failed";
}

const AUTO = new Set(["created_at", "updated_at"]);

/** Leaf fields that differ between before and after (arrays compared whole). */
export function changes(before: unknown, after: unknown, prefix = ""): Change[] {
  const b = obj(before), a = obj(after);
  if (!b || !a) {
    if (JSON.stringify(before) === JSON.stringify(after)) return [];
    return [{ path: prefix || "(value)", before, after }];
  }
  const out: Change[] = [];
  for (const k of [...new Set([...Object.keys(b), ...Object.keys(a)])].sort()) {
    if (!prefix && AUTO.has(k)) continue;
    const path = prefix ? `${prefix}.${k}` : k;
    if (obj(b[k]) && obj(a[k])) out.push(...changes(b[k], a[k], path));
    else if (JSON.stringify(b[k] ?? null) !== JSON.stringify(a[k] ?? null)) out.push({ path, before: b[k] ?? null, after: a[k] ?? null });
  }
  return out;
}

/** A value in a table cell. */
export const show = (v: unknown) => (v === null || v === undefined ? "" : typeof v === "string" ? v : JSON.stringify(v));
