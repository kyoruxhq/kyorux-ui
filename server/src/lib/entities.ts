import type { KyoruxClient } from "./kyorux.js";

/**
 * Generic access to Kyorux Admin API entities (spec sections 4, 7 and 8).
 *
 * Only the entity types below can be reached: the console never builds an
 * Admin API path from free text, so a console user cannot call arbitrary
 * Admin API endpoints through it.
 */
export type EntityPolicy = {
  /** Schema name for GET /schemas/{name}. */
  schema: string;
  /** Top-level fields holding secrets, masked in every response and in the audit log. */
  secrets?: readonly string[];
  /** Parent types it can be listed or created under, with the nested path segment. */
  parents?: Readonly<Record<string, string>>;
  /** No top-level collection in the Admin API (targets only live under an upstream). */
  nestedOnly?: boolean;
  /**
   * Credentials whose secret the gateway returns readable: shown once to the
   * editor who creates them, and later only through an audited reveal.
   */
  revealable?: boolean;
};

export const ENTITIES: Readonly<Record<string, EntityPolicy>> = {
  services: { schema: "services" },
  routes: { schema: "routes", parents: { services: "routes" } },
  consumers: { schema: "consumers" },
  plugins: { schema: "plugins", parents: { services: "plugins", routes: "plugins", consumers: "plugins" } },
  upstreams: { schema: "upstreams" },
  targets: { schema: "targets", parents: { upstreams: "targets" }, nestedOnly: true },
  certificates: { schema: "certificates", secrets: ["key", "key_alt"] },
  ca_certificates: { schema: "ca_certificates" },
  snis: { schema: "snis", parents: { certificates: "snis" } },
  // Credentials: top-level collections are plural, nested ones under a consumer are not.
  "key-auths": { schema: "keyauth_credentials", secrets: ["key"], parents: { consumers: "key-auth" }, revealable: true },
  // basic-auth: the gateway stores a hash of the password, never revealable.
  "basic-auths": { schema: "basicauth_credentials", secrets: ["password"], parents: { consumers: "basic-auth" } },
  jwts: { schema: "jwt_secrets", secrets: ["secret"], parents: { consumers: "jwt" }, revealable: true },
  "hmac-auths": { schema: "hmacauth_credentials", secrets: ["secret"], parents: { consumers: "hmac-auth" }, revealable: true },
  oauth2: { schema: "oauth2_credentials", secrets: ["client_secret"], parents: { consumers: "oauth2" }, revealable: true },
  acls: { schema: "acls", parents: { consumers: "acls" } },
};

/** Shown instead of a secret. Sent back unchanged on an edit, it means "keep the stored value". */
export const REDACTED = "[redacted by KyUI]";

/** Entity ids or endpoint keys (names, usernames): no slashes, dots-only or control characters. */
const KEY = /^[A-Za-z0-9._~@:-]{1,256}$/;
export const isEntityKey = (v: string) => KEY.test(v) && v !== "." && v !== "..";
export const PLUGIN_NAME = /^[a-z0-9_-]{1,64}$/;

export type Target = { entity: string; id?: string; parent?: { entity: string; id: string } };

/** Admin API path for an allowed target, or null when the combination is not allowed. */
export function adminPath(t: Target): string | null {
  const policy = Object.hasOwn(ENTITIES, t.entity) ? ENTITIES[t.entity] : undefined;
  if (!policy) return null;
  if (t.id !== undefined && !isEntityKey(t.id)) return null;
  const tail = t.id === undefined ? "" : `/${encodeURIComponent(t.id)}`;
  if (!t.parent) return policy.nestedOnly ? null : `/${t.entity}${tail}`;
  const segment = policy.parents && Object.hasOwn(policy.parents, t.parent.entity) ? policy.parents[t.parent.entity] : undefined;
  if (!segment || !isEntityKey(t.parent.id)) return null;
  return `/${t.parent.entity}/${encodeURIComponent(t.parent.id)}/${segment}${tail}`;
}

export const DEFAULT_ADMIN_PLUGINS = [
  "pre-function", "post-function", "serverless-functions", "aws-lambda", "azure-functions",
  "file-log", "http-log", "tcp-log", "udp-log", "syslog", "loggly",
];
export type PluginPolicy = { adminOnly: ReadonlySet<string>; maskFields: boolean };

export function restrictedPlugin(policy: PluginPolicy, name: unknown) {
  return typeof name !== "string" || !PLUGIN_NAME.test(name) || policy.adminOnly.has(name);
}

type SchemaField = {
  encrypted?: boolean; referenceable?: boolean; fields?: Record<string, SchemaField>[];
  elements?: SchemaField; values?: SchemaField;
};

const SENSITIVE = /password|passwd|passphrase|pwd|secret|token|key|credential|private|auth|bearer|headers|query[_-]?string|custom_fields_by_lua/i;

function sensitive(name: string, value: unknown) {
  // Boolean switches and public OIDC method choices drive the schema form.
  if (typeof value === "boolean") return false;
  if (name === "max_token_size" && typeof value === "number" && Number.isSafeInteger(value)) return false;
  if (name === "unauth_redirect_methods" && Array.isArray(value) && value.every(method =>
    ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].includes(method))) return false;
  if (name === "auth_methods" && Array.isArray(value) && value.every(method =>
    ["bearer", "session", "authorization_code", "introspection"].includes(method))) return false;
  if (name === "client_auth_method" && typeof value === "string" &&
      ["none", "client_secret_basic", "client_secret_post", "private_key_jwt"].includes(value)) return false;
  return SENSITIVE.test(name);
}

function maskField(name: string, value: unknown, field: SchemaField | undefined, maskFields: boolean, extra?: ReadonlySet<string>): unknown {
  if (value == null) return value;
  if (field?.encrypted || (maskFields && (field?.referenceable || sensitive(name, value) || extra?.has(name)))) return REDACTED;
  if (Array.isArray(value)) return value.map((v) => maskField("", v, field?.elements, maskFields, extra));
  if (typeof value !== "object") return value;
  const fields = Object.fromEntries((field?.fields ?? []).flatMap((entry) => Object.entries(entry)));
  return Object.fromEntries(Object.entries(value).map(([k, v]) =>
    [k, maskField(k, v, Object.hasOwn(fields, k) ? fields[k] : field?.values, maskFields, extra)]));
}

const transformerFields = new Set(["body", "uri", "json", "querystring"]);
const transformerMask = (name: unknown) =>
  name === "request-transformer" || name === "response-transformer" ? transformerFields : undefined;

function maskUpstream(value: unknown): unknown {
  if (!value || typeof value !== "object" || !("healthchecks" in value)) return value;
  const healthchecks = value.healthchecks;
  if (!healthchecks || typeof healthchecks !== "object" || !("active" in healthchecks)) return value;
  const active = healthchecks.active;
  if (!active || typeof active !== "object" || !("headers" in active) || active.headers == null) return value;
  return { ...value, healthchecks: { ...healthchecks, active: { ...active, headers: REDACTED } } };
}

const SCHEMA_TTL_MS = 60_000;
const pluginSchemas = new WeakMap<KyoruxClient, Map<string, { at: number; schema: SchemaField }>>();

async function pluginSchema(client: KyoruxClient, name: string, actor: string) {
  let cache = pluginSchemas.get(client);
  if (!cache) { cache = new Map(); pluginSchemas.set(client, cache); }
  const hit = cache.get(name);
  if (hit && Date.now() - hit.at < SCHEMA_TTL_MS) return hit.schema;
  const schema = await client.get<SchemaField>(`/schemas/plugins/${encodeURIComponent(name)}`, actor);
  if (!Array.isArray(schema.fields) || !schema.fields.some((entry) => entry.config)) throw new Error("Missing plugin schema");
  cache.set(name, { at: Date.now(), schema });
  return schema;
}

// Apply the current name rules to historical audit snapshots too.
export function maskEntitySnapshot(entity: unknown, value: unknown, policy: PluginPolicy) {
  if (entity === "upstreams") return maskUpstream(value);
  if (entity !== "plugins") return value;
  if (!value || typeof value !== "object" || !("config" in value) || value.config == null) return value;
  const hide = !("name" in value) || restrictedPlugin(policy, value.name) || typeof value.config !== "object";
  return { ...value, config: hide ? REDACTED : maskField("config", value.config, undefined, policy.maskFields, transformerMask(value.name)) };
}

export async function redactEntity(client: KyoruxClient, entity: string, value: unknown, actor: string,
  policy: PluginPolicy, admin: boolean): Promise<unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return value;
  const out: Record<string, unknown> = { ...(value as Record<string, unknown>) };
  for (const field of ENTITIES[entity]?.secrets ?? []) {
    if (out[field] !== null && out[field] !== undefined) out[field] = REDACTED;
  }
  if (entity === "plugins" && out.config != null) {
    if (typeof out.name !== "string" || !PLUGIN_NAME.test(out.name) || typeof out.config !== "object"
        || (!admin && policy.adminOnly.has(out.name))) return { ...out, config: REDACTED };
    try {
      return maskField("", out, await pluginSchema(client, out.name, actor), policy.maskFields, transformerMask(out.name));
    } catch {
      out.config = REDACTED;
    }
  }
  return entity === "upstreams" ? maskUpstream(out) : out;
}

/**
 * Request body with every REDACTED value resolved: on an edit, replaced by the
 * value currently stored at the same path (so the mask sent back by the UI
 * keeps the secret, whatever the gateway's merge rules); otherwise dropped.
 */
export function resolveRedacted(value: unknown, current?: unknown): unknown {
  if (Array.isArray(value)) {
    const cur = Array.isArray(current) ? current : [];
    return value.flatMap((v, i) => (v === REDACTED ? (i < cur.length ? [cur[i]] : []) : [resolveRedacted(v, cur[i])]));
  }
  if (!value || typeof value !== "object") return value;
  const cur = current && typeof current === "object" && !Array.isArray(current) ? (current as Record<string, unknown>) : {};
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (v !== REDACTED) out[k] = resolveRedacted(v, cur[k]);
    else if (Object.hasOwn(cur, k)) out[k] = cur[k];
  }
  return out;
}

/** What Kyorux returns instead of a credential secret to a read-only (ro) Admin API token. */
export const GATEWAY_REDACTED = "<redacted>";

/** The secret fields of a revealable credential, as the gateway returned them (never the gateway's own mask). */
export function revealedSecrets(entity: string, value: unknown): Record<string, unknown> {
  const policy = Object.hasOwn(ENTITIES, entity) ? ENTITIES[entity] : undefined;
  if (!policy?.revealable || !value || typeof value !== "object") return {};
  const v = value as Record<string, unknown>;
  return Object.fromEntries((policy.secrets ?? [])
    .filter((f) => typeof v[f] === "string" && v[f] !== GATEWAY_REDACTED)
    .map((f) => [f, v[f]]));
}

/** Schema defaults can contain values generated by the gateway. */
export function stripSecretDefaults(schema: unknown, maskFields = false, plugin?: string, name = ""): unknown {
  if (Array.isArray(schema)) return schema.map((v) => stripSecretDefaults(v, maskFields, plugin));
  if (!schema || typeof schema !== "object") return schema;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(schema)) {
    out[k] = stripSecretDefaults(v, maskFields, plugin, k);
  }
  if ("default" in out) {
    const masked = maskField(name, out.default, schema as SchemaField, maskFields, transformerMask(plugin));
    if (JSON.stringify(masked) !== JSON.stringify(out.default)) delete out.default;
  }
  return out;
}

/** The Admin API's "next" link reduced to its offset, so no Admin API URL reaches the browser. */
export function nextOffset(next: unknown): string | null {
  if (typeof next !== "string" || !next) return null;
  return new URL(next, "http://x").searchParams.get("offset");
}
