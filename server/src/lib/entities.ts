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

// ---- Secrets in plugin configurations, from the plugin schema ("encrypted" fields).

type SchemaField = { type?: string; encrypted?: boolean; fields?: SchemaFields; elements?: SchemaField };
type SchemaFields = Record<string, SchemaField>[];
/** A secret-path tree: true = secret, object = record with secrets below. */
type SecretTree = { [k: string]: true | SecretTree };

function secretTree(fields: SchemaFields | undefined): SecretTree | null {
  const tree: SecretTree = {};
  for (const entry of fields ?? []) {
    for (const [name, f] of Object.entries(entry)) {
      if (f.encrypted) { tree[name] = true; continue; }
      const nested = f.type === "record" ? secretTree(f.fields)
        : f.type === "array" || f.type === "set" ? (f.elements?.type === "record" ? secretTree(f.elements.fields) : null)
        : null;
      if (nested) tree[name] = nested;
    }
  }
  return Object.keys(tree).length ? tree : null;
}

function redactTree(value: unknown, tree: SecretTree): unknown {
  if (Array.isArray(value)) return value.map((v) => redactTree(v, tree));
  if (!value || typeof value !== "object") return value;
  const out: Record<string, unknown> = { ...(value as Record<string, unknown>) };
  for (const [k, sub] of Object.entries(tree)) {
    if (!(k in out) || out[k] === null || out[k] === undefined) continue;
    out[k] = sub === true ? REDACTED : redactTree(out[k], sub);
  }
  return out;
}

const SCHEMA_TTL_MS = 60_000;
const pluginSchemas = new WeakMap<KyoruxClient, Map<string, { at: number; tree: SecretTree | null }>>();

/** Secret fields of a plugin's configuration; null when it has none. Throws when the schema cannot be read. */
async function pluginSecrets(client: KyoruxClient, name: string, actor: string): Promise<SecretTree | null> {
  let cache = pluginSchemas.get(client);
  if (!cache) { cache = new Map(); pluginSchemas.set(client, cache); }
  const hit = cache.get(name);
  if (hit && Date.now() - hit.at < SCHEMA_TTL_MS) return hit.tree;
  const schema = await client.get<{ fields?: SchemaFields }>(`/schemas/plugins/${encodeURIComponent(name)}`, actor);
  const tree = secretTree(schema.fields);
  cache.set(name, { at: Date.now(), tree });
  return tree;
}

/**
 * Copy of an entity with its secrets replaced by REDACTED. For plugins the
 * secret fields come from the plugin schema; when it cannot be read the whole
 * configuration is redacted (fail closed).
 */
export async function redactEntity(client: KyoruxClient, entity: string, value: unknown, actor: string): Promise<unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return value;
  const out: Record<string, unknown> = { ...(value as Record<string, unknown>) };
  for (const field of ENTITIES[entity]?.secrets ?? []) {
    if (out[field] !== null && out[field] !== undefined) out[field] = REDACTED;
  }
  if (entity === "plugins" && typeof out.name === "string" && out.config && typeof out.config === "object") {
    try {
      // The plugin schema describes the whole plugin entity ("config" is one of its fields).
      const tree = PLUGIN_NAME.test(out.name) ? await pluginSecrets(client, out.name, actor) : null;
      if (tree) return redactTree(out, tree);
    } catch {
      out.config = REDACTED;
    }
  }
  return out;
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

/**
 * Copy of an entity or plugin schema without the default of any field marked
 * `encrypted`: some defaults are secrets generated by the gateway (the session
 * plugin's `secret`), and schemas are served to every viewer.
 */
export function stripSecretDefaults(schema: unknown): unknown {
  if (Array.isArray(schema)) return schema.map(stripSecretDefaults);
  if (!schema || typeof schema !== "object") return schema;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(schema as Record<string, unknown>)) {
    out[k] = stripSecretDefaults(v);
  }
  if (out.encrypted === true) delete out.default;
  return out;
}

/** The Admin API's "next" link reduced to its offset, so no Admin API URL reaches the browser. */
export function nextOffset(next: unknown): string | null {
  if (typeof next !== "string" || !next) return null;
  return new URL(next, "http://x").searchParams.get("offset");
}
