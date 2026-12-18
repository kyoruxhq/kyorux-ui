/**
 * Consumers (spec admin-console-parity.md, section 2.1): which services and
 * routes a consumer can reach, and key expiry (key-auth TTL).
 *
 * The access view is an estimate from the authentication and ACL plugins the
 * gateway has configured; it does not send traffic. Per route and plugin name,
 * the most specific enabled plugin wins (route + service, route, service,
 * global), as in the gateway. Authentication and ACL plugins cannot be scoped
 * to a consumer, so consumer-scoped plugins are not considered.
 */

/** Authentication plugins backed by a consumer credential, and the credential entity. */
export const CREDENTIAL_OF: Record<string, string> = {
  "key-auth": "key-auths",
  "basic-auth": "basic-auths",
  jwt: "jwts",
  "hmac-auth": "hmac-auths",
  oauth2: "oauth2",
};

/** Other authentication plugins: the result depends on something outside the gateway. */
const EXTERNAL_AUTH = new Set(["ldap-auth", "openid-connect", "mtls-auth", "ldap-auth-advanced", "vault-auth"]);

type Ref = { id: string } | null | undefined;
export type Plugin = {
  id: string; name: string; enabled?: boolean;
  route?: Ref; service?: Ref; consumer?: Ref;
  config?: Record<string, unknown> | string | null;
};
export type Route = { id: string; name?: string | null; service?: Ref; paths?: string[] | null; hosts?: string[] | null };

export type Access = {
  route: Route;
  status: "open" | "allowed" | "anonymous" | "denied" | "unknown";
  /** Why, in plain words, for the table. */
  reasons: string[];
};

/** The plugin of each name that applies to a route (most specific enabled one). */
export function effectivePlugins(route: Route, plugins: Plugin[]): Map<string, Plugin> {
  const serviceId = route.service?.id;
  const rank = (p: Plugin): number => {
    if (p.consumer?.id) return -1;
    const r = p.route?.id, s = p.service?.id;
    if (r && r !== route.id) return -1;
    if (s && s !== serviceId) return -1;
    return r && s ? 3 : r ? 2 : s ? 1 : 0;
  };
  const best = new Map<string, { p: Plugin; rank: number }>();
  for (const p of plugins) {
    if (p.enabled === false) continue;
    const k = rank(p);
    if (k < 0) continue;
    const cur = best.get(p.name);
    if (!cur || k > cur.rank) best.set(p.name, { p, rank: k });
  }
  return new Map([...best].map(([n, v]) => [n, v.p]));
}

const config = (p: Plugin): Record<string, unknown> => (p.config && typeof p.config === "object" ? p.config : {});
const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);

/**
 * Whether a consumer reaches each route.
 * `credentials`: credential entities the consumer has (e.g. "key-auths").
 */
export function consumerAccess(routes: Route[], plugins: Plugin[], credentials: Set<string>, groups: string[]): Access[] {
  return routes.map((route) => {
    const applied = effectivePlugins(route, plugins);
    const auth = [...applied.values()].filter((p) => p.name in CREDENTIAL_OF || EXTERNAL_AUTH.has(p.name));
    const acl = applied.get("acl");
    const reasons: string[] = [];

    if (auth.length === 0) {
      if (acl) return { route, status: "denied", reasons: ["ACL without authentication: no consumer is identified"] };
      return { route, status: "open", reasons: ["No authentication: anyone can call it"] };
    }
    const external = auth.filter((p) => EXTERNAL_AUTH.has(p.name));
    const missing = auth.filter((p) => p.name in CREDENTIAL_OF && !credentials.has(CREDENTIAL_OF[p.name]!));
    const anonymous = auth.some((p) => typeof config(p).anonymous === "string" && config(p).anonymous !== "");

    if (missing.length > 0) {
      const names = missing.map((p) => p.name).join(", ");
      if (anonymous) return { route, status: "anonymous", reasons: [`No ${names} credential: called as the anonymous consumer`] };
      return { route, status: "denied", reasons: [`No ${names} credential`] };
    }
    if (acl) {
      const allow = strings(config(acl).allow);
      const deny = strings(config(acl).deny);
      if (allow.length > 0 && !groups.some((g) => allow.includes(g))) {
        return { route, status: "denied", reasons: [`Not in an allowed group (${allow.join(", ")})`] };
      }
      const denied = groups.filter((g) => deny.includes(g));
      if (denied.length > 0) return { route, status: "denied", reasons: [`In a denied group (${denied.join(", ")})`] };
      reasons.push(allow.length > 0 ? `In an allowed group` : "Not in a denied group");
    }
    if (external.length > 0) {
      return { route, status: "unknown", reasons: [...reasons, `Depends on ${external.map((p) => p.name).join(", ")}`] };
    }
    return { route, status: "allowed", reasons: [`Has ${auth.map((p) => p.name).join(" + ")} credentials`, ...reasons] };
  });
}

// ---- Key expiry (key-auth `ttl`: seconds left, set on creation).

export const TTL_UNITS = { minutes: 60, hours: 3600, days: 86400 } as const;
export type TtlUnit = keyof typeof TTL_UNITS;

/** Seconds for a TTL typed in the form; null when empty, NaN when invalid. */
export function ttlSeconds(amount: string, unit: TtlUnit): number | null {
  const t = amount.trim();
  if (t === "") return null;
  if (!/^\d+$/.test(t) || Number(t) <= 0) return NaN;
  return Number(t) * TTL_UNITS[unit];
}

/** "in 3 days", "in 5 hours", "in 12 minutes"; "never" without a TTL. */
export function expiresIn(ttl: unknown): string {
  if (typeof ttl !== "number") return "never";
  if (ttl <= 0) return "expired";
  const [n, u] = ttl >= 172800 ? [Math.floor(ttl / 86400), "days"]
    : ttl >= 7200 ? [Math.floor(ttl / 3600), "hours"]
    : ttl >= 120 ? [Math.floor(ttl / 60), "minutes"]
    : [ttl, "seconds"];
  return `in ${n} ${u}`;
}

/** Keys that expire within this many days are flagged ("expiring soon"). */
export const SOON_DAYS = 7;
export const expiringSoon = (ttl: unknown, days = SOON_DAYS) => typeof ttl === "number" && ttl <= days * 86400;
