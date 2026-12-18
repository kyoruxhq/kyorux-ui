/**
 * Plugin catalog (spec admin-console-parity.md, section 2.1): the plugins
 * bundled with Kyorux (Kong 3.9.4, `kong/constants.lua`), grouped by the
 * categories operators know from Kong's plugin hub, with a one-line summary.
 * Plugins the node reports but this list does not know (custom plugins) go
 * to "Custom", so they show up without a console change.
 */

export type Category =
  | "Authentication"
  | "Security"
  | "Traffic control"
  | "Transformations"
  | "Logging"
  | "Analytics and monitoring"
  | "Serverless"
  | "AI"
  | "Custom";

export const CATEGORIES: Category[] = [
  "Authentication", "Security", "Traffic control", "Transformations", "Logging",
  "Analytics and monitoring", "Serverless", "AI", "Custom",
];

type Meta = { category: Category; summary: string };

export const BUNDLED: Record<string, Meta> = {
  "basic-auth": { category: "Authentication", summary: "Username and password (HTTP Basic)" },
  "key-auth": { category: "Authentication", summary: "API keys in a header" },
  "jwt": { category: "Authentication", summary: "Signed JSON Web Tokens" },
  "hmac-auth": { category: "Authentication", summary: "HMAC signatures on requests" },
  "oauth2": { category: "Authentication", summary: "OAuth 2.0 authorization server" },
  "kyorux-oidc": { category: "Authentication", summary: "OpenID Connect and OAuth 2.0 authentication" },
  "ldap-auth": { category: "Authentication", summary: "Users from an LDAP directory" },
  "session": { category: "Authentication", summary: "Browser sessions with cookies" },
  "acl": { category: "Security", summary: "Allow or deny consumer groups" },
  "ip-restriction": { category: "Security", summary: "Allow or deny client IPs" },
  "cors": { category: "Security", summary: "Cross-origin requests from browsers" },
  "bot-detection": { category: "Security", summary: "Block known bots by user agent" },
  "acme": { category: "Security", summary: "Let's Encrypt certificates" },
  "standard-webhooks": { category: "Security", summary: "Verify Standard Webhooks signatures" },
  "rate-limiting": { category: "Traffic control", summary: "Limit requests per time window" },
  "response-ratelimiting": { category: "Traffic control", summary: "Limits set by the upstream response" },
  "request-size-limiting": { category: "Traffic control", summary: "Reject request bodies over a size" },
  "request-termination": { category: "Traffic control", summary: "Answer with a fixed response" },
  "proxy-cache": { category: "Traffic control", summary: "Cache upstream responses" },
  "redirect": { category: "Traffic control", summary: "Redirect requests to another URL" },
  "request-transformer": { category: "Transformations", summary: "Change headers, query and body of requests" },
  "response-transformer": { category: "Transformations", summary: "Change headers and JSON body of responses" },
  "correlation-id": { category: "Transformations", summary: "Add a request ID header" },
  "grpc-gateway": { category: "Transformations", summary: "REST to gRPC" },
  "grpc-web": { category: "Transformations", summary: "gRPC-Web to gRPC" },
  "file-log": { category: "Logging", summary: "Log requests to a file" },
  "http-log": { category: "Logging", summary: "Send request logs to an HTTP endpoint" },
  "tcp-log": { category: "Logging", summary: "Send request logs over TCP" },
  "udp-log": { category: "Logging", summary: "Send request logs over UDP" },
  "syslog": { category: "Logging", summary: "Log requests to syslog" },
  "loggly": { category: "Logging", summary: "Send request logs to Loggly" },
  "prometheus": { category: "Analytics and monitoring", summary: "Metrics for Prometheus" },
  "datadog": { category: "Analytics and monitoring", summary: "Metrics for Datadog" },
  "statsd": { category: "Analytics and monitoring", summary: "Metrics for StatsD" },
  "opentelemetry": { category: "Analytics and monitoring", summary: "Traces with OpenTelemetry" },
  "zipkin": { category: "Analytics and monitoring", summary: "Traces for Zipkin" },
  "pre-function": { category: "Serverless", summary: "Run Lua code before the plugins" },
  "post-function": { category: "Serverless", summary: "Run Lua code after the plugins" },
  "aws-lambda": { category: "Serverless", summary: "Invoke an AWS Lambda function" },
  "azure-functions": { category: "Serverless", summary: "Invoke an Azure Function" },
  "ai-proxy": { category: "AI", summary: "Route requests to LLM providers" },
  "ai-prompt-decorator": { category: "AI", summary: "Add messages around prompts" },
  "ai-prompt-guard": { category: "AI", summary: "Allow or deny prompts by pattern" },
  "ai-prompt-template": { category: "AI", summary: "Prompts from templates" },
  "ai-request-transformer": { category: "AI", summary: "Transform requests with an LLM" },
  "ai-response-transformer": { category: "AI", summary: "Transform responses with an LLM" },
};

export type CatalogEntry = { name: string; category: Category; summary: string; enabled: boolean };

/**
 * Catalog for one node: the plugins it has enabled, plus (with showAll) the
 * bundled ones it does not, marked as not enabled. Sorted by category, then
 * name; filtered by a case-insensitive search on name and summary.
 */
export function catalog(enabledOnNode: string[], showAll: boolean, search = ""): CatalogEntry[] {
  const enabled = new Set(enabledOnNode);
  const names = new Set(showAll ? [...enabledOnNode, ...Object.keys(BUNDLED)] : enabledOnNode);
  const q = search.trim().toLowerCase();
  return [...names]
    .map((name) => {
      const meta = BUNDLED[name] ?? { category: "Custom" as const, summary: "Custom plugin loaded by this node" };
      return { name, ...meta, enabled: enabled.has(name) };
    })
    .filter((e) => !q || e.name.includes(q) || e.summary.toLowerCase().includes(q))
    .sort((a, b) => CATEGORIES.indexOf(a.category) - CATEGORIES.indexOf(b.category) || a.name.localeCompare(b.name));
}

export type Scope = "global" | "services" | "routes" | "consumers";
export const SCOPES: Scope[] = ["global", "services", "routes", "consumers"];
const SCOPE_FIELD = { services: "service", routes: "route", consumers: "consumer" } as const;

/** Where a plugin applies, from its foreign keys (a plugin can combine them). */
export function scopeOf(plugin: Record<string, unknown>): Array<{ scope: Exclude<Scope, "global">; id: string }> {
  const out: Array<{ scope: Exclude<Scope, "global">; id: string }> = [];
  for (const scope of ["services", "routes", "consumers"] as const) {
    const ref = plugin[SCOPE_FIELD[scope]] as { id?: string } | null | undefined;
    if (ref?.id) out.push({ scope, id: ref.id });
  }
  return out;
}

/** Body fields for a scope choice on create: the foreign key, or nothing for global. */
export function scopeBody(scope: Scope, id: string): Record<string, { id: string }> {
  return scope === "global" || !id ? {} : { [SCOPE_FIELD[scope]]: { id } };
}
