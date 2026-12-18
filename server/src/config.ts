import { z } from "zod";
import { parseMasterKey, type MasterKey } from "./lib/secrets.js";

// Every secret comes from the environment; nothing is hardcoded or generated
// at startup (sessions must survive restarts and work across replicas).
const Env = z.object({
  KYUI_PORT: z.coerce.number().int().min(1).max(65535).default(8080),
  KYUI_HOST: z.string().default("0.0.0.0"),
  KYUI_DATABASE_URL: z.string().min(1, "KYUI_DATABASE_URL is required"),
  KYUI_COOKIE_SECURE: z.enum(["true", "false"]).default("true"),
  KYUI_SESSION_IDLE_MINUTES: z.coerce.number().int().min(5).max(24 * 60).default(30),
  KYUI_OIDC_SESSION_MAX_MINUTES: z.coerce.number().int().min(1).max(30).default(30),
  KYUI_SESSION_MAX_HOURS: z.coerce.number().int().min(1).max(7 * 24).default(12),
  // First admin, only used when there are no users yet.
  KYUI_BOOTSTRAP_ADMIN_EMAIL: z.email().optional(),
  KYUI_BOOTSTRAP_ADMIN_PASSWORD: z.string().min(12, "KYUI_BOOTSTRAP_ADMIN_PASSWORD must be at least 12 characters").optional(),
  // Encrypts Admin API tokens at rest: 32 bytes, base64 (openssl rand -base64 32).
  KYUI_MASTER_KEY: z.string().min(1, "KYUI_MASTER_KEY is required (openssl rand -base64 32)"),
  // First Kyorux connection, only used when there are no connections yet.
  KYUI_KYORUX_NAME: z.string().default("default"),
  KYUI_KYORUX_ENV: z.string().regex(/^[a-z0-9-]{1,16}$/).default("play"),
  KYUI_KYORUX_URL: z.url("KYUI_KYORUX_URL must be a URL").optional(),
  KYUI_KYORUX_TOKEN: z.string().min(1).optional(),
  KYUI_KYORUX_TLS_INSECURE: z.enum(["true", "false"]).default("false"),
  KYUI_STATIC_DIR: z.string().optional(),
  KYUI_CONNECTION_SCOPED_ACCESS: z.enum(["true", "false"]).default("false"),
  KYUI_OIDC_ISSUER: z.string().min(1).optional(),
  KYUI_OIDC_CLIENT_ID: z.string().min(1).optional(),
  KYUI_OIDC_CLIENT_SECRET: z.string().min(1).optional(),
  KYUI_OIDC_CALLBACK_URL: z.string().min(1).optional(),
  KYUI_OIDC_SUBJECTS: z.string().min(1).optional(),
});

export const OIDC_CALLBACK_PATH = "/api/auth/oidc/callback";
export type OidcConfig = {
  issuer: string;
  clientId: string;
  clientSecret: string;
  callbackUrl: string;
  subjects: ReadonlyMap<string, string>;
};

function oidcConfig(e: z.infer<typeof Env>): OidcConfig | null {
  const { KYUI_OIDC_ISSUER: issuer, KYUI_OIDC_CLIENT_ID: clientId,
    KYUI_OIDC_CLIENT_SECRET: clientSecret, KYUI_OIDC_CALLBACK_URL: callbackUrl, KYUI_OIDC_SUBJECTS: subjects } = e;
  if (!(issuer || clientId || clientSecret || callbackUrl || subjects)) return null;
  if (!(issuer && clientId && clientSecret && callbackUrl && subjects) || e.KYUI_COOKIE_SECURE !== "true") {
    throw new Error("OIDC requires all KYUI_OIDC settings and KYUI_COOKIE_SECURE=true");
  }
  for (const value of [issuer, callbackUrl]) {
    const url = URL.parse(value);
    if (!url || url.protocol !== "https:" || url.username || url.password || /[?#]/.test(value)) {
      throw new Error("OIDC issuer and callback must be HTTPS URLs without credentials, query or fragment");
    }
  }
  if (new URL(callbackUrl).pathname !== OIDC_CALLBACK_PATH) {
    throw new Error("OIDC callback must use /api/auth/oidc/callback");
  }
  const schema = z.array(z.strictObject({ subject: z.string().min(1).max(255), userId: z.uuid() })).min(1);
  let json: unknown;
  try {
    json = JSON.parse(subjects);
  } catch {
    throw new Error("Invalid KYUI_OIDC_SUBJECTS JSON");
  }
  const links = schema.safeParse(json);
  if (!links.success) throw new Error("KYUI_OIDC_SUBJECTS must contain subject and userId pairs");
  const users = new Map<string, string>();
  const linkedUsers = new Set<string>();
  for (const { subject, userId } of links.data) {
    const id = userId.toLowerCase();
    if (users.has(subject) || linkedUsers.has(id)) throw new Error("Duplicate OIDC account mapping");
    users.set(subject, id);
    linkedUsers.add(id);
  }
  return { issuer, clientId, clientSecret, callbackUrl, subjects: users };
}

export type Config = {
  port: number;
  host: string;
  databaseUrl: string;
  cookieSecure: boolean;
  sessionIdleMs: number;
  sessionMaxMs: number;
  oidcSessionMaxMs: number;
  bootstrapAdmin: { email: string; password: string } | null;
  masterKey: MasterKey;
  bootstrapConnection: { name: string; env: string; url: string; token: string | null; tlsInsecure: boolean } | null;
  staticDir: string | null;
  oidc?: OidcConfig | null;
  connectionScopedAccess?: boolean;
};

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const parsed = Env.safeParse(env);
  if (!parsed.success) {
    const msg = parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ");
    throw new Error(`invalid configuration: ${msg}`);
  }
  const e = parsed.data;
  if (Boolean(e.KYUI_BOOTSTRAP_ADMIN_EMAIL) !== Boolean(e.KYUI_BOOTSTRAP_ADMIN_PASSWORD)) {
    throw new Error("invalid configuration: set both KYUI_BOOTSTRAP_ADMIN_EMAIL and KYUI_BOOTSTRAP_ADMIN_PASSWORD, or neither");
  }
  return {
    port: e.KYUI_PORT,
    host: e.KYUI_HOST,
    databaseUrl: e.KYUI_DATABASE_URL,
    cookieSecure: e.KYUI_COOKIE_SECURE === "true",
    sessionIdleMs: e.KYUI_SESSION_IDLE_MINUTES * 60_000,
    oidcSessionMaxMs: e.KYUI_OIDC_SESSION_MAX_MINUTES * 60_000,
    sessionMaxMs: e.KYUI_SESSION_MAX_HOURS * 3_600_000,
    bootstrapAdmin: e.KYUI_BOOTSTRAP_ADMIN_EMAIL && e.KYUI_BOOTSTRAP_ADMIN_PASSWORD
      ? { email: e.KYUI_BOOTSTRAP_ADMIN_EMAIL.toLowerCase(), password: e.KYUI_BOOTSTRAP_ADMIN_PASSWORD }
      : null,
    masterKey: parseMasterKey(e.KYUI_MASTER_KEY),
    bootstrapConnection: e.KYUI_KYORUX_URL ? {
      name: e.KYUI_KYORUX_NAME,
      env: e.KYUI_KYORUX_ENV,
      url: e.KYUI_KYORUX_URL.replace(/\/+$/, ""),
      token: e.KYUI_KYORUX_TOKEN ?? null,
      tlsInsecure: e.KYUI_KYORUX_TLS_INSECURE === "true",
    } : null,
    staticDir: e.KYUI_STATIC_DIR ?? null,
    oidc: oidcConfig(e),
    connectionScopedAccess: e.KYUI_CONNECTION_SCOPED_ACCESS === "true",
  };
}
