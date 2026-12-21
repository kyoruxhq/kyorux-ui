export type Role = "viewer" | "editor" | "admin";
export type Me = { user: { id: string; email: string; role: Role }; csrfToken: string; mfaEnabled: boolean; mfaRequirePassword: boolean; canChangePassword: boolean; canAdminister?: boolean; canRevokeSessions?: boolean };

export class ApiError extends Error {
  constructor(message: string, readonly status: number, readonly body: unknown = undefined) { super(message); }
}

let csrfToken: string | null = null;
let onUnauthorized: (() => void) | null = null;
export const setUnauthorizedHandler = (handler: (() => void) | null) => { onUnauthorized = handler; };
export const setCsrf = (t: string | null) => { csrfToken = t; };

export async function api<T>(path: string, init: { method?: string; body?: unknown; headers?: Record<string, string> } = {}): Promise<T> {
  const method = init.method ?? "GET";
  const headers: Record<string, string> = { ...init.headers };
  if (init.body !== undefined) headers["content-type"] = "application/json";
  if (method !== "GET" && csrfToken) headers["x-csrf-token"] = csrfToken;
  const session = csrfToken;
  const res = await fetch(path, { method, headers, credentials: "same-origin", body: init.body === undefined ? null : JSON.stringify(init.body) });
  if (res.status === 204) return undefined as T;
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && session && session === csrfToken && !["/api/auth/login", "/api/auth/mfa", "/api/me"].includes(path)) {
    onUnauthorized?.();
  }
  if (!res.ok) throw new ApiError((data as { message?: string }).message ?? `HTTP ${res.status}`, res.status, data);
  return data as T;
}

export type Mode = "db" | "dbless" | "kic" | "control_plane";
export type TokenRole = "rw" | "ro" | "none";

export type Connection = {
  id: string; name: string; url: string; env: string;
  tlsInsecure: boolean; hasCa: boolean; readOnly: boolean; hasToken: boolean; effectiveRole?: Role;
};

/** Body for create/edit. token: omitted = keep, null = remove. */
export type ConnectionBody = {
  name: string; url: string; env: string; tlsInsecure: boolean; readOnly: boolean;
  token?: string | null; caPem?: string | null;
};

export type ConnectionTest = { version: string; hostname: string; nodeId: string; mode: Mode; tokenRole: TokenRole; adminAuth: boolean };

export type Dashboard = {
  connection: { id: string; name: string; env: string; readOnly: boolean };
  node: { version: string; hostname: string; nodeId: string };
  mode: Mode;
  tokenRole: TokenRole;
  writable: boolean;
  database: { reachable: boolean | null };
  server: Record<string, number>;
  kyorux: { adminAuth: boolean | null; adminExposure: string | null; credentialEncryption: boolean | null; credentialEncryptionMode: string | null };
  plugins: number;
  counts: Record<string, number>;
};

export const ENV_BADGE: Record<string, string> = { play: "badge-info", work: "badge-warning", live: "badge-danger" };
export const MODE_LABEL: Record<Mode, string> = {
  db: "Database", dbless: "DB-less (read-only)", kic: "Managed by the ingress controller (read-only)", control_plane: "Hybrid control plane",
};

/** Writes to a "live" connection must name it in this header (server: CONFIRM_HEADER). */
export const CONFIRM_HEADER = "x-kyui-confirm";

export type Page<T> = { data: T[]; next: string | null };
