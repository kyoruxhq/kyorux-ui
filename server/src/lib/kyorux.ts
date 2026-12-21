import type { GatewayPolicy } from "./gateway-url.js";
import { Agent, fetch } from "undici";

export type KyoruxTarget = { url: string; token: string | null; tlsInsecure: boolean; caPem: string | null };

export type KyoruxResponse<T> = { status: number; body: T };

export type KyoruxClient = {
  /** Throws KyoruxError on a non-2xx answer. */
  get: <T = unknown>(path: string, actor: string) => Promise<T>;
  /** Returns non-redirect HTTP responses. Redirects and transport failures throw. */
  request: <T = unknown>(method: string, path: string, actor: string, body?: unknown) => Promise<KyoruxResponse<T>>;
  /** GET a text resource (e.g. Prometheus metrics), reading at most maxBytes; `truncated` when it was longer. */
  text: (path: string, actor: string, maxBytes: number) => Promise<{ status: number; text: string; truncated: boolean }>;
  close: () => Promise<void>;
};

export class KyoruxError extends Error {
  constructor(message: string, readonly status: number) { super(message); }
}

export class KyoruxRedirectError extends KyoruxError {
  constructor(status: number) {
    super(`Kyorux Admin API returned HTTP ${status}. Redirects are disabled. Configure the final Admin API URL.`, 502);
  }
}

/** Admin API client for one connection. Only the backend talks to Kyorux; the token never reaches the browser. */
export function createKyoruxClient(t: KyoruxTarget, policy: GatewayPolicy): KyoruxClient {
  const url = policy.parse(t.url);
  const dispatcher = new Agent({
    connect: { lookup: policy.lookup(url), rejectUnauthorized: !t.tlsInsecure, ...(t.caPem ? { ca: t.caPem } : {}) },
    headersTimeout: 10_000, bodyTimeout: 30_000,
  });
  const base = url.pathname.replace(/\/+$/, "");
  const endpoint = (path: string) => {
    const target = new URL(url);
    const query = path.indexOf("?");
    target.pathname = base + (query < 0 ? path : path.slice(0, query));
    target.search = query < 0 ? "" : path.slice(query);
    return target;
  };
  const gatewayFetch = async (method: string, path: string, actor: string, accept: string, body?: unknown) => {
    const res = await fetch(endpoint(path), {
      method, dispatcher, redirect: "manual",
      headers: {
        accept,
        ...(body !== undefined ? { "content-type": "application/json" } : {}),
        // Recorded by Kyorux only for tokens flagged "actor".
        "x-kyorux-actor": actor,
        ...(t.token ? { "kong-admin-token": t.token } : {}),
      },
      body: body === undefined ? null : JSON.stringify(body),
    });
    if (res.status >= 300 && res.status < 400) {
      await res.body?.cancel().catch(() => undefined);
      throw new KyoruxRedirectError(res.status);
    }
    return res;
  };
  const request = async <T>(method: string, path: string, actor: string, body?: unknown): Promise<KyoruxResponse<T>> => {
    const res = await gatewayFetch(method, path, actor, "application/json", body);
    const text = await res.text();
    let parsed: unknown = null;
    try { parsed = text ? JSON.parse(text) : null; } catch { parsed = { message: text.slice(0, 200) }; }
    return { status: res.status, body: parsed as T };
  };
  const text = async (path: string, actor: string, maxBytes: number) => {
    const res = await gatewayFetch("GET", path, actor, "text/plain");
    const chunks: Uint8Array[] = [];
    let size = 0;
    let truncated = false;
    if (res.body) {
      const reader = res.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > maxBytes) { truncated = true; await reader.cancel(); break; }
        chunks.push(value);
      }
    }
    return { status: res.status, text: Buffer.concat(chunks).toString("utf8"), truncated };
  };
  return {
    request,
    text,
    async get<T>(path: string, actor: string): Promise<T> {
      const res = await request<T>("GET", path, actor);
      if (res.status < 200 || res.status > 299) throw new KyoruxError(`Kyorux Admin API ${path}: HTTP ${res.status}`, res.status);
      return res.body;
    },
    close: () => dispatcher.close(),
  };
}

type Page = { data: unknown[]; next: string | null };

export async function countEntities(client: KyoruxClient, entity: string, actor: string): Promise<number> {
  let n = 0;
  let path: string | null = `/${entity}?size=1000`;
  for (let i = 0; path && i < 1000; i++) {
    const page: Page = await client.get<Page>(path, actor);
    n += page.data.length;
    path = page.next ? new URL(page.next, "http://x").pathname + new URL(page.next, "http://x").search : null;
  }
  return n;
}

export type NodeRoot = {
  version: string; hostname: string; node_id: string;
  configuration: Record<string, unknown>;
  plugins: { available_on_server: Record<string, unknown> };
};

export type Mode = "db" | "dbless" | "kic" | "control_plane";
export type TokenRole = "rw" | "ro" | "none";

/**
 * Gateway mode (spec section 6). A KIC-managed node is DB-less; the ingress
 * controller tags every entity it creates with "managed-by-ingress-controller".
 */
export async function detectMode(client: KyoruxClient, c: Record<string, unknown>, actor: string): Promise<Mode> {
  if (c.role === "control_plane") return "control_plane";
  if (c.database !== "off") return "db";
  const tagged = await client.get<{ data: unknown[] }>("/services?tags=managed-by-ingress-controller&size=1", actor)
    .catch((err) => {
      if (err instanceof KyoruxRedirectError) throw err;
      return { data: [] };
    });
  return tagged.data.length > 0 ? "kic" : "dbless";
}

/**
 * Role of the connection's token, without writing anything: Kyorux answers 403
 * to any write from a read-only token before the route runs, while a
 * read-write token reaches schema validation, which never persists (400/200).
 * Without Admin API auth every request is allowed ("none").
 */
export async function probeTokenRole(client: KyoruxClient, actor: string, adminAuth: boolean): Promise<TokenRole> {
  if (!adminAuth) return "none";
  const res = await client.request("POST", "/schemas/services/validate", actor, {});
  return res.status === 403 ? "ro" : "rw";
}
