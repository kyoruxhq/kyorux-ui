import { randomUUID } from "node:crypto";
import type { GatewayPolicy } from "./gateway-url.js";
import type { Db } from "./db.js";
import { decryptSecret, encryptSecret, type MasterKey } from "./secrets.js";
import { createKyoruxClient, type KyoruxClient } from "./kyorux.js";

/** What the browser may see: never the token, only whether there is one. */
export type Connection = {
  id: string; name: string; url: string; env: string;
  tlsInsecure: boolean; hasCa: boolean; readOnly: boolean; hasToken: boolean;
};

export type ConnectionInput = {
  name: string; url: string; env: string; tlsInsecure: boolean; readOnly: boolean;
  /** undefined = keep the stored token (update); null = remove it. */
  token?: string | null;
  caPem?: string | null;
};

type Row = {
  id: string; name: string; url: string; env: string; token_enc: string | null;
  tls_insecure: boolean; ca_pem: string | null; read_only: boolean; updated_at: Date;
};

const COLS = "id, name, url, env, token_enc, tls_insecure, ca_pem, read_only, updated_at";
const aad = (id: string) => `connection:${id}`;

const toPublic = (r: Row): Connection => ({
  id: r.id, name: r.name, url: r.url, env: r.env, tlsInsecure: r.tls_insecure,
  hasCa: Boolean(r.ca_pem), readOnly: r.read_only, hasToken: Boolean(r.token_enc),
});

export class Connections {
  // Keyed by id; the stored version (updated_at) makes every replica rebuild
  // its client after an edit made on another replica.
  private clients = new Map<string, { version: number; client: KyoruxClient }>();

  constructor(private db: Db, private key: MasterKey, private policy: GatewayPolicy) {}

  async list(): Promise<Connection[]> {
    const { rows } = await this.db.query<Row>(`SELECT ${COLS} FROM connections ORDER BY name`);
    return rows.map(toPublic);
  }

  async get(id: string): Promise<Connection | null> {
    const r = await this.row(id);
    return r ? toPublic(r) : null;
  }

  async create(input: ConnectionInput): Promise<Connection> {
    const url = await this.policy.validate(input.url);
    const id = randomUUID();
    const encrypted = input.token ? encryptSecret(this.key, input.token, aad(id)) : null;
    const { rows } = await this.db.query<Row>(
      `INSERT INTO connections (id, name, url, env, tls_insecure, ca_pem, read_only, token_enc)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING ${COLS}`,
      [id, input.name, url, input.env, input.tlsInsecure, input.caPem ?? null, input.readOnly, encrypted]);
    return toPublic(rows[0]!);
  }

  async update(id: string, input: ConnectionInput): Promise<Connection | null> {
    const sets = ["name = $2", "url = $3", "env = $4", "tls_insecure = $5", "read_only = $6", "updated_at = now()"];
    const args: unknown[] = [id, input.name, await this.policy.validate(input.url), input.env, input.tlsInsecure, input.readOnly];
    if (input.token !== undefined) {
      args.push(input.token ? encryptSecret(this.key, input.token, aad(id)) : null);
      sets.push(`token_enc = $${args.length}`);
    }
    if (input.caPem !== undefined) {
      args.push(input.caPem || null);
      sets.push(`ca_pem = $${args.length}`);
    }
    // A concurrent edit may have replaced the token and URL since the route checked them.
    let guard = "";
    if (input.token === undefined) {
      args.push(input.url.replace(/\/+$/, ""));
      guard = ` AND (token_enc IS NULL OR rtrim(url, '/') = $${args.length})`;
    }
    const { rows } = await this.db.query<Row>(`UPDATE connections SET ${sets.join(", ")} WHERE id = $1${guard} RETURNING ${COLS}`, args);
    await this.dropClient(id);
    return rows[0] ? toPublic(rows[0]) : null;
  }

  async remove(id: string): Promise<boolean> {
    const { rowCount } = await this.db.query("DELETE FROM connections WHERE id = $1", [id]);
    await this.dropClient(id);
    return (rowCount ?? 0) > 0;
  }

  /** Admin API client for a connection, cached per replica while the row is unchanged. */
  async client(id: string): Promise<{ connection: Connection; client: KyoruxClient } | null> {
    const r = await this.row(id);
    if (!r) { await this.dropClient(id); return null; }
    const version = r.updated_at.getTime();
    const cached = this.clients.get(id);
    if (cached?.version === version) return { connection: toPublic(r), client: cached.client };
    await this.dropClient(id);
    const token = r.token_enc ? decryptSecret(this.key, r.token_enc, aad(r.id)) : null;
    const client = createKyoruxClient({ url: r.url, token, tlsInsecure: r.tls_insecure, caPem: r.ca_pem }, this.policy);
    this.clients.set(id, { version, client });
    return { connection: toPublic(r), client };
  }

  /** Stored token, decrypted, for testing an edit that keeps it. Never returned to the browser. */
  async storedTarget(id: string) {
    const r = await this.row(id);
    if (!r) return null;
    return { url: r.url, token: r.token_enc ? decryptSecret(this.key, r.token_enc, aad(r.id)) : null };
  }

  /** First connection from the environment, only when there are none yet (like the first admin). */
  async bootstrap(input: ConnectionInput | null): Promise<"created" | "exists" | "skipped"> {
    const { rows } = await this.db.query<{ n: string }>("SELECT count(*)::text AS n FROM connections");
    if (Number(rows[0]?.n ?? 0) > 0) return "exists";
    if (!input) return "skipped";
    await this.create(input);
    return "created";
  }

  async close(): Promise<void> {
    await Promise.all([...this.clients.keys()].map((id) => this.dropClient(id)));
  }

  private async row(id: string): Promise<Row | null> {
    if (!UUID.test(id)) return null;
    const { rows } = await this.db.query<Row>(`SELECT ${COLS} FROM connections WHERE id = $1`, [id]);
    return rows[0] ?? null;
  }

  private async dropClient(id: string): Promise<void> {
    const c = this.clients.get(id);
    this.clients.delete(id);
    await c?.client.close();
  }
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
