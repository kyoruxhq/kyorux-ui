import { createHmac } from "node:crypto";
import { isIP } from "node:net";
import { setTimeout } from "node:timers/promises";
import type { Db, Transaction } from "./db.js";

const MAX_CLIENTS = 128;
const ACCOUNT_MULTIPLIER = 10;
const ACCOUNT_DELAY_MS = 1000;
const EXPIRY = "interval '30 minutes'";

export const lockoutSeconds = (failures: number, limit: number) =>
  failures < limit ? null : Math.min(900, 30 * 2 ** (failures - limit));

// Unknown emails use a fixed number of buckets, with the same limits and
// response handling as existing accounts, without storing arbitrary emails.
export async function passwordGate(tx: Transaction, userId: string | null, email: string, address: string,
  limit: number, matches: boolean, masterKey: Buffer): Promise<{ allowed: boolean; delay: boolean }> {
  if (!limit) return { allowed: matches, delay: false };
  const account = userId ?? "unknown:" + createHmac("sha256", masterKey)
    .update("password-failure-bucket\0").update(email.toLowerCase()).digest("hex").slice(0, 3);
  await tx.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 727276))", [account]);
  const { rows: [normalized] } = await tx.query<{ client: string }>(`
    SELECT CASE WHEN family($1::inet) = 4 THEN host($1::inet)
      WHEN $1::inet <<= '::ffff:0:0/96'::inet THEN host('0.0.0.0'::inet + ($1::inet - '::ffff:0:0'::inet))
      ELSE network(set_masklen($1::inet, 64))::text END AS client`, [isIP(address) ? address.split("%")[0] : "0.0.0.0"]);
  const client = normalized!.client;
  const { rows } = await tx.query<{ client: string; failures: number; locked: boolean }>(`
    SELECT client, CASE WHEN last_failed_at > statement_timestamp() - ${EXPIRY} THEN failures ELSE 0 END AS failures,
      (locked_until > statement_timestamp()) IS TRUE AS locked
    FROM password_failures WHERE account_key = $1 AND client IN ('', $2) FOR UPDATE`, [account, client]);
  const peer = rows.find(row => row.client === client);
  const total = rows.find(row => row.client === "")?.failures ?? 0;
  const allowed = matches && !peer?.locked;
  if (allowed) {
    await tx.query("DELETE FROM password_failures WHERE account_key = $1 AND client IN ('', $2)", [account, client]);
  } else if (!peer?.locked) {
    const failures = (peer?.failures ?? 0) + 1;
    await tx.query(`INSERT INTO password_failures (account_key, client, failures, last_failed_at, locked_until)
      VALUES ($1, $2, $3, statement_timestamp(), statement_timestamp() + $4 * interval '1 second'),
        ($1, '', $5, statement_timestamp(), NULL)
      ON CONFLICT (account_key, client) DO UPDATE SET failures = EXCLUDED.failures,
        last_failed_at = EXCLUDED.last_failed_at, locked_until = EXCLUDED.locked_until`,
      [account, client, Math.min(failures, limit + 5), lockoutSeconds(failures, limit), Math.min(total + 1, limit * ACCOUNT_MULTIPLIER)]);
    await tx.query(`DELETE FROM password_failures WHERE account_key = $1 AND client IN (
      SELECT client FROM password_failures WHERE account_key = $1 AND client <> ''
      ORDER BY last_failed_at DESC, client OFFSET $2)`, [account, MAX_CLIENTS]);
  }
  return { allowed, delay: total >= limit * ACCOUNT_MULTIPLIER };
}

// Waiting outside the transaction keeps database connections and user locks free.
export const delayPasswordAttempt = () => setTimeout(ACCOUNT_DELAY_MS);

export async function expirePasswordFailures(db: Db) {
  await db.query(`DELETE FROM password_failures WHERE (account_key, client) IN (
    SELECT account_key, client FROM password_failures
    WHERE last_failed_at <= statement_timestamp() - ${EXPIRY} FOR UPDATE SKIP LOCKED)`);
}
