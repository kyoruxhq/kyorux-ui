import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { audit, sha256, type AuthUser } from "./auth.js";
import type { Transaction } from "./db.js";
import { decryptSecret, type MasterKey } from "./secrets.js";
import { matchTotp } from "./totp.js";

export const totpAad = (userId: string) => `totp:${userId}`;
const recoveryHash = (salt: string, code: string) => sha256(`${salt}:${code}`);

export async function createRecoveryCodes(tx: Transaction, userId: string): Promise<string[]> {
  const rows = Array.from({ length: 10 }, () => {
    const id = randomUUID();
    const code = randomBytes(16).toString("hex");
    return { id, code, hash: recoveryHash(id, code) };
  });
  await tx.query(`INSERT INTO mfa_recovery_codes (id, user_id, code_hash)
    SELECT id, $1, hash FROM unnest($2::uuid[], $3::text[]) AS codes(id, hash)`,
  [userId, rows.map((r) => r.id), rows.map((r) => r.hash)]);
  return rows.map((r) => r.code);
}

export function matchUserTotp(key: MasterKey, user: AuthUser, code: string): number | null {
  if (!user.totp_secret_enc) return null;
  const secret = decryptSecret(key, user.totp_secret_enc, totpAad(user.id));
  return matchTotp(secret, code, Number(user.totp_last_step ?? -1));
}

// The caller holds the user row lock, serializing both TOTP and recovery use.
export async function consumeMfaCode(tx: Transaction, key: MasterKey, user: AuthUser, code: string, ip: string): Promise<boolean> {
  if (/^[0-9a-f]{32}$/i.test(code)) {
    const { rows } = await tx.query<{ id: string; code_hash: string }>(
      "SELECT id, code_hash FROM mfa_recovery_codes WHERE user_id = $1 AND used_at IS NULL", [user.id]);
    const match = rows.find(({ id, code_hash }) =>
      timingSafeEqual(Buffer.from(code_hash), Buffer.from(recoveryHash(id, code.toLowerCase()))));
    if (!match) return false;
    await tx.query("UPDATE mfa_recovery_codes SET used_at = now() WHERE id = $1", [match.id]);
    await audit(tx, user, "mfa.recovery_used", {}, ip);
    return true;
  }
  const step = matchUserTotp(key, user, code);
  if (step === null) return false;
  await tx.query("UPDATE users SET totp_last_step = $2 WHERE id = $1", [user.id, step]);
  return true;
}

export async function clearMfa(tx: Transaction, userId: string): Promise<void> {
  await tx.query(`UPDATE users SET totp_secret_enc = NULL, totp_enabled_at = NULL,
    totp_last_step = NULL, updated_at = now() WHERE id = $1`, [userId]);
  await tx.query("DELETE FROM mfa_recovery_codes WHERE user_id = $1", [userId]);
}
