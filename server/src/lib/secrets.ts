import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

// Secrets at rest (Admin API tokens): AES-256-GCM with the console master key.
// Format: v1.<iv>.<tag>.<ciphertext> (base64url). The additional data binds a
// ciphertext to its row, so a token copied into another row does not decrypt.

const VERSION = "v1";

export type MasterKey = Buffer;

export function parseMasterKey(value: string): MasterKey {
  const key = Buffer.from(value, "base64");
  if (key.length !== 32) throw new Error("KYUI_MASTER_KEY must be 32 bytes, base64-encoded (openssl rand -base64 32)");
  return key;
}

export function encryptSecret(key: MasterKey, plaintext: string, aad: string): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(aad, "utf8"));
  const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const b = (x: Buffer) => x.toString("base64url");
  return [VERSION, b(iv), b(cipher.getAuthTag()), b(ct)].join(".");
}

export function decryptSecret(key: MasterKey, value: string, aad: string): string {
  const [version, iv, tag, ct] = value.split(".");
  if (version !== VERSION || !iv || !tag || ct === undefined) throw new Error("unsupported secret format");
  const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(iv, "base64url"));
  decipher.setAAD(Buffer.from(aad, "utf8"));
  decipher.setAuthTag(Buffer.from(tag, "base64url"));
  return Buffer.concat([decipher.update(Buffer.from(ct, "base64url")), decipher.final()]).toString("utf8");
}
