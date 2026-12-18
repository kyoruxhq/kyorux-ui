import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function generateTotpSecret(): string {
  const bits = Array.from(randomBytes(20), (byte) => byte.toString(2).padStart(8, "0")).join("");
  return bits.match(/.{5}/g)!.map((chunk) => BASE32[Number.parseInt(chunk, 2)]).join("");
}

export function decodeBase32(secret: string): Buffer {
  const bits = Array.from(secret, (char) => BASE32.indexOf(char).toString(2).padStart(5, "0")).join("");
  return Buffer.from(bits.match(/.{8}/g)!.map((chunk) => Number.parseInt(chunk, 2)));
}

export function totpAtStep(key: Buffer, step: number, digits = 6): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = createHmac("sha1", key).update(counter).digest();
  const offset = digest[digest.length - 1]! & 0x0f;
  const value = digest.readUInt32BE(offset) & 0x7fffffff;
  return String(value % 10 ** digits).padStart(digits, "0");
}

export function matchTotp(secret: string, code: string, lastStep: number, now = Date.now()): number | null {
  if (!/^\d{6}$/.test(code)) return null;
  const key = decodeBase32(secret);
  const step = Math.floor(now / 30_000);
  const input = Buffer.from(code);
  // Find the newest match in the rare case that two steps produce the same code.
  for (const candidate of [step + 1, step, step - 1]) {
    if (candidate >= 0 && timingSafeEqual(input, Buffer.from(totpAtStep(key, candidate)))) {
      return candidate > lastStep ? candidate : null;
    }
  }
  return null;
}
