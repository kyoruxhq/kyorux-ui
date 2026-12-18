import { describe, expect, it } from "vitest";
import { decodeBase32, generateTotpSecret, matchTotp, totpAtStep } from "../src/lib/totp.js";

const SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const key = Buffer.from("12345678901234567890");

describe("TOTP (RFC 6238)", () => {
  // Appendix B SHA-1 vectors use eight digits. KyUI uses the same
  // truncation with a six-digit modulus.
  it.each([
    [59, "94287082"],
    [1111111109, "07081804"],
    [1111111111, "14050471"],
    [1234567890, "89005924"],
    [2000000000, "69279037"],
    [20000000000, "65353130"],
  ])("matches the SHA-1 test vector at %i seconds", (seconds, expected) => {
    const step = Math.floor(seconds / 30);
    expect(totpAtStep(decodeBase32(SECRET), step, 8)).toBe(expected);
    expect(totpAtStep(key, step)).toBe(expected.slice(-6));
  });

  it("encodes a 160-bit secret in unpadded base32", () => {
    const secret = generateTotpSecret();
    expect(secret).toMatch(/^[A-Z2-7]{32}$/);
    expect(decodeBase32(secret)).toHaveLength(20);
    expect(decodeBase32(SECRET)).toEqual(key);
  });

  it("accepts only the current and adjacent steps, and rejects used or older steps", () => {
    const step = 41152263;
    const now = step * 30_000 + 1000;
    for (const offset of [-2, -1, 0, 1, 2]) {
      const candidate = step + offset;
      const code = totpAtStep(key, candidate);
      expect(matchTotp(SECRET, code, -1, now)).toBe(Math.abs(offset) <= 1 ? candidate : null);
      expect(matchTotp(SECRET, code, step + 1, now)).toBeNull();
    }
  });
});
