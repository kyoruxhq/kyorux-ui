import { describe, expect, it } from "vitest";
import { commonName, expiry, soonest, warnings, type CertInfo, type CertRow } from "../src/lib/certs";

const NOW = Date.parse("2026-11-23T12:00:00Z");
const inDays = (d: number) => new Date(NOW + d * 86_400_000 + 3_600_000).toISOString();
const info = (notAfter: string): CertInfo => ({ subject: "CN=x", issuer: "CN=x", notBefore: "", notAfter, sans: [], fingerprint256: "", selfSigned: true, ca: false });
const row = (...dates: string[]): CertRow => ({ id: dates.join(), tags: null, cert: info(dates[0]!), certAlt: dates[1] ? info(dates[1]) : null });

describe("certificate expiry", () => {
  it("puts days left in the 30/15/7 bands", () => {
    expect(expiry(inDays(90), NOW)).toEqual({ days: 90, level: "ok" });
    expect(expiry(inDays(30), NOW).level).toBe("ok");
    expect(expiry(inDays(29), NOW).level).toBe("30");
    expect(expiry(inDays(14), NOW).level).toBe("15");
    expect(expiry(inDays(6), NOW).level).toBe("7");
    expect(expiry(inDays(0), NOW)).toEqual({ days: 0, level: "7" });
    expect(expiry("2026-11-01T00:00:00Z", NOW).level).toBe("expired");
    expect(expiry(undefined, NOW)).toEqual({ days: null, level: "unknown" });
  });

  it("uses the soonest of a certificate and its alternate, and counts warnings", () => {
    expect(soonest(row(inDays(90), inDays(5)))!.notAfter).toBe(inDays(5));
    expect(soonest({ id: "x", tags: null, cert: null })).toBeNull();
    expect(warnings([row(inDays(90)), row(inDays(20)), row(inDays(90), inDays(3)), row("2020-01-01T00:00:00Z")], NOW)).toEqual({ expired: 1, soon: 2 });
  });

  it("shows the common name", () => {
    expect(commonName("CN=api.example.test, O=KyUI tests")).toBe("api.example.test");
    expect(commonName("O=No CN")).toBe("O=No CN");
  });
});
