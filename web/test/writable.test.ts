import { describe, expect, it } from "vitest";
import { canWriteTo, readOnlyReason } from "../src/lib/writable";

const gateway = (over: Partial<Parameters<typeof readOnlyReason>[0]> = {}) => ({
  writable: true, connection: { id: "c", name: "main", env: "work", readOnly: false }, tokenRole: "rw" as const, mode: "db" as const, ...over,
});

describe("write access to a connection", () => {
  it("needs an editor or admin role, a writable connection and a writable gateway", () => {
    expect(canWriteTo("admin", false, gateway())).toBe(true);
    expect(canWriteTo("editor", false, gateway())).toBe(true);
    expect(canWriteTo("viewer", false, gateway())).toBe(false);
    expect(canWriteTo("admin", true, gateway())).toBe(false);
  });

  it("hides writes on DB-less, ingress-controller or read-only-token gateways", () => {
    expect(canWriteTo("admin", false, gateway({ writable: false, mode: "dbless" }))).toBe(false);
    expect(canWriteTo("admin", false, gateway({ writable: false, mode: "kic" }))).toBe(false);
    expect(canWriteTo("admin", false, gateway({ writable: false, tokenRole: "ro" }))).toBe(false);
  });

  it("treats an unknown gateway state as not writable", () => {
    expect(canWriteTo("admin", false, undefined)).toBe(false);
  });

  it("explains why a connection is read-only", () => {
    expect(readOnlyReason(gateway())).toBeNull();
    expect(readOnlyReason(gateway({ writable: false, mode: "dbless" }))).toMatch(/DB-less/);
    expect(readOnlyReason(gateway({ writable: false, tokenRole: "ro" }))).toMatch(/read-only \(role ro\)/);
    expect(readOnlyReason(gateway({ writable: false, connection: { id: "c", name: "main", env: "work", readOnly: true } }))).toMatch(/marked read-only/);
  });
});
