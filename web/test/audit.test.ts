import { describe, expect, it } from "vitest";
import { changes, outcome, singular, summary, type AuditRow } from "../src/lib/audit";

const row = (action: string, detail: Record<string, unknown> = {}): AuditRow => ({ id: "1", ts: "", user: "a@example.test", action, ip: null, detail });

describe("audit records in words", () => {
  it("names the action and the entity", () => {
    expect(summary(row("entity.updated", { entity: "services", id: "s1", after: { name: "orders" } }))).toBe("Updated service orders");
    expect(summary(row("entity.deleted", { entity: "consumers", id: "c1", before: { username: "bob" } }))).toBe("Deleted consumer bob");
    expect(summary(row("entity.created", { entity: "key-auths", id: "k1", after: { key: "[redacted by KyUI]" } }))).toBe("Created key-auth k1");
    expect(summary(row("credential.revealed", { entity: "key-auths", id: "k1" }))).toBe("Revealed the secret of key-auth k1");
    expect(summary(row("target.marked", { target: "t1", state: "unhealthy" }))).toBe("Marked target t1 unhealthy");
    expect(summary(row("login"))).toBe("Signed in");
    expect(summary(row("something.new"))).toBe("something.new");
    expect(singular("ca_certificates")).toBe("ca certificate");
    expect(singular("oauth2")).toBe("oauth2 application");
  });

  it("tells whether the gateway accepted it", () => {
    expect(outcome(row("entity.created", { status: 201 }))).toBe("ok");
    expect(outcome(row("entity.created", { status: 409 }))).toBe("failed");
    expect(outcome(row("entity.created", { status: 0 }))).toBe("failed");
    expect(outcome(row("login.failed"))).toBe("failed");
    expect(outcome(row("login"))).toBeNull();
  });
});

describe("changed fields", () => {
  it("lists only what changed, nested fields by path", () => {
    const before = { id: "p1", name: "rate-limiting", enabled: true, updated_at: 1, config: { minute: 30, hour: null, redis: { host: "a" } }, tags: ["x"] };
    const after = { id: "p1", name: "rate-limiting", enabled: false, updated_at: 2, config: { minute: 45, hour: null, redis: { host: "b" } }, tags: ["x", "y"] };
    expect(changes(before, after)).toEqual([
      { path: "config.minute", before: 30, after: 45 },
      { path: "config.redis.host", before: "a", after: "b" },
      { path: "enabled", before: true, after: false },
      { path: "tags", before: ["x"], after: ["x", "y"] },
    ]);
  });

  it("treats a missing field as null, and a whole value when one side is not an object", () => {
    expect(changes({ a: 1 }, { a: 1, b: null })).toEqual([]);
    expect(changes({ a: 1 }, { b: 2 })).toEqual([{ path: "a", before: 1, after: null }, { path: "b", before: null, after: 2 }]);
    expect(changes(null, { a: 1 })).toEqual([{ path: "(value)", before: null, after: { a: 1 } }]);
  });
});
