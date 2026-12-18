import { describe, expect, it } from "vitest";
import { consumerAccess, effectivePlugins, expiresIn, expiringSoon, ttlSeconds, type Plugin, type Route } from "../src/lib/access";

const routes: Route[] = [
  { id: "r-public", name: "public", service: { id: "s-web" } },
  { id: "r-orders", name: "orders", service: { id: "s-api" } },
  { id: "r-admin", name: "admin", service: { id: "s-api" } },
];
const auth = (over: Partial<Plugin>): Plugin => ({ id: Math.random().toString(36), name: "key-auth", config: {}, ...over });

describe("consumer access", () => {
  it("picks the most specific enabled plugin per name", () => {
    const plugins = [
      auth({ id: "global", name: "acl", config: { allow: ["all"] } }),
      auth({ id: "svc", name: "acl", service: { id: "s-api" }, config: { allow: ["staff"] } }),
      auth({ id: "route", name: "acl", route: { id: "r-admin" }, config: { allow: ["admins"] } }),
      auth({ id: "route-off", name: "acl", route: { id: "r-orders" }, enabled: false }),
      auth({ id: "for-consumer", name: "acl", consumer: { id: "c1" } }),
    ];
    expect(effectivePlugins(routes[0]!, plugins).get("acl")!.id).toBe("global");
    expect(effectivePlugins(routes[1]!, plugins).get("acl")!.id).toBe("svc");
    expect(effectivePlugins(routes[2]!, plugins).get("acl")!.id).toBe("route");
  });

  it("explains open, allowed and denied routes", () => {
    const plugins = [
      auth({ service: { id: "s-api" } }),
      auth({ name: "acl", route: { id: "r-admin" }, config: { allow: ["admins"] } }),
    ];
    const res = consumerAccess(routes, plugins, new Set(["key-auths"]), ["staff"]);
    expect(res.map((r) => r.status)).toEqual(["open", "allowed", "denied"]);
    expect(res[2]!.reasons[0]).toMatch(/allowed group \(admins\)/);
    expect(consumerAccess(routes, plugins, new Set(), [])[1]).toMatchObject({ status: "denied", reasons: ["No key-auth credential"] });
  });

  it("handles deny lists, anonymous access, ACL without auth and external auth", () => {
    const deny = [auth({}), auth({ name: "acl", config: { deny: ["blocked"] } })];
    expect(consumerAccess(routes.slice(0, 1), deny, new Set(["key-auths"]), ["blocked"])[0]!.status).toBe("denied");
    expect(consumerAccess(routes.slice(0, 1), deny, new Set(["key-auths"]), ["staff"])[0]!.status).toBe("allowed");
    const anon = [auth({ config: { anonymous: "guest" } })];
    expect(consumerAccess(routes.slice(0, 1), anon, new Set(), [])[0]!.status).toBe("anonymous");
    expect(consumerAccess(routes.slice(0, 1), [auth({ name: "acl", config: { allow: ["x"] } })], new Set(), ["x"])[0]!.status).toBe("denied");
    expect(consumerAccess(routes.slice(0, 1), [auth({ name: "ldap-auth" })], new Set(), [])[0]!.status).toBe("unknown");
    // two authentication plugins without anonymous: both credentials are needed
    const both = [auth({}), auth({ name: "jwt" })];
    expect(consumerAccess(routes.slice(0, 1), both, new Set(["key-auths"]), [])[0]).toMatchObject({ status: "denied", reasons: ["No jwt credential"] });
  });
});

describe("key expiry", () => {
  it("converts the TTL typed in the form", () => {
    expect(ttlSeconds("", "days")).toBeNull();
    expect(ttlSeconds("2", "hours")).toBe(7200);
    expect(ttlSeconds("30", "days")).toBe(2592000);
    expect(ttlSeconds("0", "minutes")).toBeNaN();
    expect(ttlSeconds("1.5", "minutes")).toBeNaN();
  });

  it("shows time left and flags keys expiring soon", () => {
    expect(expiresIn(null)).toBe("never");
    expect(expiresIn(90)).toBe("in 90 seconds");
    expect(expiresIn(3 * 86400 + 5)).toBe("in 3 days");
    expect(expiresIn(5 * 3600)).toBe("in 5 hours");
    expect(expiringSoon(6 * 86400)).toBe(true);
    expect(expiringSoon(8 * 86400)).toBe(false);
    expect(expiringSoon(null)).toBe(false);
  });
});
