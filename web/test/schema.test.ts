import { describe, expect, it } from "vitest";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { buildBody, initialValues, parsePluginSchema, parseSchema, validate, REDACTED, type Field } from "../src/lib/schema";
import { catalog, scopeBody, scopeOf } from "../src/lib/plugins";

const fixtures = join(import.meta.dirname, "fixtures");
const load = (name: string) => JSON.parse(readFileSync(join(fixtures, `schema-${name}.json`), "utf8"));
const byName = (fields: Field[], name: string) => {
  const f = fields.find((x) => x.name === name);
  if (!f) throw new Error(`no field ${name}`);
  return f;
};

describe("parseSchema", () => {
  it("parses every bundled Kyorux 3.9 entity schema without unknown widgets crashing", () => {
    for (const file of readdirSync(fixtures)) {
      const fields = parseSchema(JSON.parse(readFileSync(join(fixtures, file), "utf8")));
      expect(fields.length).toBeGreaterThan(0);
      for (const f of fields) expect(["string", "integer", "number", "boolean", "enum", "list", "multi", "foreign", "json"]).toContain(f.kind);
    }
  });

  it("skips fields Kong fills itself (id, created_at, updated_at)", () => {
    const names = parseSchema(load("services")).map((f) => f.name);
    expect(names).not.toContain("id");
    expect(names).not.toContain("created_at");
    expect(names).not.toContain("updated_at");
    expect(names).toContain("host");
  });

  it("maps route fields to the right widgets", () => {
    const f = parseSchema(load("routes"));
    expect(byName(f, "service")).toMatchObject({ kind: "foreign", reference: "services" });
    expect(byName(f, "https_redirect_status_code")).toMatchObject({ kind: "enum", options: [426, 301, 302, 307, 308], default: 426 });
    expect(byName(f, "path_handling")).toMatchObject({ kind: "enum", options: ["v0", "v1"] });
    expect(byName(f, "strip_path")).toMatchObject({ kind: "boolean", default: true });
    expect(byName(f, "paths")).toMatchObject({ kind: "list", element: "string" });
    expect(byName(f, "protocols").kind).toBe("multi");
    expect(byName(f, "headers").kind).toBe("json");
    expect(byName(f, "regex_priority")).toMatchObject({ kind: "integer", default: 0 });
  });

  it("falls back to a JSON editor for records and unknown types", () => {
    const f = parseSchema(load("upstreams"));
    expect(byName(f, "healthchecks").kind).toBe("json");
    const custom = parseSchema({ fields: [{ weird: { type: "something-new" } }] });
    expect(custom[0]!.kind).toBe("json");
  });
});

describe("initialValues", () => {
  it("uses schema defaults on create", () => {
    const f = parseSchema(load("routes"));
    const v = initialValues(f);
    expect(v.strip_path).toBe(true);
    expect(v.regex_priority).toBe("0");
    expect(v.paths).toBe("");
  });

  it("shows an entity's values on edit (lists one per line, JSON pretty-printed, foreign as id)", () => {
    const f = parseSchema(load("routes"));
    const v = initialValues(f, { paths: ["/a", "/b"], headers: { x: ["1"] }, service: { id: "s1" }, protocols: ["http", "https"], strip_path: false });
    expect(v.paths).toBe("/a\n/b");
    expect(JSON.parse(v.headers as string)).toEqual({ x: ["1"] });
    expect(v.service).toBe("s1");
    expect(v.protocols).toEqual(["http", "https"]);
    expect(v.strip_path).toBe(false);
  });
});

describe("validate", () => {
  const f = parseSchema(load("services"));

  it("requires required fields without a default", () => {
    const errors = validate(f, { ...initialValues(f), host: "" });
    expect(errors.host).toBeDefined();
  });

  it("rejects non-integers and broken JSON", () => {
    const routes = parseSchema(load("routes"));
    const errors = validate(routes, { ...initialValues(routes), regex_priority: "1.5", headers: "{nope" });
    expect(errors.regex_priority).toBeDefined();
    expect(errors.headers).toBeDefined();
  });

  it("accepts a valid service", () => {
    expect(validate(f, { ...initialValues(f), host: "example.com" })).toEqual({});
  });
});

describe("buildBody", () => {
  const routes = parseSchema(load("routes"));

  it("on create, omits empty fields and converts types", () => {
    const v = { ...initialValues(routes), name: "r1", paths: "/a\n\n /b ", regex_priority: "5", service: "s1", https_redirect_status_code: "301" };
    const body = buildBody(routes, v);
    expect(body.name).toBe("r1");
    expect(body.paths).toEqual(["/a", "/b"]);
    expect(body.regex_priority).toBe(5);
    expect(body.service).toEqual({ id: "s1" });
    expect(body.https_redirect_status_code).toBe(301);
    expect(body).not.toHaveProperty("hosts");
    expect(body).not.toHaveProperty("headers");
  });

  it("on create, leaves out what Kong would set anyway (defaults, unchecked booleans without a default)", () => {
    const services = parseSchema(load("services"));
    const body = buildBody(services, { ...initialValues(services), host: "example.com", name: "s1" });
    expect(body).toEqual({ host: "example.com", name: "s1" });
    const withTls = buildBody(services, { ...initialValues(services), host: "example.com", protocol: "https", tls_verify: true, port: "443" });
    expect(withTls).toMatchObject({ protocol: "https", tls_verify: true, port: 443 });
  });

  it("on edit, sends only changed fields and null for cleared ones", () => {
    const current = { name: "r1", paths: ["/a"], hosts: ["x.test"], strip_path: true, service: { id: "s1" } };
    const v = { ...initialValues(routes, current), hosts: "", strip_path: false };
    const body = buildBody(routes, v, current);
    expect(body).toEqual({ hosts: null, strip_path: false });
  });

  it("on edit, an unchecked box for an unset boolean stays unset (tls_verify on an http service)", () => {
    const services = parseSchema(load("services"));
    const current = { id: "s1", name: "s1", protocol: "http", host: "a.example.com", port: 80, tls_verify: null };
    const body = buildBody(services, { ...initialValues(services, current), host: "b.example.com" }, current);
    expect(body).toEqual({ host: "b.example.com" });
    // checking it, or unchecking a stored true, is still sent
    const https = { ...current, protocol: "https", port: 443 };
    expect(buildBody(services, { ...initialValues(services, https), tls_verify: true }, https)).toEqual({ tls_verify: true });
    const on = { ...https, tls_verify: true };
    expect(buildBody(services, { ...initialValues(services, on), tls_verify: false }, on)).toEqual({ tls_verify: false });
  });

  it("never edits a secret masked by the server", () => {
    const certs = parseSchema(load("certificates"));
    const current = { cert: "-----BEGIN CERTIFICATE-----", key: REDACTED, tags: [] };
    const body = buildBody(certs, initialValues(certs, current), current);
    expect(body).toEqual({});
  });
});

describe("parsePluginSchema", () => {
  it("splits a plugin into its own fields and the config fields, without scope or identity", () => {
    const { root, config } = parsePluginSchema(load("plugin-rate-limiting"), load("plugins"));
    const rootNames = root.map((f) => f.name);
    for (const n of ["name", "config", "service", "route", "consumer"]) expect(rootNames).not.toContain(n);
    expect(rootNames).toEqual(expect.arrayContaining(["enabled", "protocols", "tags", "instance_name"]));
    expect(rootNames.filter((n) => n === "protocols")).toHaveLength(1);
    expect(byName(config, "minute").kind).toBe("number");
    expect(byName(config, "policy").kind).toBe("enum");
    expect(byName(config, "policy").options).toEqual(expect.arrayContaining(["local", "cluster", "redis"]));
  });

  it("does not ask for required records: Kong fills them from their defaults", () => {
    const { config } = parsePluginSchema(load("plugin-rate-limiting"), load("plugins"));
    expect(byName(config, "redis").required).toBe(false);
    const values = initialValues(config);
    values.minute = "30";
    expect(validate(config, values)).toEqual({});
    expect(buildBody(config, values)).toEqual({ minute: 30 });
  });

  it("renders the config of every captured plugin with known widgets", () => {
    for (const name of ["rate-limiting", "key-auth", "cors", "session"]) {
      const { config } = parsePluginSchema(load(`plugin-${name}`));
      expect(config.length, name).toBeGreaterThan(0);
      expect(config.filter((f) => f.kind === "json").length, name).toBeLessThan(config.length);
    }
  });

  it("keeps unchanged masked lists, selections and numeric settings on edit", () => {
    const config: Field[] = [
      { name: "key_names", kind: "list", element: "string", required: true },
      { name: "auth_modes", kind: "multi", required: true },
      { name: "token_ttl", kind: "integer", required: true },
    ];
    const current = { key_names: REDACTED, auth_modes: REDACTED, token_ttl: REDACTED };
    const values = initialValues(config, current);
    expect(validate(config, values, current)).toEqual({});
    expect(buildBody(config, values, current)).toEqual({});
    expect(buildBody(config, { ...values, key_names: "custom" }, current)).toEqual({ key_names: ["custom"] });
  });

  it("sends only the changed config fields on edit and keeps masked secrets", () => {
    const { config } = parsePluginSchema(load("plugin-session"));
    const current = { secret: REDACTED, cookie_name: "session", rolling_timeout: 3600 };
    const values = initialValues(config, current);
    values.cookie_name = "kyui";
    expect(buildBody(config, values, current)).toEqual({ cookie_name: "kyui" });
  });
});

describe("plugin catalog", () => {
  it("shows the node's plugins by category, custom ones under Custom", () => {
    const c = catalog(["key-auth", "rate-limiting", "my-custom"], false);
    expect(c.map((e) => e.name)).toEqual(["key-auth", "rate-limiting", "my-custom"]);
    expect(c.find((e) => e.name === "my-custom")?.category).toBe("Custom");
    expect(c.every((e) => e.enabled)).toBe(true);
  });

  it("adds the bundled plugins the node does not enable, marked, when asked", () => {
    const c = catalog(["key-auth"], true);
    expect(c.find((e) => e.name === "key-auth")?.enabled).toBe(true);
    expect(c.find((e) => e.name === "jwt")?.enabled).toBe(false);
    expect(c.length).toBeGreaterThan(40);
  });

  it("searches name and summary", () => {
    expect(catalog(["key-auth", "cors", "jwt"], false, "browser").map((e) => e.name)).toEqual(["cors"]);
  });
});

describe("plugin scope", () => {
  it("reads and builds scope from foreign keys", () => {
    expect(scopeOf({ service: { id: "s1" }, route: null, consumer: { id: "c1" } })).toEqual([
      { scope: "services", id: "s1" }, { scope: "consumers", id: "c1" },
    ]);
    expect(scopeOf({ service: null, route: null, consumer: null })).toEqual([]);
    expect(scopeBody("routes", "r1")).toEqual({ route: { id: "r1" } });
    expect(scopeBody("global", "x")).toEqual({});
  });
});
