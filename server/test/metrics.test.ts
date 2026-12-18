import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { parseProm } from "../src/lib/prom.js";
import { aggregate, BOUNDS, deltas, percentile, snapshot, TRAFFIC_METRIC } from "../src/lib/metrics.js";

const SAMPLE = readFileSync(new URL("./fixtures/metrics-sample.prom", import.meta.url), "utf8");

describe("prometheus text parser", () => {
  it("reads names, labels and values, skipping comments and junk", () => {
    const s = parseProm([
      "# HELP x y", "# TYPE x counter",
      'kong_http_requests_total{service="a",route="r \\"q\\" \\\\ x",code="200"} 12',
      "kong_datastore_reachable 1",
      'kong_x_bucket{le="+Inf"} 3',
      "not a metric line", 'broken{label="no end} 1', "kong_nan NaN", "",
    ].join("\n"));
    expect(s).toEqual([
      { name: "kong_http_requests_total", labels: { service: "a", route: 'r "q" \\ x', code: "200" }, value: 12 },
      { name: "kong_datastore_reachable", labels: {}, value: 1 },
      { name: "kong_x_bucket", labels: { le: "+Inf" }, value: 3 },
    ]);
  });

  it("parses a real scrape of the gateway", () => {
    const s = parseProm(SAMPLE, TRAFFIC_METRIC);
    expect(s.find((x) => x.name === "kong_node_info")?.labels.version).toBe("3.9.4");
    expect(s.filter((x) => x.name === "kong_http_requests_total").length).toBeGreaterThan(0);
    expect(s.some((x) => x.name.startsWith("kong_memory"))).toBe(false);
  });
});

describe("increments between scrapes", () => {
  const snap = () => snapshot(parseProm(SAMPLE, TRAFFIC_METRIC));

  it("takes the node id and counts the series", () => {
    const s = snap();
    expect(s.nodeId).toMatch(/^[0-9a-f-]{36}$/);
    expect(s.series).toBeGreaterThan(20);
  });

  it("has no increments without a previous scrape, and the difference after one", () => {
    const s = snap();
    expect(deltas(null, s.counters)).toEqual({});
    const later = Object.fromEntries(Object.entries(s.counters).map(([k, v]) => [k, v + (k.startsWith("req") ? 5 : 0)]));
    const d = deltas(s.counters, later);
    expect(Object.keys(d).every((k) => k.startsWith("req"))).toBe(true);
    expect(Object.values(d).every((v) => v === 5)).toBe(true);
  });

  it("counts a series that appears for the first time, and everything after a restart", () => {
    expect(deltas({ a: 10 }, { a: 12, b: 3 })).toEqual({ a: 2, b: 3 });
    expect(deltas({ a: 10, b: 5 }, { a: 2, b: 7 })).toEqual({ a: 2, b: 7 });
  });

  it("groups by status class, bandwidth direction and latency buckets", () => {
    const s = snap();
    const zero = Object.fromEntries(Object.keys(s.counters).map((k) => [k, 0]));
    const a = aggregate(deltas(zero, s.counters));
    const demo = a.requests.filter((r) => r.route === "metrics-demo");
    expect(demo).toEqual([{ service: "metrics-demo", route: "metrics-demo", consumer: "metrics-demo", cls: 2, n: 81 }]);
    expect(a.requests.find((r) => r.route === "orders")).toMatchObject({ cls: 4, n: 40, consumer: "" });
    const bw = a.bandwidth.find((r) => r.route === "metrics-demo")!;
    expect(bw.ingress).toBeGreaterThan(0);
    expect(bw.egress).toBeGreaterThan(bw.ingress);
    const lat = a.latency.find((r) => r.kind === "request" && r.route === "metrics-demo")!;
    expect(lat.counts).toHaveLength(BOUNDS.length);
    expect(lat.count).toBe(81);
  });
});

describe("percentiles from buckets", () => {
  const at = (bound: number, n: number) => { const c = new Array(BOUNDS.length).fill(0); c[BOUNDS.indexOf(bound)] = n; return c; };
  it("interpolates inside the bucket", () => {
    expect(percentile(at(100, 10), 0.5)).toBeCloseTo(90); // bucket 80..100
    const c = at(10, 50); c[BOUNDS.indexOf(1000)] = 50;
    expect(percentile(c, 0.5)).toBe(10);
    expect(percentile(c, 0.99)).toBeGreaterThan(750);
    expect(percentile(new Array(BOUNDS.length).fill(0), 0.5)).toBeNull();
    expect(percentile(at(Infinity, 3), 0.5)).toBe(60000);
  });
});
