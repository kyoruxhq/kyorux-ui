import { describe, expect, it } from "vitest";
import { checkTarget, healthOf, summary } from "../src/lib/upstreams";

describe("upstream health", () => {
  it("labels each state, unknown ones included", () => {
    expect(healthOf("UNHEALTHY")).toEqual({ label: "Unhealthy", badge: "badge-danger" });
    expect(healthOf("HEALTHCHECKS_OFF").label).toBe("Checks off");
    expect(healthOf("NEW_STATE").label).toBe("new state");
    expect(healthOf(null).label).toBe("Checking…");
  });

  it("summarizes targets", () => {
    const t = (health: string) => ({ id: health, target: "x:1", health, addresses: [] });
    expect(summary({ health: "HEALTHY", targets: [t("HEALTHY"), t("UNHEALTHY"), t("HEALTHY")] })).toEqual({ healthy: 2, total: 3, off: false });
    expect(summary({ health: null, targets: [t("HEALTHCHECKS_OFF")] }).off).toBe(true);
    expect(summary(undefined)).toEqual({ healthy: 0, total: 0, off: false });
  });

  it("checks a typed target and weight", () => {
    expect(checkTarget("10.0.0.1:8080", "100")).toEqual({});
    expect(checkTarget("api.internal", "")).toEqual({});
    expect(checkTarget("", "")).toEqual({ target: "Required" });
    expect(checkTarget("http://x:80", "")).toHaveProperty("target");
    expect(checkTarget("x:80", "70000")).toHaveProperty("weight");
  });
});
