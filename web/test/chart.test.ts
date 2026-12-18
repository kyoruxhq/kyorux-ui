import { describe, expect, it } from "vitest";
import { align, fmtBytes, fmtCount, fmtMs, fmtPct, niceTicks, pct, timeAxis } from "../src/lib/chart";

describe("chart helpers", () => {
  it("builds a full time axis and fills missing buckets", () => {
    const m = 60_000;
    const axis = timeAxis(10 * m + 5, 15 * m, 1);
    expect(axis).toEqual([11, 12, 13, 14, 15].map((x) => x * m));
    const rows = [{ t: 12 * m, v: 4 }, { t: 14 * m, v: 1 }];
    expect(align(axis, rows, (r) => r.v, 0)).toEqual([0, 4, 0, 1, 0]);
    expect(align(axis, rows, (r) => r.v, null)).toEqual([null, 4, null, 1, null]);
    expect(timeAxis(0, 60 * m, 15)).toHaveLength(5);
  });

  it("picks round ticks that cover the maximum", () => {
    expect(niceTicks(0)).toEqual([0, 1]);
    expect(niceTicks(87)).toEqual([0, 25, 50, 75, 100]);
    expect(niceTicks(4)).toEqual([0, 1, 2, 3, 4]);
    expect(niceTicks(0.3).at(-1)).toBeGreaterThanOrEqual(0.3);
  });

  it("formats values for axes and tiles", () => {
    expect(fmtCount(950)).toBe("950");
    expect(fmtCount(1234)).toBe("1.23k");
    expect(fmtCount(2_500_000)).toBe("2.5M");
    expect(fmtCount(0.5)).toBe("0.5");
    expect(fmtBytes(512)).toBe("512 B");
    expect(fmtBytes(1536)).toBe("1.5 KB");
    expect(fmtMs(42.4)).toBe("42 ms");
    expect(fmtMs(1500)).toBe("1.5 s");
    expect(fmtPct(0)).toBe("0%");
    expect(fmtPct(2.5)).toBe("2.5%");
    expect(fmtPct(33.3)).toBe("33%");
    expect(pct(1, 4)).toBe(25);
    expect(pct(1, 0)).toBeNull();
  });
});
