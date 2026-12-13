import { describe, expect, it } from "vitest";
import type * as qd from "./api";
import {
  canEditRefresh,
  clampRefreshMinutes,
  formatFixedRate,
  formatRefreshInterval,
  refreshOptions,
  selectedRefreshMinutes,
} from "./settings";

describe("qd/settings (QD v0.4.5-alpha contract)", () => {
  it("never offers 0 (Off) and inserts valid custom intervals sorted", () => {
    expect(refreshOptions(60)).not.toContain(0);
    expect(refreshOptions(0)).toEqual([30, 60, 180, 480, 1440]);
    expect(refreshOptions(1)).toEqual([1, 30, 60, 180, 480, 1440]);
    expect(refreshOptions(90)).toEqual([30, 60, 90, 180, 480, 1440]);
    expect(refreshOptions(5000)).toEqual([30, 60, 180, 480, 1440]);
  });

  it("clamps refreshMinutes to [1, 1440]", () => {
    expect(clampRefreshMinutes(0)).toBe(1);
    expect(clampRefreshMinutes(-10)).toBe(1);
    expect(clampRefreshMinutes(Number.NaN)).toBe(1);
    expect(clampRefreshMinutes(1)).toBe(1);
    expect(clampRefreshMinutes(1440)).toBe(1440);
    expect(clampRefreshMinutes(9999)).toBe(1440);
  });

  it("falls back to 60 minutes when interval is unset or <= 0", () => {
    expect(selectedRefreshMinutes(null, null)).toBe(60);
    const zero: qd.Settings = {
      refreshMinutes: 0,
      refreshPinned: false,
      fixedRate: 0,
      ratePinned: false,
    };
    expect(selectedRefreshMinutes(zero, null)).toBe(60);
    expect(selectedRefreshMinutes({ ...zero, refreshMinutes: 15 }, null)).toBe(15);
  });

  it("allows editing refresh interval even when refreshPinned is true", () => {
    const pinned: qd.Settings = {
      refreshMinutes: 180,
      refreshPinned: true,
      fixedRate: 0,
      ratePinned: false,
    };
    expect(canEditRefresh(pinned, false)).toBe(true);
    expect(canEditRefresh(pinned, true)).toBe(false);
    expect(canEditRefresh(null, false)).toBe(false);
  });

  it("formats exact hours as hours and other values as minutes", () => {
    const fmt = { min: (n: number) => `${n} min`, hours: (n: number) => `${n} h` };
    expect(formatRefreshInterval(1, fmt)).toBe("1 min");
    expect(formatRefreshInterval(30, fmt)).toBe("30 min");
    expect(formatRefreshInterval(60, fmt)).toBe("1 h");
    expect(formatRefreshInterval(90, fmt)).toBe("90 min");
    expect(formatRefreshInterval(1440, fmt)).toBe("24 h");
  });

  it("formats read-only fixedRate accurately", () => {
    const labels = { auto: "Automatic", unit: "Mbit/s", empty: "—" };
    expect(formatFixedRate(null, labels)).toBe("—");
    expect(
      formatFixedRate(
        { refreshMinutes: 60, refreshPinned: false, fixedRate: 0, ratePinned: false },
        labels,
      ),
    ).toBe("Automatic");
    expect(
      formatFixedRate(
        { refreshMinutes: 60, refreshPinned: false, fixedRate: 250, ratePinned: true },
        labels,
      ),
    ).toBe("250 Mbit/s");
  });
});
