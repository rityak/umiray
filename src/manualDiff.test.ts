import { describe, expect, it } from "vitest";
import { diffManual, type ManualConfig, readManual, setManual } from "./manualDiff";

const config: ManualConfig = {
  engine: "mihomo",
  revision: 1,
  base: { log: { level: "info" }, protected: [{ token: "***" }] },
  effective: { log: { level: "debug" }, protected: [{ token: "***" }] },
  overrides: { "/log/level": "debug" },
  allowed: { "/log/level": ["info", "debug"] },
};
const text = (value: unknown) => JSON.stringify(value);
describe("manual JSON changes", () => {
  it("ignores object order and returns resets", () => {
    expect(
      diffManual(config, text({ protected: config.base.protected, log: { level: "debug" } })),
    ).toEqual({});
    expect(diffManual(config, text(config.base))).toEqual({ "/log/level": null });
    expect(diffManual(config, text({ ...config.effective, log: {} }))).toEqual({
      "/log/level": null,
    });
  });
  it("rejects protected array edits, additions and wrong types", () => {
    for (const value of [null, 1, {}, "trace"])
      expect(() =>
        diffManual(config, text({ ...config.effective, log: { level: value } })),
      ).toThrow();
    expect(() =>
      diffManual(config, text({ ...config.effective, protected: [{ token: "changed" }] })),
    ).toThrow(/защищённого/);
    expect(() => diffManual(config, text({ ...config.effective, extra: true }))).toThrow();
  });
  it("rejects syntax errors and escaped duplicate names at any depth", () => {
    for (const input of ["{", "[]", '{"a":1,"\\u0061":2}', '{"x":[{"a":1,"a":2}]}'])
      expect(() => diffManual(config, input)).toThrow();
  });
  it("sets and deletes nested values safely", () => {
    const updated = setManual(text(config.base), "/log/level", "debug");
    expect(readManual(JSON.parse(updated), "/log/level")).toBe("debug");
    expect(
      readManual(JSON.parse(setManual(updated, "/log/level", undefined)), "/log/level"),
    ).toBeUndefined();
    expect(() => setManual("{}", "/__proto__/polluted", true)).toThrow();
  });
});

it("resets a masked legacy value without sending it back", () => {
  const base = { ...config.base, log: { level: "[REDACTED]" } };
  expect(diffManual({ ...config, base }, text(base))).toEqual({ "/log/level": null });
});

it("clears a pinned override even when the client now supplies the same value", () => {
  const pinned = { ...config, base: config.effective };
  const withoutLevel = setManual(text(pinned.effective), "/log/level", undefined);
  expect(diffManual(pinned, withoutLevel)).toEqual({ "/log/level": null });
});
