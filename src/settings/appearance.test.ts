import { expect, test } from "vitest";
import { APPEARANCE_KEY, DEFAULT_APPEARANCE, readAppearance } from "./appearance";

const storage = (values: Record<string, string>) => ({
  getItem: (key: string) => values[key] ?? null,
});

test("existing 1.x preferences migrate without mutating their record", () => {
  const legacy = JSON.stringify({
    colorMode: "light",
    fontSize: 16,
    layout: "islands",
    material: "solid",
    radius: 24,
  });
  const source = storage({ "umiray:appearance": legacy });
  expect(readAppearance(source)).toMatchObject({
    mode: "light",
    fontSize: 16,
    clarity: "minimal",
  });
  expect(source.getItem("umiray:appearance")).toBe(legacy);
});

test("saved 2.x preferences take precedence over the old record", () => {
  const saved = { ...DEFAULT_APPEARANCE, mode: "light", chrome: "framed", fontSize: 18 };
  expect(
    readAppearance(
      storage({
        [APPEARANCE_KEY]: JSON.stringify(saved),
        "umiray:appearance": JSON.stringify({ colorMode: "dark" }),
      }),
    ),
  ).toEqual({ ...DEFAULT_APPEARANCE, mode: "light", fontSize: 18 });
});

test("older layout and density preferences do not re-enable framed or spacious layouts", () => {
  const value = readAppearance(
    storage({ [APPEARANCE_KEY]: JSON.stringify({ chrome: "framed", density: "comfortable" }) }),
  );
  expect(value).toEqual(DEFAULT_APPEARANCE);
  expect(value).not.toHaveProperty("chrome");
  expect(value).not.toHaveProperty("density");
});

test("obsolete colors are ignored while noncolor preferences survive", () => {
  const value = readAppearance(storage({ [APPEARANCE_KEY]: JSON.stringify({
    palette: { primary: "invalid" }, theme: "unknown", accent: "invalid",
    pureBlack: true, mode: "light", clarity: "minimal", fontSize: 16,
  }) }));
  expect(value).toEqual({ ...DEFAULT_APPEARANCE, mode: "light", clarity: "minimal", fontSize: 16 });
});

test("corrupt or out-of-range preferences leave a usable default interface", () => {
  for (const value of [
    "{",
    "null",
    JSON.stringify({ fontSize: 999 }),
    JSON.stringify({ accent: "invalid" }),
  ]) {
    expect(readAppearance(storage({ [APPEARANCE_KEY]: value }))).toEqual(DEFAULT_APPEARANCE);
  }
  expect(
    readAppearance({
      getItem: () => {
        throw new Error("storage disabled");
      },
    }),
  ).toEqual(DEFAULT_APPEARANCE);
});
