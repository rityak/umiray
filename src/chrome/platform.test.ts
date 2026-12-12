import { expect, test } from "vitest";
import { detectWindowPlatform } from "./platform";

test.each([
  ["MacIntel", "macos"],
  ["Darwin", "macos"],
  ["Win32", "windows"],
  ["Windows", "windows"],
  ["Linux x86_64", "linux"],
  ["", "linux"],
])("host platform %s selects %s window chrome", (host, expected) => {
  expect(detectWindowPlatform(host)).toBe(expected);
});
