import { parser } from "@lezer/json";
import { t } from "./i18n";
import type { EngineKind } from "./v2Api";

export type Scalar = boolean | string;
export type Changes = Record<string, Scalar | null>;
export type ManualConfig = {
  engine: EngineKind;
  revision: number;
  base: Record<string, unknown>;
  effective: Record<string, unknown>;
  overrides: Record<string, Scalar>;
  allowed: Record<string, Scalar[]>;
};
const own = (o: object, key: string) => Object.hasOwn(o, key);
function parts(path: string): string[] {
  if (!path.startsWith("/")) throw new Error(t("Invalid setting path", undefined, "ru"));
  const keys = path
    .slice(1)
    .split("/")
    .map((key) => key.replace(/~1/g, "/").replace(/~0/g, "~"));
  if (keys.some((key) => ["__proto__", "prototype", "constructor"].includes(key)))
    throw new Error(t("Disallowed setting path", undefined, "ru"));
  return keys;
}
export function readManual(obj: Record<string, unknown>, path: string): unknown {
  let value: unknown = obj;
  for (const key of parts(path)) {
    if (!value || typeof value !== "object" || !own(value, key)) return undefined;
    value = (value as Record<string, unknown>)[key];
  }
  return value;
}
function parse(text: string): Record<string, unknown> {
  const tree = parser.parse(text);
  tree.iterate({
    enter(node) {
      if (node.type.isError) throw new Error(t("Invalid JSON: check syntax", undefined, "ru"));
      if (node.name !== "Object") return;
      const names = new Set<string>();
      for (let child = node.node.firstChild; child; child = child.nextSibling) {
        if (child.name !== "Property") continue;
        const name = child.firstChild;
        if (!name) continue;
        const key = JSON.parse(text.slice(name.from, name.to)) as string;
        if (names.has(key)) throw new Error(t("Duplicate JSON key: {key}", { key }, "ru"));
        names.add(key);
      }
    },
  });
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new Error(t("Invalid JSON: check syntax", undefined, "ru"));
  }
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw new Error(t("Configuration must be a JSON object", undefined, "ru"));
  return value as Record<string, unknown>;
}
function equal(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (
    !a ||
    !b ||
    typeof a !== "object" ||
    typeof b !== "object" ||
    Array.isArray(a) !== Array.isArray(b)
  )
    return false;
  const aa = a as Record<string, unknown>,
    bb = b as Record<string, unknown>;
  const keys = Object.keys(aa);
  return (
    keys.length === Object.keys(bb).length &&
    keys.every((key) => own(bb, key) && equal(aa[key], bb[key]))
  );
}
export function diffManual(config: ManualConfig, text: string): Changes {
  const next = parse(text);
  const changes: Changes = {};
  function walk(before: unknown, after: unknown, path: string) {
    if (equal(before, after)) return;
    if (own(config.allowed, path)) {
      const base = readManual(config.base, path);
      if (after === undefined || equal(after, base)) {
        if (after === undefined && !own(config.overrides, path))
          throw new Error(t("Cannot remove setting {path}", { path }, "ru"));
        if (!own(config.overrides, path) && !config.allowed[path].includes(after as Scalar))
          throw new Error(t("Invalid value for {path}", { path }, "ru"));
        changes[path] = null;
      } else {
        if (
          (typeof after !== "boolean" && typeof after !== "string") ||
          !config.allowed[path].includes(after)
        )
          throw new Error(t("Invalid value for {path}", { path }, "ru"));
        changes[path] = after;
      }
      return;
    }
    if (
      before &&
      after &&
      typeof before === "object" &&
      typeof after === "object" &&
      !Array.isArray(before) &&
      !Array.isArray(after)
    ) {
      const a = before as Record<string, unknown>,
        b = after as Record<string, unknown>;
      for (const key of new Set([...Object.keys(a), ...Object.keys(b)]))
        walk(
          own(a, key) ? a[key] : undefined,
          own(b, key) ? b[key] : undefined,
          `${path}/${key.replace(/~/g, "~0").replace(/\//g, "~1")}`,
        );
      return;
    }
    throw new Error(t("Editing protected field is forbidden: {path}", { path: path || "/" }, "ru"));
  }
  walk(config.effective, next, "");
  return changes;
}
export function setManual(text: string, path: string, value: Scalar | undefined): string {
  const obj = parse(text);
  const keys = parts(path);
  let target = obj;
  for (const key of keys.slice(0, -1)) {
    if (!own(target, key)) {
      if (value === undefined) return JSON.stringify(obj, null, 2);
      target[key] = {};
    }
    const child = target[key];
    if (!child || typeof child !== "object" || Array.isArray(child))
      throw new Error(t("Setting path is not an object", undefined, "ru"));
    target = child as Record<string, unknown>;
  }
  const key = keys[keys.length - 1];
  if (value === undefined) delete target[key];
  else target[key] = value;
  return JSON.stringify(obj, null, 2);
}
