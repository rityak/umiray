import { z } from "zod";

export const Appearance = z.object({
  mode: z.enum(["dark", "light"]).default("dark"),
  clarity: z.enum(["rich", "minimal"]).default("rich"),
  fontSize: z.number().min(11).max(20).default(13),
  windowStyle: z.enum(["auto", "windows", "macos", "linux", "none"]).default("auto"),
  nodeColumns: z.union([z.literal(1), z.literal(2)]).default(2),
  developerMode: z.boolean().default(false),
});
export type Appearance = z.infer<typeof Appearance>;
export const APPEARANCE_KEY = "umiray:appearance:v2";
export const DEFAULT_APPEARANCE = Appearance.parse({});

// The 1.x record is retained: unsupported effects never become invalid 2.x tokens.
const Legacy = z.object({
  colorMode: z.enum(["dark", "light", "system"]).optional(),
  fontSize: Appearance.shape.fontSize.optional(),
  material: z.enum(["solid", "veil", "frost", "liquid"]).optional(),
  motion: z.enum(["system", "full", "off"]).optional(),
});

export function readAppearance(storage: Pick<Storage, "getItem">): Appearance {
  try {
    const stored = storage.getItem(APPEARANCE_KEY);
    if (stored) return Appearance.parse(JSON.parse(stored));
    const legacy = Legacy.parse(JSON.parse(storage.getItem("umiray:appearance") ?? "{}"));
    return Appearance.parse({
      mode: legacy.colorMode === "system" ? undefined : legacy.colorMode,
      fontSize: legacy.fontSize,
      clarity: legacy.material === "solid" || legacy.motion === "off" ? "minimal" : "rich",
    });
  } catch {
    return DEFAULT_APPEARANCE;
  }
}
