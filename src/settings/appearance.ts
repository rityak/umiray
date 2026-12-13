import { z } from "zod";

// Only serialized picker colors are persisted; the kit's parser intentionally falls back
// for arbitrary text and therefore cannot be used as a validity check.
const number = String.raw`[+-]?(?:\d+\.?\d*|\.\d+)`;
const color = z
  .string()
  .regex(
    new RegExp(
      String.raw`^(?:#[\da-f]{3}|#[\da-f]{4}|#[\da-f]{6}|#[\da-f]{8}|oklch\(\s*${number}%?\s+${number}\s+${number}(?:deg)?\s*(?:/\s*${number}%?\s*)?\))$`,
      "i",
    ),
  );
const paletteColor = z.union([
  color,
  z.object({
    l: z.number().min(0).max(1),
    c: z.number().min(0).max(0.5),
    h: z.number().min(0).max(360),
  }),
]);
// Persist the small source palette, not pixels or mode-dependent generated tokens.
export const ImagePalette = z.object({
  name: z.string().max(255),
  primary: paletteColor,
  secondary: paletteColor.optional(),
  tertiary: paletteColor.optional(),
  neutralHue: z.number().min(0).max(360).optional(),
  neutralChroma: z.number().min(0).max(0.5).optional(),
  hairlineHue: z.number().min(0).max(360).optional(),
  hairlineChroma: z.number().min(0).max(0.5).optional(),
});
export const Appearance = z.object({
  theme: z.enum(["oneDarkNight", "cobaltMonolith", "obsidianAmber"]).default("oneDarkNight"),
  mode: z.enum(["dark", "light"]).default("dark"),
  clarity: z.enum(["rich", "minimal"]).default("rich"),
  fontSize: z.number().min(11).max(20).default(13),
  /// High-contrast background: pure black in dark mode, pure white in light mode.
  /// Kept as `pureBlack` for seamless migration of existing saved preferences.
  pureBlack: z.boolean().default(false),
  windowStyle: z.enum(["auto", "windows", "macos", "linux", "none"]).default("auto"),
  nodeColumns: z.union([z.literal(1), z.literal(2)]).default(2),
  developerMode: z.boolean().default(false),
  accent: color.optional(),
  palette: ImagePalette.optional(),
});
export type Appearance = z.infer<typeof Appearance>;
export const APPEARANCE_KEY = "umiray:appearance:v2";
export const DEFAULT_APPEARANCE = Appearance.parse({});

// The 1.x record is retained: unsupported effects never become invalid 2.x tokens.
const Legacy = z.object({
  colorMode: z.enum(["dark", "light", "system"]).optional(),
  fontSize: Appearance.shape.fontSize.optional(),
  accent: color.optional(),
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
      accent: legacy.accent,
      clarity: legacy.material === "solid" || legacy.motion === "off" ? "minimal" : "rich",
    });
  } catch {
    return DEFAULT_APPEARANCE;
  }
}
