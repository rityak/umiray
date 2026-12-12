import { z } from "zod";

export const PlatformPreview = z.enum(["auto", "windows", "linux", "macos", "none"]);
export type PlatformPreview = z.infer<typeof PlatformPreview>;
export type WindowPlatform = Exclude<PlatformPreview, "auto">;

/** The WebView reports its host platform; preview changes chrome, never OS capabilities. */
export function detectWindowPlatform(platform: string): WindowPlatform {
  if (/mac|darwin|iphone|ipad/i.test(platform)) return "macos";
  if (/win/i.test(platform)) return "windows";
  return "linux";
}
