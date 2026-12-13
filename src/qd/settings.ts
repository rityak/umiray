import type * as qd from "./api";

/// QD v0.4.5-alpha clamps `refreshMinutes` to [1, 1440] (`SaveSettingsJSON`); 0 ("Off") is unsupported.
export const REFRESH_MIN = 1;
export const REFRESH_MAX = 1440;
export const REFRESH_PRESETS = [30, 60, 180, 480, 1440] as const;

export function clampRefreshMinutes(minutes: number): number {
  if (!Number.isFinite(minutes)) return REFRESH_MIN;
  return Math.min(REFRESH_MAX, Math.max(REFRESH_MIN, Math.round(minutes)));
}

/// Supported auto-refresh options in ascending order; never offers 0 ("Off").
export function refreshOptions(currentMinutes: number | null | undefined): number[] {
  const base: number[] = [...REFRESH_PRESETS];
  if (
    typeof currentMinutes === "number" &&
    Number.isFinite(currentMinutes) &&
    currentMinutes >= REFRESH_MIN &&
    currentMinutes <= REFRESH_MAX
  ) {
    const rounded = Math.round(currentMinutes);
    if (!base.includes(rounded)) {
      base.push(rounded);
      base.sort((a, b) => a - b);
    }
  }
  return base;
}

/// Current refresh interval in minutes, falling back to QD's 60-minute default when unset or <= 0.
export function selectedRefreshMinutes(
  settings: qd.Settings | null,
  state: qd.State | null,
): number {
  const raw = settings?.refreshMinutes ?? state?.subscription.intervalMinutes ?? 60;
  if (!Number.isFinite(raw) || raw < REFRESH_MIN) return 60;
  return clampRefreshMinutes(raw);
}

/// `refreshPinned` only stops the server from overwriting the user's choice (`adoptRefresh`);
/// it must never lock the user out from changing their own interval again.
export function canEditRefresh(settings: qd.Settings | null, busy = false): boolean {
  return Boolean(settings) && !busy;
}

export function formatRefreshInterval(
  minutes: number,
  format: { min: (n: number) => string; hours: (n: number) => string },
): string {
  return minutes >= 60 && minutes % 60 === 0 ? format.hours(minutes / 60) : format.min(minutes);
}

export function formatFixedRate(
  settings: qd.Settings | null,
  labels: { auto: string; unit: string; empty: string },
): string {
  if (!settings) return labels.empty;
  return settings.fixedRate > 0 ? `${settings.fixedRate} ${labels.unit}` : labels.auto;
}
