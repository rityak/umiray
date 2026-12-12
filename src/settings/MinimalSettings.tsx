import { RotateCcw, Terminal, WandSparkles } from "lucide-react";
import {
  Button,
  Callout,
  Input,
  NumberInput,
  oklchToSrgb,
  PageHeader,
  parseColorToOklch,
  SegmentedControl,
  SettingsGroup,
  SettingsRow,
  Switch,
  useRootikTheme,
} from "rootik";
import type * as api from "../api";
import { has } from "../features";
import { type LanguagePreference, languagePreference, t } from "../i18n";
import Scroll from "../shell/Scroll";
import SoftSelect from "../shell/SoftSelect";
import { useAppearance } from "./AppearanceProvider";
import { Appearance, DEFAULT_APPEARANCE } from "./appearance";
import ImageTheme from "./ImageTheme";

type Props = {
  settings: api.Settings;
  status: api.Status;
  environment: api.SystemEnvironment | null;
  busy: boolean;
  updateVersion?: string | null;
  onOpenUpdate: () => void;
  onChange: (patch: api.SettingsPatch) => void;
  onAutostart: (on: boolean) => void;
  onAlwaysAdmin: (on: boolean) => void;
  onKillSwitch: (on: boolean) => void;
  onLanguageChange: (language: LanguagePreference) => void;
  onSetup: () => void;
  onOpenAdvanced: () => void;
};

/**
 * Minimalist «Настройки» screen (Variant A): everyday launch/system toggles,
 * appearance controls (with high-contrast bg & window controls style), setup wizard,
 * and an opt-in Developer mode switch.
 */
export default function MinimalSettings({
  settings,
  status,
  environment,
  busy,
  updateVersion,
  onOpenUpdate,
  onChange,
  onAutostart,
  onAlwaysAdmin,
  onKillSwitch,
  onLanguageChange,
  onSetup,
  onOpenAdvanced,
}: Props) {
  const { value, change } = useAppearance();
  const { theme } = useRootikTheme();
  const niri = environment?.os === "linux" && environment.niri;
  const accent = `#${oklchToSrgb(parseColorToOklch(value.accent ?? theme.tokens.primary))
    .map((channel) => channel.toString(16).padStart(2, "0"))
    .join("")}`;

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <Scroll className="px-5 pb-8 pt-4">
        <div className="mx-auto flex w-full max-w-2xl flex-col gap-6">
          <PageHeader bordered={false} title={t("Settings")} />
          <SettingsGroup title={t("Launch and system")}>
            {has("autostart") && (
              <SettingsRow
                title={t("Launch at sign-in")}
                control={
                  <Switch
                    aria-label={t("Launch at sign-in")}
                    checked={status.autostart}
                    disabled={busy}
                    onCheckedChange={onAutostart}
                  />
                }
              />
            )}
            <SettingsRow
              title={t("Connect on launch")}
              control={
                <Switch
                  aria-label={t("Connect on launch")}
                  checked={settings.autoConnect}
                  disabled={busy}
                  onCheckedChange={(autoConnect) => onChange({ autoConnect })}
                />
              }
            />
            <SettingsRow
              title={t("Interface language")}
              control={
                <SoftSelect
                  ariaLabel={t("Interface language")}
                  value={languagePreference()}
                  options={[
                    { value: "auto", label: t("Automatic") },
                    { value: "ru", label: t("Russian") },
                    { value: "en", label: "English" },
                  ]}
                  onValueChange={(next) =>
                    onLanguageChange(next === "ru" ? "ru" : next === "en" ? "en" : "auto")
                  }
                />
              }
            />
            {has("killSwitch") && (
              <SettingsRow
                title="Kill Switch"
                description={t("Blocks traffic outside the tunnel while in TUN mode")}
                control={
                  <Switch
                    aria-label="Kill Switch"
                    checked={settings.killSwitch}
                    disabled={busy}
                    onCheckedChange={onKillSwitch}
                  />
                }
              />
            )}
            {has("alwaysAdmin") && (
              <SettingsRow
                title={t("Always run as administrator")}
                control={
                  <Switch
                    aria-label={t("Always run as administrator")}
                    checked={status.alwaysAdmin}
                    disabled={busy}
                    onCheckedChange={onAlwaysAdmin}
                  />
                }
              />
            )}
            {(environment?.os === "windows" || environment?.os === "linux") && (
              <>
                <SettingsRow
                  title={t("GPU hardware acceleration")}
                  description={t(
                    "Applies after restart. Auto switches to software rendering if startup fails.",
                  )}
                  control={
                    <SoftSelect
                      ariaLabel={t("GPU hardware acceleration")}
                      value={settings.gpuMode}
                      options={[
                        { value: "auto", label: t("Auto (self-check)") },
                        { value: "on", label: t("Enabled") },
                        { value: "off", label: t("Disabled") },
                      ]}
                      onValueChange={(next) =>
                        onChange({ gpuMode: next === "on" || next === "off" ? next : "auto" })
                      }
                    />
                  }
                />
                {environment.gpuFallback && (
                  <div className="py-2">
                    <Callout
                      tone="warning"
                      title={t("Startup self-check disabled GPU acceleration")}
                    >
                      {t(
                        "The previous launch did not finish rendering, so software rendering was enabled automatically.",
                      )}
                    </Callout>
                  </div>
                )}
              </>
            )}
            {updateVersion && (
              <SettingsRow
                title={t("umiray {version} is available", { version: updateVersion })}
                control={
                  <Button size="sm" variant="soft" onClick={onOpenUpdate}>
                    {t("Update")}
                  </Button>
                }
              />
            )}
          </SettingsGroup>

          <SettingsGroup
            title={t("Appearance")}
            action={
              <Button
                size="xs"
                variant="ghost"
                leadingIcon={<RotateCcw />}
                onClick={() =>
                  change({
                    ...DEFAULT_APPEARANCE,
                    developerMode: value.developerMode,
                    accent: undefined,
                    palette: undefined,
                  })
                }
              >
                {t("Reset")}
              </Button>
            }
          >
            <div className="py-2">
              <ImageTheme />
            </div>
            <SettingsRow
              title={t("Theme")}
              control={
                <SoftSelect
                  ariaLabel={t("Theme")}
                  value={value.palette ? "image" : value.theme}
                  options={[
                    ...(value.palette
                      ? [{ value: "image", label: value.palette.name, disabled: true }]
                      : []),
                    { value: "oneDarkNight", label: "One Dark Night" },
                    { value: "cobaltMonolith", label: "Cobalt Monolith" },
                    { value: "obsidianAmber", label: "Obsidian Amber" },
                  ]}
                  onValueChange={(next) =>
                    change({
                      theme: Appearance.shape.theme.parse(next),
                      palette: undefined,
                      accent: undefined,
                    })
                  }
                />
              }
            />
            <SettingsRow
              title={t("Color scheme")}
              control={
                <SegmentedControl
                  size="xs"
                  variant="soft"
                  aria-label={t("Color scheme")}
                  value={value.mode}
                  onValueChange={(mode) => change({ mode })}
                  options={[
                    { value: "dark", label: t("Dark") },
                    { value: "light", label: t("Light") },
                  ]}
                />
              }
            />
            <SettingsRow
              title={t("High-contrast background")}
              description={t("Pure black in dark mode, pure white in light mode")}
              control={
                <Switch
                  aria-label={t("High-contrast background")}
                  checked={value.pureBlack}
                  onCheckedChange={(pureBlack) => change({ pureBlack })}
                />
              }
            />
            <SettingsRow
              title={t("Interface style")}
              description={t(
                "Minimal reduces transparency and motion. System accessibility preferences always apply.",
              )}
              control={
                <SegmentedControl
                  size="xs"
                  variant="soft"
                  aria-label={t("Interface style")}
                  value={value.clarity}
                  onValueChange={(clarity) => change({ clarity })}
                  options={[
                    { value: "rich", label: t("Atmospheric") },
                    { value: "minimal", label: t("Minimal") },
                  ]}
                />
              }
            />
            <SettingsRow
              title={t("Window controls")}
              description={t("Auto follows your OS; override for macOS, Windows or Linux style")}
              control={
                <SoftSelect
                  ariaLabel={t("Window controls")}
                  value={value.windowStyle === "none" && !niri ? "auto" : value.windowStyle}
                  options={[
                    { value: "auto", label: t("Automatic") },
                    { value: "windows", label: "Windows" },
                    { value: "macos", label: "macOS" },
                    { value: "linux", label: "Linux" },
                    ...(niri ? [{ value: "none" as const, label: t("Hide (tiling)") }] : []),
                  ]}
                  onValueChange={(next) =>
                    change({
                      windowStyle: Appearance.shape.windowStyle.parse(next),
                    })
                  }
                />
              }
            />
            <SettingsRow
              title={t("Font size")}
              control={
                <NumberInput
                  size="sm"
                  aria-label={t("Font size")}
                  value={value.fontSize}
                  min={11}
                  max={20}
                  unit="px"
                  onValueChange={(fontSize) => fontSize !== null && change({ fontSize })}
                  incrementLabel={t("Increase")}
                  decrementLabel={t("Decrease")}
                />
              }
            />
            <SettingsRow
              title={t("Accent color")}
              control={
                <Input
                  size="sm"
                  aria-label={t("Accent color")}
                  type="color"
                  value={accent}
                  wrapperClassName="w-20"
                  onChange={(event) => change({ accent: event.currentTarget.value })}
                />
              }
            />
          </SettingsGroup>

          {niri && (
            <SettingsGroup title="niri">
              <SettingsRow
                title={t("Floating window")}
                description={t("Switch between floating and tiled layouts immediately.")}
                control={
                  <Switch
                    aria-label={t("Floating window")}
                    checked={settings.windowFloating}
                    disabled={busy}
                    onCheckedChange={(windowFloating) => onChange({ windowFloating })}
                  />
                }
              />
            </SettingsGroup>
          )}

          <SettingsGroup title={t("Advanced")}>
            <SettingsRow
              title={t("Setup wizard")}
              description={t("Re-run guided setup for DNS, capture mode, source and route")}
              control={
                <Button size="sm" variant="soft" leadingIcon={<WandSparkles />} onClick={onSetup}>
                  {t("Run")}
                </Button>
              }
            />
            <SettingsRow
              title={t("Developer mode")}
              description={t(
                "Shows the top-bar icon for core settings, raw YAML configs and diagnostics",
              )}
              control={
                <Switch
                  aria-label={t("Developer mode")}
                  checked={value.developerMode}
                  onCheckedChange={(developerMode) => change({ developerMode })}
                />
              }
            />
            {value.developerMode && (
              <SettingsRow
                title={t("Advanced mode and core")}
                description={t(
                  "DNS, latency check, UDP, raw YAML configs, setup wizard and maintenance",
                )}
                control={
                  <Button
                    size="sm"
                    variant="soft"
                    leadingIcon={<Terminal />}
                    onClick={onOpenAdvanced}
                  >
                    {t("Open")}
                  </Button>
                }
              />
            )}
          </SettingsGroup>
        </div>
      </Scroll>
    </div>
  );
}
