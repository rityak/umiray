import { Download, RotateCcw, Terminal, WandSparkles } from "lucide-react";
import {
  Badge,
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
  onKillSwitchOptions: (
    allowLan: boolean,
    allowQdNodes: boolean,
    allowServiceTraffic: boolean,
  ) => void;
  onVerifyKillSwitch: () => void;
  onQd: (on: boolean) => void;
  onQdUpdate: () => Promise<boolean>;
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
  onKillSwitchOptions,
  onVerifyKillSwitch,
  onQd,
  onQdUpdate,
  onLanguageChange,
  onSetup,
  onOpenAdvanced,
}: Props) {
  const { value, change } = useAppearance();
  const { theme } = useRootikTheme();
  const isLinux = environment?.os === "linux";
  const niri = isLinux && environment.niri;
  const windowPlacement = isLinux && (environment.windowPlacement || environment.niri);
  const qdActive = status.active === "qd";
  const qdSelected = status.qdPresent && settings.engine === "qd";
  const protection = status.protection;
  const qdKillSwitch = has("qdKillSwitch");
  const serviceTrafficKillSwitch = has("killSwitchServiceTraffic");
  const protectionBadge = (() => {
    if (protection.needsPersistentAck)
      return { tone: "warning" as const, label: t("Confirmation needed") };
    switch (protection.state) {
      case "protected":
        return { tone: "success" as const, label: t("Protection active") };
      case "blocked":
      case "applying":
        return { tone: "danger" as const, label: t("Internet blocked") };
      case "connecting":
      case "switching":
      case "recovering":
        return { tone: "warning" as const, label: t("Internet blocked") };
      case "degraded":
        return { tone: "warning" as const, label: t("Protection unverified") };
      case "unsupported":
        return { tone: "neutral" as const, label: t("Unavailable") };
      default:
        return { tone: "neutral" as const, label: t("Off") };
    }
  })();
  const killSwitchDescription = protection.rebootPersistent
    ? t(
        "Blocks internet without an active VPN. Stays active after disconnecting, exiting, and rebooting.",
      )
    : t("Blocks internet without an active VPN. Stays active after disconnecting and exiting.");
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
            {has("alwaysAdmin") &&
              (isLinux ? (
                status.alwaysAdmin || has("permanentPolkit") ? (
                  <SettingsRow
                    title={t("Skip password prompts")}
                    description={
                      status.alwaysAdmin
                        ? t(
                            "A permanent polkit rule is active. Turn it off to require a password per session.",
                          )
                        : t(
                            "Allow TUN, QD and Kill Switch without a password for this local user in future sessions. Requires separate administrator approval.",
                          )
                    }
                    control={
                      <Switch
                        aria-label={t("Skip password prompts")}
                        checked={status.alwaysAdmin}
                        disabled={busy}
                        onCheckedChange={onAlwaysAdmin}
                      />
                    }
                  />
                ) : (
                  <SettingsRow
                    title={t("Session permissions")}
                    description={t(
                      "Privileges are requested via polkit for the current session only (TUN, qd, and Kill Switch).",
                    )}
                    control={
                      <Badge size="sm" variant="soft">
                        {t("Per session")}
                      </Badge>
                    }
                  />
                )
              ) : (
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
              ))}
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

          {has("qd") && (
            <SettingsGroup title={t("Cores")}>
              <SettingsRow
                title="qd"
                description={
                  status.qdPresent && qdActive
                    ? t("Disconnect qd before turning it off.")
                    : status.qdPresent
                      ? t("Turning it off deletes the qd program; its link and settings stay")
                      : t("Downloads the verified qd release from GitHub and adds a QD group")
                }
                control={
                  <Switch
                    aria-label="qd"
                    checked={status.qdPresent}
                    disabled={busy || (status.qdPresent && qdActive)}
                    onCheckedChange={onQd}
                  />
                }
              />
              {status.qdPresent && (
                <SettingsRow
                  title={t("Update qd")}
                  description={
                    qdActive
                      ? t("Disconnect qd before updating it.")
                      : t("Downloads the verified qd release and checks its published checksum.")
                  }
                  control={
                    <Button
                      size="sm"
                      variant="soft"
                      disabled={busy || qdActive}
                      leadingIcon={<Download />}
                      onClick={() => void onQdUpdate()}
                    >
                      {t("Update")}
                    </Button>
                  }
                />
              )}
            </SettingsGroup>
          )}

          {has("killSwitch") && (
            <SettingsGroup title={t("Protection")}>
              <SettingsRow
                title="Kill Switch"
                description={killSwitchDescription}
                control={
                  <div className="flex items-center gap-2">
                    <Badge size="sm" variant="soft" tone={protectionBadge.tone}>
                      {protectionBadge.label}
                    </Badge>
                    <Switch
                      aria-label="Kill Switch"
                      checked={settings.killSwitch}
                      disabled={busy}
                      onCheckedChange={onKillSwitch}
                    />
                  </div>
                }
              />
              {protection.needsPersistentAck && (
                <div className="py-2">
                  <Callout tone="warning" title={t("Confirm permanent Kill Switch")}>
                    <p>
                      {t(
                        "Kill Switch now keeps internet blocked even after disconnecting, exiting, or rebooting. Confirm to enable permanent protection or turn it off.",
                      )}
                    </p>
                    <div className="mt-2 flex flex-wrap gap-2">
                      <Button
                        size="xs"
                        variant="primary"
                        disabled={busy}
                        onClick={() => onKillSwitch(true)}
                      >
                        {t("Enable permanent Kill Switch")}
                      </Button>
                      <Button
                        size="xs"
                        variant="ghost"
                        disabled={busy}
                        onClick={() => onKillSwitch(false)}
                      >
                        {t("Turn off Kill Switch")}
                      </Button>
                    </div>
                  </Callout>
                </div>
              )}
              {protection.state === "degraded" && !protection.needsPersistentAck && (
                <div className="py-2">
                  <Callout tone="warning" title={t("Protection unverified")}>
                    <p>{protection.reason ?? t("OS rules could not be verified as active.")}</p>
                    <div className="mt-2 flex flex-wrap gap-2">
                      <Button size="xs" variant="soft" disabled={busy} onClick={onVerifyKillSwitch}>
                        {t("Verify again")}
                      </Button>
                    </div>
                  </Callout>
                </div>
              )}
              <SettingsRow
                title={t("Local network access")}
                description={t(
                  "Allow LAN devices (except DNS ports 53 and 853) while Kill Switch is on.",
                )}
                control={
                  <Switch
                    aria-label={t("Local network access")}
                    checked={settings.killSwitchAllowLan}
                    disabled={busy}
                    onCheckedChange={(allowLan) =>
                      onKillSwitchOptions(
                        allowLan,
                        settings.killSwitchAllowQdNodes,
                        settings.killSwitchAllowServiceTraffic,
                      )
                    }
                  />
                }
              />
              {qdKillSwitch && (
                <SettingsRow
                  title={t("QD node access")}
                  description={t(
                    "While built-in QD is active, allows all TCP ports except 53 to verified QD node IPs, including other services sharing that IP.",
                  )}
                  control={
                    <Switch
                      aria-label={t("QD node access")}
                      checked={settings.killSwitchAllowQdNodes}
                      disabled={busy}
                      onCheckedChange={(allowQdNodes) =>
                        onKillSwitchOptions(
                          settings.killSwitchAllowLan,
                          allowQdNodes,
                          settings.killSwitchAllowServiceTraffic,
                        )
                      }
                    />
                  }
                />
              )}
              {serviceTrafficKillSwitch && (
                <SettingsRow
                  title={t("Allow umiray service connections")}
                  description={t(
                    "Allows umiray to resolve node domains and download subscriptions, cores, lists, and updates when VPN is disconnected. Servers see your external IP address. While VPN is active, service downloads go through VPN.",
                  )}
                  control={
                    <Switch
                      aria-label={t("Allow umiray service connections")}
                      checked={settings.killSwitchAllowServiceTraffic}
                      disabled={busy}
                      onCheckedChange={(allowServiceTraffic) =>
                        onKillSwitchOptions(
                          settings.killSwitchAllowLan,
                          settings.killSwitchAllowQdNodes,
                          allowServiceTraffic,
                        )
                      }
                    />
                  }
                />
              )}
              {settings.killSwitch && (qdActive || qdSelected) && !qdKillSwitch && (
                <div className="py-2">
                  <Callout
                    tone="warning"
                    title={t(
                      "Kill Switch blocks traffic during switches between cores, but cannot stay active while QD runs on Windows (WinDivert).",
                    )}
                  />
                </div>
              )}
            </SettingsGroup>
          )}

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
              title={t("Node list layout")}
              description={t("Show servers in one compact column or a two-column grid")}
              control={
                <SegmentedControl
                  size="xs"
                  variant="soft"
                  aria-label={t("Node list layout")}
                  value={String(value.nodeColumns)}
                  onValueChange={(next) => change({ nodeColumns: next === "1" ? 1 : 2 })}
                  options={[
                    { value: "1", label: t("1 column") },
                    { value: "2", label: t("2 columns") },
                  ]}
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

          {windowPlacement && (
            <SettingsGroup title={t("Window")}>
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
