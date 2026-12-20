// D-041. В собственной рамке сохраняем системные действия окна.
import { getCurrentWindow } from "@tauri-apps/api/window";
import { Plus, ShieldAlert, ShieldCheck, ShieldOff, Terminal } from "lucide-react";
import { useEffect, useState } from "react";
import {
  TopBar as Bar,
  Button,
  IconButton,
  type StatusDotTone as KitTone,
  Popover,
  StatusDot,
  WindowControls,
} from "rootik";
import { type Engine, type ProtectionStatus, systemWindowMinimize, type Tone } from "../api";
import type { Headline } from "../engines";
import { t } from "../i18n";
import AddMenu, { type AddKind } from "../sources/AddMenu";
import type { WindowPlatform } from "./platform";

// A plain browser serves as a responsive-layout bench. It has no Tauri window, so the
// window buttons simply do nothing there.
const appWindow = (() => {
  try {
    return getCurrentWindow();
  } catch {
    return null;
  }
})();

type Props = {
  platform: WindowPlatform;
  /// State of the running engine, in words (D-154): shown quietly when away from Network.
  headline: Headline;
  showStatus: boolean;
  /// Live OS-verified Kill Switch status (D-207).
  protection: ProtectionStatus;
  active: Engine | null;
  busy?: boolean;
  onConnect?: () => void;
  onVerifyKillSwitch?: () => void;
  onEnablePersistentKillSwitch?: () => void;
  onDisableKillSwitch?: () => void;
  /// One add menu for every "+" (D-160).
  onAdd: (kind: AddKind) => void;
  /// What "+" offers.
  adds: AddKind[];
  /// Advanced / developer mode panel right next to "+"; shown only when enabled in Settings.
  showAdvanced: boolean;
  advanced: boolean;
  onAdvanced: () => void;
};

const TONE: Record<Tone, KitTone> = {
  on: "success",
  connecting: "warning",
  off: "muted",
  error: "danger",
};

function KillSwitchIndicator({
  protection,
  active,
  busy = false,
  onConnect,
  onVerifyKillSwitch,
  onEnablePersistentKillSwitch,
  onDisableKillSwitch,
}: Pick<
  Props,
  | "protection"
  | "active"
  | "busy"
  | "onConnect"
  | "onVerifyKillSwitch"
  | "onEnablePersistentKillSwitch"
  | "onDisableKillSwitch"
>) {
  const show =
    protection.enabled || (protection.state !== "disabled" && protection.state !== "unsupported");
  if (!show) return null;

  const unverified =
    protection.needsPersistentAck ||
    protection.state === "degraded" ||
    protection.state === "unsupported";
  const isProtected = !unverified && protection.state === "protected";
  const isBlocked =
    !unverified && (protection.state === "blocked" || protection.state === "applying");

  const Icon = unverified ? ShieldOff : isProtected ? ShieldCheck : ShieldAlert;
  const label = unverified
    ? t("Protection unverified")
    : isProtected
      ? t("Kill Switch active")
      : isBlocked
        ? t("Kill Switch is blocking internet")
        : t("Internet blocked");
  const colorClass = unverified
    ? "text-(--rk-warning)"
    : isProtected
      ? "text-(--rk-success)"
      : isBlocked
        ? "text-(--rk-danger)"
        : "text-(--rk-warning)";

  const detail = protection.needsPersistentAck
    ? t(
        "Kill Switch now keeps internet blocked even after disconnecting, exiting, or rebooting. Confirm to enable permanent protection or turn it off.",
      )
    : protection.state === "degraded"
      ? t("OS rules could not be verified as active.")
      : protection.state === "unsupported"
        ? t("Kill Switch is not supported on this platform.")
        : protection.state === "protected"
          ? t("All traffic outside the active tunnel is blocked.")
          : isBlocked
            ? t("Internet is blocked until you connect a VPN or turn off Kill Switch.")
            : t("Internet stays blocked while the tunnel is connecting or switching.");

  return (
    <Popover
      side="bottom"
      align="start"
      offset={6}
      hasPopup="dialog"
      trigger={(props) => (
        <button
          {...props}
          type="button"
          aria-label={label}
          title={label}
          className={`inline-flex shrink-0 cursor-pointer items-center gap-1 rounded-md px-1.5 py-0.5 text-xs font-medium transition-colors hover:bg-(--rk-bg-hover) focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-(--rk-focus-ring) ${colorClass}`}
        >
          <Icon className="size-3.5 shrink-0" aria-hidden="true" />
          {!isProtected && <span className="truncate max-w-52">{label}</span>}
        </button>
      )}
    >
      {({ close }) => (
        <div className="flex w-72 flex-col gap-3 p-3 text-xs">
          <div className="flex flex-col gap-1">
            <div className={`flex items-center gap-1.5 font-semibold ${colorClass}`}>
              <Icon className="size-4 shrink-0" aria-hidden="true" />
              <span>{label}</span>
            </div>
            <p className="text-(--rk-fg-secondary)">{detail}</p>
            {protection.reason && (
              <p className="rounded bg-(--rk-bg-subtle) px-2 py-1 text-(--rk-fg-muted)">
                {protection.reason}
              </p>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            {active === null && onConnect && (
              <Button
                size="xs"
                variant="primary"
                disabled={busy}
                onClick={() => {
                  close();
                  onConnect();
                }}
              >
                {t("Connect")}
              </Button>
            )}
            {protection.state === "degraded" &&
              !protection.needsPersistentAck &&
              onVerifyKillSwitch && (
                <Button
                  size="xs"
                  variant="soft"
                  disabled={busy}
                  onClick={() => {
                    close();
                    onVerifyKillSwitch();
                  }}
                >
                  {t("Verify again")}
                </Button>
              )}
            {protection.needsPersistentAck && onEnablePersistentKillSwitch && (
              <Button
                size="xs"
                variant="primary"
                disabled={busy}
                onClick={() => {
                  close();
                  onEnablePersistentKillSwitch();
                }}
              >
                {t("Enable permanent Kill Switch")}
              </Button>
            )}
            {onDisableKillSwitch && (
              <Button
                size="xs"
                variant="ghost"
                disabled={busy}
                onClick={() => {
                  close();
                  onDisableKillSwitch();
                }}
              >
                {t("Turn off Kill Switch")}
              </Button>
            )}
          </div>
        </div>
      )}
    </Popover>
  );
}

/** Minimalist unified window frame (Variant A): brand, quiet away-status, Kill Switch, add, advanced mode. */
export default function TitleBar({
  platform,
  headline: view,
  showStatus,
  protection,
  active,
  busy = false,
  onConnect,
  onVerifyKillSwitch,
  onEnablePersistentKillSwitch,
  onDisableKillSwitch,
  onAdd,
  adds,
  showAdvanced,
  advanced,
  onAdvanced,
}: Props) {
  const maximized = useMaximized();
  const controls =
    platform === "none" ? null : (
      <WindowControls
        data-tauri-drag-region
        variant={platform === "macos" ? "macos" : platform === "windows" ? "windows" : "minimal"}
        maximized={maximized}
        onMinimize={() => void systemWindowMinimize().catch(() => appWindow?.minimize())}
        onMaximize={() => appWindow?.toggleMaximize()}
        onClose={() => appWindow?.close()}
        labels={{
          minimize: t("Minimize"),
          maximize: t("Maximize"),
          restore: t("Restore"),
          close: t("Close window"),
        }}
      />
    );

  return (
    <Bar
      bordered={false}
      data-window-platform={platform}
      dragRegion
      start={
        <div className="flex min-w-0 items-center gap-2.5" data-tauri-drag-region>
          {platform === "macos" && controls}
          <img
            src="/ray-mark.svg"
            width={22}
            height={22}
            alt=""
            aria-hidden="true"
            draggable={false}
            data-tauri-drag-region
          />
          <div className="flex min-w-0 items-center gap-3" data-tauri-drag-region>
            <span
              className="text-sm font-semibold tracking-tight text-(--rk-fg-primary)"
              data-tauri-drag-region
            >
              umiray
            </span>
            {showStatus && (
              <span className="pointer-events-none inline-flex min-w-0 items-baseline gap-1.5 text-xs text-(--rk-fg-secondary)">
                <StatusDot
                  className="self-center"
                  tone={TONE[view.tone]}
                  pulse={view.tone === "connecting"}
                />
                <span className="truncate">
                  <span className="font-medium">{view.label}</span>
                  {view.detail && <span className="text-(--rk-fg-muted)"> · {view.detail}</span>}
                </span>
              </span>
            )}
            <KillSwitchIndicator
              protection={protection}
              active={active}
              busy={busy}
              onConnect={onConnect}
              onVerifyKillSwitch={onVerifyKillSwitch}
              onEnablePersistentKillSwitch={onEnablePersistentKillSwitch}
              onDisableKillSwitch={onDisableKillSwitch}
            />
          </div>
        </div>
      }
      end={
        <div className="flex items-center gap-1" data-tauri-drag-region>
          <AddMenu
            onPick={onAdd}
            kinds={adds}
            trigger={
              <IconButton
                size="sm"
                variant="ghost"
                aria-label={t("Add a subscription or a link")}
                title={t("Add source")}
              >
                <Plus />
              </IconButton>
            }
          />
          {showAdvanced && (
            <IconButton
              size="sm"
              variant="ghost"
              active={advanced}
              onClick={onAdvanced}
              aria-label={t("Advanced and developer tools")}
              title={t("Advanced and developer tools")}
            >
              <Terminal />
            </IconButton>
          )}
          {platform !== "macos" && controls && (
            <span
              data-tauri-drag-region
              className="ms-1 inline-flex items-center border-s border-(--rk-hairline-subtle) ps-1"
            >
              {controls}
            </span>
          )}
        </div>
      }
    />
  );
}

/// Whether the window is maximized: the frame shows the "Restore" caption and icon from it.
function useMaximized() {
  const [maximized, setMaximized] = useState(false);
  useEffect(() => {
    if (!appWindow) return;
    const read = () => appWindow.isMaximized().then(setMaximized, () => {});
    read();
    const off = appWindow.onResized(read);
    return () => {
      off.then((stop) => stop());
    };
  }, []);
  return maximized;
}
