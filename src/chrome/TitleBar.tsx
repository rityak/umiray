import { getCurrentWindow } from "@tauri-apps/api/window";
import { Plus, Terminal } from "lucide-react";
import { useEffect, useState } from "react";
import {
  TopBar as Bar,
  IconButton,
  type StatusDotTone as KitTone,
  SegmentedControl,
  StatusDot,
  WindowControls,
} from "rootik";
import type { Engine, Tone } from "../api";
import { ENGINES, type Headline } from "../engines";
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
  /// The engine the sections show. A view switch, not power: the running one keeps running.
  engine: Engine;
  /// Engines on disk. One — no switch: qd shows up once it is downloaded (D-161).
  engines: Engine[];
  onEngine: (engine: Engine) => void;
  /// One add menu for every "+" (D-160).
  onAdd: (kind: AddKind) => void;
  /// What "+" offers on the viewed engine: qd takes only its link.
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

/** Minimalist unified window frame (Variant A): brand, quiet away-status, add, advanced mode. */
export default function TitleBar({
  platform,
  headline: view,
  showStatus,
  engine,
  engines,
  onEngine,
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
        onMinimize={() => appWindow?.minimize()}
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
          <div className="flex min-w-0 items-baseline gap-4" data-tauri-drag-region>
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
          </div>
        </div>
      }
      end={
        <div className="flex items-center gap-1" data-tauri-drag-region>
          {engines.length > 1 && (
            <SegmentedControl
              size="xs"
              variant="soft"
              aria-label={t("Engine")}
              options={engines.map((id) => ({ value: id, label: ENGINES[id].label }))}
              value={engine}
              onValueChange={onEngine}
            />
          )}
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
