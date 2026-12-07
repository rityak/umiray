import { getCurrentWindow } from "@tauri-apps/api/window";
import { useEffect, useState } from "react";

type Direction =
  | "North"
  | "South"
  | "East"
  | "West"
  | "NorthEast"
  | "NorthWest"
  | "SouthEast"
  | "SouthWest";

const HANDLES: { dir: Direction; className: string }[] = [
  { dir: "North", className: "inset-x-2.5 top-0 h-1 cursor-n-resize" },
  { dir: "South", className: "inset-x-2.5 bottom-0 h-1 cursor-s-resize" },
  { dir: "West", className: "inset-y-2.5 left-0 w-1 cursor-w-resize" },
  { dir: "East", className: "inset-y-2.5 right-0 w-1 cursor-e-resize" },
  { dir: "NorthWest", className: "left-0 top-0 h-2.5 w-2.5 cursor-nw-resize" },
  { dir: "NorthEast", className: "right-0 top-0 h-2.5 w-2.5 cursor-ne-resize" },
  { dir: "SouthWest", className: "bottom-0 left-0 h-2.5 w-2.5 cursor-sw-resize" },
  { dir: "SouthEast", className: "bottom-0 right-0 h-2.5 w-2.5 cursor-se-resize" },
];

const appWindow = (() => {
  try {
    return getCurrentWindow();
  } catch {
    return null;
  }
})();

/**
 * Invisible edge/corner strips for resizing the frameless window on Linux/Wayland,
 * where `decorations: false` disables GTK CSD resize handles.
 */
export default function ResizeHandles() {
  const [maximized, setMaximized] = useState(false);

  useEffect(() => {
    if (!appWindow) return;
    const sync = () => appWindow.isMaximized().then(setMaximized, () => {});
    sync();
    const unlisten = appWindow.onResized(sync);
    return () => {
      unlisten.then((stop) => stop());
    };
  }, []);

  if (!appWindow || maximized) return null;

  return (
    <div aria-hidden="true" className="pointer-events-none fixed inset-0 z-50">
      {HANDLES.map(({ dir, className }) => (
        <div
          key={dir}
          className={`pointer-events-auto fixed ${className}`}
          onPointerDown={(event) => {
            if (event.button !== 0) return;
            appWindow.startResizeDragging(dir).catch(() => {});
          }}
        />
      ))}
    </div>
  );
}
