import { ChevronRight } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { t, tk } from "./i18n";
import {
  type AndroidSystemSettingsSection,
  type AndroidSystemSettingsState,
  getAndroidSystemSettings,
  openAndroidSystemSettings,
} from "./v2Api";

const rows = [
  {
    section: "notifications",
    title: tk("Notifications"),
    on: tk("Allowed"),
    off: tk("Blocked"),
    restricted: true,
    instruction: tk("In Android settings, open Apps → Umiray → Notifications."),
  },
  {
    section: "battery",
    title: tk("Battery optimization"),
    on: tk("Umiray is exempt"),
    off: tk("Optimization is on. Android may stop Umiray in the background."),
    restricted: true,
    instruction: tk(
      "In Android settings, find battery optimization and check the setting for Umiray.",
    ),
  },
  {
    section: "vpn",
    title: tk("Always-on VPN"),
    on: tk("Umiray is selected"),
    off: tk("Umiray is not selected"),
    restricted: false,
    instruction: tk("In Android settings, find VPN and open the settings for Umiray."),
  },
  {
    section: "autostart",
    title: tk("Autostart"),
    on: tk("Allowed"),
    off: tk("Blocked"),
    restricted: true,
    instruction: tk(
      "In Android settings, open Apps → Umiray. Check if your phone has an autostart setting.",
    ),
  },
] as const;

// The Android shell currently uses Russian throughout.
function label(key: string) {
  return t(key, undefined, "ru");
}

export default function AndroidSystemSettings() {
  const [statuses, setStatuses] = useState<AndroidSystemSettingsState | null>(null);
  const [instruction, setInstruction] = useState<AndroidSystemSettingsSection | null>(null);
  const opening = useRef(false);

  useEffect(() => {
    let request = 0;
    async function readStatuses() {
      const current = ++request;
      const next = await getAndroidSystemSettings().catch(() => null);
      if (current === request) setStatuses(next);
    }
    function onReturn() {
      if (!document.hidden) void readStatuses();
    }
    void readStatuses();
    window.addEventListener("umiray:android-resume", onReturn);
    window.addEventListener("focus", onReturn);
    document.addEventListener("visibilitychange", onReturn);
    return () => {
      request++;
      window.removeEventListener("umiray:android-resume", onReturn);
      window.removeEventListener("focus", onReturn);
      document.removeEventListener("visibilitychange", onReturn);
    };
  }, []);

  async function openSection(section: AndroidSystemSettingsSection) {
    if (opening.current) return;
    opening.current = true;
    setInstruction(null);
    const result = await openAndroidSystemSettings(section).catch(() => "unavailable");
    opening.current = false;
    if (result !== "opened") setInstruction(section);
  }

  const help = rows.find((row) => row.section === instruction)?.instruction;

  return (
    <section aria-labelledby="umm-system-settings-heading">
      <h2 className="umm-group-label" id="umm-system-settings-heading">
        {label(tk("Android system settings"))}
      </h2>
      {rows.map((row) => {
        const value = statuses?.[row.section];
        const tone =
          value === true ? "allowed" : value === false && row.restricted ? "restricted" : "neutral";
        return (
          <button
            key={row.section}
            type="button"
            className="umm-setting-row umm-system-setting"
            onClick={() => void openSection(row.section)}
          >
            <span className={`umm-system-indicator is-${tone}`} aria-hidden="true" />
            <span className="umm-system-setting-text">
              <span className="umm-sr-name">{label(row.title)}</span>
              <span className="umm-sr-meta">
                {label(value == null ? tk("Check manually") : value ? row.on : row.off)}
              </span>
            </span>
            <ChevronRight className="umm-muted" size={16} aria-hidden="true" />
          </button>
        );
      })}
      <div role="status" className="umm-sr-meta umm-system-setting-instruction">
        {help ? label(help) : null}
      </div>
    </section>
  );
}
