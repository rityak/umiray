import { AppWindow, MonitorCog, Network } from "lucide-react";
import type { Feature } from "../features";
import { tk } from "../i18n";

/// Shared between the Network hero strip and the setup wizard (D-162): one wording for
/// the same capture choice.
export const MODES = [
  {
    value: "local" as const,
    label: "Proxy",
    hint: tk("set the address in your app"),
    about: tk(
      "Only apps where you enter the umiray address go through the proxy. Everything else goes direct.",
    ),
    icon: <AppWindow />,
  },
  {
    value: "system" as const,
    label: "System",
    hint: tk("system proxy"),
    about: tk(
      "umiray becomes the system proxy. Browsers and most apps pick it up, but games and some programs don't.",
    ),
    icon: <MonitorCog />,
    feature: "systemProxy" as Feature,
  },
  {
    value: "tun" as const,
    label: "TUN",
    hint: tk("all device traffic"),
    about: tk(
      "All traffic on this computer goes through the proxy, games and UDP included. No setup in apps.",
    ),
    icon: <Network />,
  },
];
