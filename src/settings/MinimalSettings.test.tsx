// @vitest-environment happy-dom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { ConfirmHost, RootikProvider } from "rootik";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import * as api from "../api";
import ClientForm from "../config/ClientForm";
import { setFeatures } from "../features";
import { setLang } from "../i18n";
import LinkDialog from "../sources/LinkDialog";
import AppearanceProvider from "./AppearanceProvider";
import MinimalSettings from "./MinimalSettings";

const SETTINGS: api.Settings = {
  version: 1,
  theme: "midnight",
  scene: true,
  sceneBlur: 3,
  effects: true,
  autoConnect: false,
  launch: "smart",
  killSwitch: true,
  killSwitchAllowLan: true,
  killSwitchAllowQdNodes: true,
  killSwitchAllowServiceTraffic: false,
  killSwitchPersistentAck: true,
  adminOffer: true,
  private: false,
  setup: true,
  engine: "qd",
  routing: true,
  refresh: { onStart: true, everyMinutes: 360 },
  groupIcons: {},
  windowFloating: false,
  gpuMode: "auto",
};

const STATUS: api.Status = {
  active: "qd",
  running: false,
  mode: null,
  desiredMode: "tun",
  restartReason: null,
  trouble: null,
  port: null,
  corePresent: true,
  coreBuild: "miray",
  coreInUse: "miray",
  qdPresent: true,
  qdLabel: null,
  elevated: true,
  alwaysAdmin: false,
  systemProxy: false,
  foreignProxy: null,
  autostart: false,
  killSwitch: false,
  protection: {
    enabled: false,
    state: "disabled",
    engine: null,
    verified: false,
    rebootPersistent: false,
    needsPersistentAck: false,
    generation: 0,
    reason: null,
    allowLan: true,
    allowQdNodes: true,
    allowServiceTraffic: false,
  },
  nativeQdPaused: false,
  started: null,
};

let host: HTMLDivElement;
let root: Root;

beforeEach(() => {
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  setLang("en");
  setFeatures([
    "qd",
    "mirayCore",
    "alwaysAdmin",
    "systemProxy",
    "killSwitch",
    "icmpPing",
    "mtuProbe",
    "autostart",
    "selfUpdate",
  ]);
  vi.spyOn(api, "clientPingGet").mockResolvedValue("tcp");
  vi.spyOn(api, "clientGeoGet").mockResolvedValue(168);
  vi.spyOn(api, "clientHealthIntervalGet").mockResolvedValue(300);
  vi.spyOn(api, "clientHealthGet").mockResolvedValue("https://www.gstatic.com/generate_204");
  vi.spyOn(api, "udpGet").mockResolvedValue({ on: false, nodes: 0 });
  vi.spyOn(api, "systemDevice").mockResolvedValue("device-id");
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
});

afterEach(() => {
  act(() => root.unmount());
  host.remove();
  vi.restoreAllMocks();
});

test("MinimalSettings shows honest Kill Switch state for QD, blocks active QD update, and scopes Linux permissions (#12, #16, #19)", () => {
  const onAlwaysAdmin = vi.fn();

  act(() => {
    root.render(
      <RootikProvider>
        <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
          <AppearanceProvider>
            <MinimalSettings
              settings={SETTINGS}
              status={STATUS}
              environment={{ os: "linux", niri: false, windowPlacement: false, gpuFallback: false }}
              busy={false}
              onOpenUpdate={() => {}}
              onChange={() => {}}
              onAutostart={() => {}}
              onAlwaysAdmin={onAlwaysAdmin}
              onKillSwitch={() => {}}
              onKillSwitchOptions={() => {}}
              onVerifyKillSwitch={() => {}}
              onQd={() => {}}
              onQdUpdate={async () => true}
              onLanguageChange={() => {}}
              onSetup={() => {}}
              onOpenAdvanced={() => {}}
            />
          </AppearanceProvider>
        </ConfirmHost>
      </RootikProvider>,
    );
  });

  expect(host.textContent).toContain("Cores");
  expect(host.textContent).toContain("Protection");
  expect(host.textContent).not.toContain("QuickDive");
  expect(host.textContent).toContain(
    "Kill Switch blocks traffic during switches between cores, but cannot stay active while QD runs on Windows (WinDivert).",
  );
  expect(host.textContent).toContain("Disconnect qd before updating it.");
  expect(host.textContent).not.toContain("latest qd release");
  expect(host.textContent).not.toContain("drops for a moment");
  expect(host.textContent).toContain("Session permissions");
  expect(host.textContent).toContain("Per session");

  const updateButton = [...host.querySelectorAll("button")].find(
    (b) => b.textContent?.trim() === "Update",
  );
  expect(updateButton?.disabled).toBe(true);
});

test("MinimalSettings shows continuous Kill Switch support, LAN/QD/service options, and migration callout", () => {
  setFeatures(["qd", "mirayCore", "killSwitch", "qdKillSwitch", "killSwitchServiceTraffic"]);
  const onKillSwitchOptions = vi.fn();
  const onVerifyKillSwitch = vi.fn();

  act(() => {
    root.render(
      <RootikProvider>
        <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
          <AppearanceProvider>
            <MinimalSettings
              settings={SETTINGS}
              status={{
                ...STATUS,
                killSwitch: true,
                protection: {
                  ...STATUS.protection,
                  enabled: true,
                  state: "protected",
                  engine: "qd",
                  verified: true,
                  rebootPersistent: true,
                },
              }}
              environment={{ os: "linux", niri: false, windowPlacement: false, gpuFallback: false }}
              busy={false}
              onOpenUpdate={() => {}}
              onChange={() => {}}
              onAutostart={() => {}}
              onAlwaysAdmin={() => {}}
              onKillSwitch={() => {}}
              onKillSwitchOptions={onKillSwitchOptions}
              onVerifyKillSwitch={onVerifyKillSwitch}
              onQd={() => {}}
              onQdUpdate={async () => true}
              onLanguageChange={() => {}}
              onSetup={() => {}}
              onOpenAdvanced={() => {}}
            />
          </AppearanceProvider>
        </ConfirmHost>
      </RootikProvider>,
    );
  });

  expect(host.textContent).toContain("Protection active");
  expect(host.textContent).toContain("QD node access");
  expect(host.textContent).toContain("all TCP ports except 53");
  expect(host.textContent).not.toContain("WinDivert");

  const qdNodesToggle = host.querySelector<HTMLButtonElement>(
    'button[role="switch"][aria-label="QD node access"]',
  );
  act(() => qdNodesToggle?.click());
  expect(onKillSwitchOptions).toHaveBeenCalledWith(true, false, false);

  const serviceToggle = host.querySelector<HTMLButtonElement>(
    'button[role="switch"][aria-label="Allow umiray service connections"]',
  );
  expect(serviceToggle).not.toBeNull();
  expect(host.textContent).toContain("external IP address");
  act(() => serviceToggle?.click());
  expect(onKillSwitchOptions).toHaveBeenCalledWith(true, true, true);

  act(() => {
    root.render(
      <RootikProvider>
        <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
          <AppearanceProvider>
            <MinimalSettings
              settings={{ ...SETTINGS, killSwitchPersistentAck: false }}
              status={{
                ...STATUS,
                protection: {
                  ...STATUS.protection,
                  enabled: true,
                  state: "degraded",
                  needsPersistentAck: true,
                },
              }}
              environment={{ os: "linux", niri: false, windowPlacement: false, gpuFallback: false }}
              busy={false}
              onOpenUpdate={() => {}}
              onChange={() => {}}
              onAutostart={() => {}}
              onAlwaysAdmin={() => {}}
              onKillSwitch={() => {}}
              onKillSwitchOptions={onKillSwitchOptions}
              onVerifyKillSwitch={onVerifyKillSwitch}
              onQd={() => {}}
              onQdUpdate={async () => true}
              onLanguageChange={() => {}}
              onSetup={() => {}}
              onOpenAdvanced={() => {}}
            />
          </AppearanceProvider>
        </ConfirmHost>
      </RootikProvider>,
    );
  });
  expect(host.textContent).toContain("Confirm permanent Kill Switch");
});

test.each([true, false])(
  "packaged Linux can change its permanent rule, initially %s",
  (enabled) => {
    setFeatures(["alwaysAdmin", "permanentPolkit"]);
    const onAlwaysAdmin = vi.fn();

    act(() => {
      root.render(
        <RootikProvider>
          <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
            <AppearanceProvider>
              <MinimalSettings
                settings={{ ...SETTINGS, engine: "mihomo" }}
                status={{ ...STATUS, active: null, alwaysAdmin: enabled }}
                environment={{
                  os: "linux",
                  niri: false,
                  windowPlacement: false,
                  gpuFallback: false,
                }}
                busy={false}
                onOpenUpdate={() => {}}
                onChange={() => {}}
                onAutostart={() => {}}
                onAlwaysAdmin={onAlwaysAdmin}
                onKillSwitch={() => {}}
                onKillSwitchOptions={() => {}}
                onVerifyKillSwitch={() => {}}
                onQd={() => {}}
                onQdUpdate={async () => true}
                onLanguageChange={() => {}}
                onSetup={() => {}}
                onOpenAdvanced={() => {}}
              />
            </AppearanceProvider>
          </ConfirmHost>
        </RootikProvider>,
      );
    });

    const toggle = host.querySelector<HTMLButtonElement>(
      'button[role="switch"][aria-label="Skip password prompts"]',
    );
    expect(toggle).not.toBeNull();
    act(() => toggle?.click());
    expect(onAlwaysAdmin).toHaveBeenCalledWith(!enabled);
  },
);

test("Hyprland windowPlacement shows Floating window toggle in Window group", () => {
  setFeatures([]);
  const onChange = vi.fn();

  act(() => {
    root.render(
      <RootikProvider>
        <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
          <AppearanceProvider>
            <MinimalSettings
              settings={{ ...SETTINGS, windowFloating: false }}
              status={STATUS}
              environment={{ os: "linux", niri: false, windowPlacement: true, gpuFallback: false }}
              busy={false}
              onOpenUpdate={() => {}}
              onChange={onChange}
              onAutostart={() => {}}
              onAlwaysAdmin={() => {}}
              onKillSwitch={() => {}}
              onKillSwitchOptions={() => {}}
              onVerifyKillSwitch={() => {}}
              onQd={() => {}}
              onQdUpdate={async () => true}
              onLanguageChange={() => {}}
              onSetup={() => {}}
              onOpenAdvanced={() => {}}
            />
          </AppearanceProvider>
        </ConfirmHost>
      </RootikProvider>,
    );
  });

  const toggle = host.querySelector<HTMLButtonElement>(
    'button[role="switch"][aria-label="Floating window"]',
  );
  expect(toggle).not.toBeNull();
  act(() => toggle?.click());
  expect(onChange).toHaveBeenCalledWith({ windowFloating: true });
});

test("ClientForm reset hint and confirmation mention that the qd database is kept (#8)", async () => {
  await act(async () => {
    root.render(
      <RootikProvider>
        <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
          <ClientForm
            os="linux"
            settings={{ ...SETTINGS, engine: "mihomo" }}
            status={{ ...STATUS, active: null }}
            busy={false}
            installing={false}
            updateInfo={null}
            checkingUpdate={false}
            updateProgress={null}
            onCheckUpdate={() => {}}
            onClientUpdate={() => {}}
            onUnsavedChange={() => {}}
            onChange={() => {}}
            onInstall={() => {}}
            onBuild={() => {}}
            onAutostart={() => {}}
            onAlwaysAdmin={() => {}}
            onKillSwitch={() => {}}
            onKillSwitchOptions={() => {}}
            onVerifyKillSwitch={() => {}}
            onReset={() => {}}
            onQd={() => {}}
            onRouting={() => {}}
            onSetup={() => {}}
            onExport={() => {}}
            onStatus={() => {}}
            onLanguageChange={() => {}}
            onMessage={() => {}}
            onSaved={() => {}}
            start={null}
            hint="client"
          />
        </ConfirmHost>
      </RootikProvider>,
    );
  });

  expect(host.textContent).toContain("qd database are kept");
});

test("LinkDialog in qdOnly mode does not promise auto-replacement (#8)", () => {
  act(() => {
    root.render(
      <RootikProvider>
        <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
          <LinkDialog onSubmit={async () => {}} onClose={() => {}} qdOnly />
        </ConfirmHost>
      </RootikProvider>,
    );
  });

  const dialog = document.body.textContent ?? "";
  expect(dialog).toContain("Remove the current subscription first to replace it.");
  expect(dialog).not.toContain("replaces the current one");
});
