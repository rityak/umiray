// @vitest-environment happy-dom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { ConfirmHost, RootikProvider } from "rootik";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import * as api from "../api";
import { setLang } from "../i18n";
import AdvancedView from "./AdvancedView";
import ExternalQdOffer from "./ExternalQdOffer";

const BASE_SETTINGS: api.Settings = {
  version: 1,
  theme: "midnight",
  scene: true,
  sceneBlur: 3,
  effects: true,
  autoConnect: false,
  launch: "smart",
  killSwitch: false,
  killSwitchAllowLan: true,
  killSwitchAllowQdNodes: true,
  killSwitchAllowServiceTraffic: false,
  killSwitchPersistentAck: false,
  adminOffer: false,
  private: false,
  setup: true,
  engine: "qd",
  routing: true,
  refresh: { onStart: true, everyMinutes: 360 },
  groupIcons: {},
  windowFloating: false,
  gpuMode: "auto",
};

const BASE_STATUS: api.Status = {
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
  vi.spyOn(api, "configRead").mockResolvedValue("rules:\n  - MATCH,AUTO\n");
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
});

afterEach(() => {
  act(() => root.unmount());
  host.remove();
  vi.restoreAllMocks();
});

test("AdvancedView opens routing YAML in code mode even when qd is active and never crashes on empty docs", async () => {
  const sections: api.ConfigSection[] = [
    {
      id: "rules",
      label: "Routing",
      presets: true,
      docs: [{ id: "rules/default", label: "Default", hint: "", core: true, applied: true }],
    },
    {
      id: "advanced",
      label: "Settings",
      presets: false,
      docs: [{ id: "client", label: "Client", hint: "", core: false, applied: false }],
    },
  ];

  await act(async () => {
    root.render(
      <RootikProvider>
        <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
          <AdvancedView
            initialTab="rules"
            initialView="code"
            engine="qd"
            qdLive
            qdActive
            onQdInstall={async () => true}
            sections={sections}
            drafts={{ "rules/default": { saved: "rules:\n", text: "rules:\n" } }}
            onDraft={() => {}}
            onDisk={() => {}}
            onSections={() => {}}
            onMessage={() => {}}
            client={{
              os: "linux",
              settings: BASE_SETTINGS,
              status: BASE_STATUS,
              busy: false,
              installing: false,
              updateInfo: null,
              checkingUpdate: false,
              updateProgress: null,
              onCheckUpdate: () => {},
              onClientUpdate: () => {},
              onUnsavedChange: () => {},
              onChange: () => {},
              onInstall: () => {},
              onBuild: () => {},
              onAutostart: () => {},
              onAlwaysAdmin: () => {},
              onKillSwitch: () => {},
              onKillSwitchOptions: () => {},
              onVerifyKillSwitch: () => {},
              onReset: () => {},
              onQd: () => {},
              onRouting: () => {},
              onSetup: () => {},
              onExport: () => {},
              onStatus: () => {},
              onLanguageChange: () => {},
            }}
            onSetup={() => {}}
            onClose={() => {}}
            previewPlatform="auto"
            onPlatform={() => {}}
          />
        </ConfirmHost>
      </RootikProvider>,
    );
  });

  expect(host.textContent).toContain("Routing");
  // Code view toggle should be active.
  const codeButton = [...host.querySelectorAll("button")].find(
    (b) => b.getAttribute("aria-pressed") === "true" && b.textContent?.includes("Code"),
  );
  expect(codeButton).toBeDefined();

  // Even if rules docs is empty, rendering must not crash.
  await act(async () => {
    root.render(
      <RootikProvider>
        <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
          <AdvancedView
            initialTab="rules"
            initialView="code"
            engine="qd"
            qdLive
            qdActive
            onQdInstall={async () => true}
            sections={[{ id: "rules", label: "Routing", presets: true, docs: [] }]}
            drafts={{}}
            onDraft={() => {}}
            onDisk={() => {}}
            onSections={() => {}}
            onMessage={() => {}}
            client={{
              os: "linux",
              settings: BASE_SETTINGS,
              status: BASE_STATUS,
              busy: false,
              installing: false,
              updateInfo: null,
              checkingUpdate: false,
              updateProgress: null,
              onCheckUpdate: () => {},
              onClientUpdate: () => {},
              onUnsavedChange: () => {},
              onChange: () => {},
              onInstall: () => {},
              onBuild: () => {},
              onAutostart: () => {},
              onAlwaysAdmin: () => {},
              onKillSwitch: () => {},
              onKillSwitchOptions: () => {},
              onVerifyKillSwitch: () => {},
              onReset: () => {},
              onQd: () => {},
              onRouting: () => {},
              onSetup: () => {},
              onExport: () => {},
              onStatus: () => {},
              onLanguageChange: () => {},
            }}
            onSetup={() => {}}
            onClose={() => {}}
            previewPlatform="auto"
            onPlatform={() => {}}
          />
        </ConfirmHost>
      </RootikProvider>,
    );
  });
  expect(host.textContent).toContain("Advanced mode");
});

test("ExternalQdOffer distinguishes systemd service vs standalone qd and wires close/dismiss", () => {
  const onCloseQd = vi.fn();
  const onDismiss = vi.fn();

  act(() => {
    root.render(
      <RootikProvider>
        <ExternalQdOffer external={{ service: true }} onCloseQd={onCloseQd} onDismiss={onDismiss} />
      </RootikProvider>,
    );
  });
  expect(host.textContent).toContain("System qd-client.service is running");
  const closeBtn = [...host.querySelectorAll("button")].find(
    (b) => b.textContent?.trim() === "Close qd",
  );
  expect(closeBtn).toBeUndefined();
  expect(host.textContent).toContain("restores it on full exit.");

  act(() => {
    root.render(
      <RootikProvider>
        <ExternalQdOffer
          external={{ service: false }}
          onCloseQd={onCloseQd}
          onDismiss={onDismiss}
        />
      </RootikProvider>,
    );
  });
  expect(host.textContent).toContain("Another qd client is running");
  const standalone = [...host.querySelectorAll("button")].find(
    (b) => b.textContent?.trim() === "Close qd",
  );
  act(() => standalone?.click());
  expect(onCloseQd).toHaveBeenCalledTimes(1);
  const dismissBtn = [...host.querySelectorAll("button")].find(
    (b) => b.textContent?.trim() === "Not now",
  );
  act(() => dismissBtn?.click());
  expect(onDismiss).toHaveBeenCalledTimes(1);
});
