// @vitest-environment happy-dom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { ConfirmHost, RootikProvider } from "rootik";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import * as api from "../api";
import { setFeatures } from "../features";
import { setLang } from "../i18n";
import Banner, { type Message } from "../shell/Banner";
import { useConnectionActions } from "./useConnectionActions";

const BASE_STATUS: api.Status = {
  active: null,
  running: false,
  mode: null,
  desiredMode: "local",
  restartReason: null,
  trouble: null,
  port: null,
  corePresent: true,
  coreBuild: "miray",
  coreInUse: "miray",
  qdPresent: true,
  qdLabel: null,
  qdPending: false,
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
  setFeatures(["qd", "mirayCore", "killSwitch", "qdKillSwitch"]);
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
});

afterEach(() => {
  act(() => root.unmount());
  host.remove();
  vi.restoreAllMocks();
});

test("power asks confirmation and switches engines via coreSwitch while another core is active", async () => {
  const startSpy = vi.spyOn(api, "coreStart").mockResolvedValue(BASE_STATUS);
  const stopSpy = vi.spyOn(api, "coreStop").mockResolvedValue(BASE_STATUS);
  const switchSpy = vi.spyOn(api, "coreSwitch").mockResolvedValue({ ...BASE_STATUS, active: "qd" });
  vi.spyOn(api, "coreStatus").mockResolvedValue({ ...BASE_STATUS, active: "qd" });
  vi.spyOn(api, "settingsGet").mockResolvedValue({
    version: 1,
    engine: "qd",
    refresh: { onStart: true, everyMinutes: 60 },
    theme: "midnight",
    scene: true,
    sceneBlur: 3,
    effects: true,
    private: false,
    killSwitch: true,
    killSwitchAllowLan: true,
    killSwitchAllowQdNodes: true,
    killSwitchAllowServiceTraffic: false,
    killSwitchPersistentAck: true,
    autoConnect: false,
    launch: "smart",
    adminOffer: true,
    setup: true,
    routing: true,
    groupIcons: {},
    windowFloating: false,
    gpuMode: "auto",
  });
  const report = vi.fn<(msg: Message | null) => void>();
  const afterPower = vi.fn();

  let actions: ReturnType<typeof useConnectionActions> | null = null;
  function Probe() {
    actions = useConnectionActions({
      status: { ...BASE_STATUS, active: "mihomo", running: true },
      setStatus: () => {},
      setSettings: () => {},
      engine: "qd",
      killSwitch: true,
      setJob: () => {},
      report,
      afterPower,
    });
    return null;
  }

  act(() => {
    root.render(
      <RootikProvider>
        <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
          <Probe />
        </ConfirmHost>
      </RootikProvider>,
    );
  });

  let pendingPower: Promise<void> | undefined;
  act(() => {
    pendingPower = actions?.power();
  });

  expect(document.body.textContent).toContain("Switch to QD?");
  expect(document.body.textContent).toContain("so your real IP does not leak");

  const cancelBtn = [...document.body.querySelectorAll("button")].find(
    (b) => b.textContent?.trim() === "Cancel",
  );
  await act(async () => {
    cancelBtn?.click();
    await pendingPower;
  });

  expect(switchSpy).not.toHaveBeenCalled();
  expect(startSpy).not.toHaveBeenCalled();
  expect(stopSpy).not.toHaveBeenCalled();

  act(() => {
    pendingPower = actions?.power();
  });
  const switchBtn = [...document.body.querySelectorAll("button")].find(
    (b) => b.textContent?.trim() === "Switch",
  );
  await act(async () => {
    switchBtn?.click();
    await pendingPower;
  });

  expect(switchSpy).toHaveBeenCalledWith("qd");
  expect(startSpy).not.toHaveBeenCalled();
  expect(afterPower).toHaveBeenCalled();

  await act(async () => {
    await actions?.stop();
  });
  expect(stopSpy).toHaveBeenCalledTimes(1);
});

test("switchEngine prepares clicked exit before switching back from qd to mihomo", async () => {
  setFeatures(["qd", "mirayCore", "killSwitch"]);
  const switchSpy = vi
    .spyOn(api, "coreSwitch")
    .mockResolvedValue({ ...BASE_STATUS, active: "mihomo", running: true });
  vi.spyOn(api, "coreStatus").mockResolvedValue({
    ...BASE_STATUS,
    active: "mihomo",
    running: true,
  });
  const beforeSwitch = vi.fn(async () => true);

  let actions: ReturnType<typeof useConnectionActions> | null = null;
  function Probe() {
    actions = useConnectionActions({
      status: { ...BASE_STATUS, active: "qd" },
      setStatus: () => {},
      setSettings: () => {},
      engine: "mihomo",
      killSwitch: true,
      setJob: () => {},
      report: () => {},
      afterPower: () => {},
    });
    return null;
  }

  act(() => {
    root.render(
      <RootikProvider>
        <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
          <Probe />
        </ConfirmHost>
      </RootikProvider>,
    );
  });

  let pendingSwitch: Promise<boolean> | undefined;
  act(() => {
    pendingSwitch = actions?.switchEngine("mihomo", beforeSwitch);
  });

  expect(document.body.textContent).toContain("Switch to miray?");
  const switchBtn = [...document.body.querySelectorAll("button")].find(
    (b) => b.textContent?.trim() === "Switch",
  );
  let switched = false;
  await act(async () => {
    switchBtn?.click();
    switched = (await pendingSwitch) ?? false;
  });

  expect(switched).toBe(true);
  expect(beforeSwitch).toHaveBeenCalledTimes(1);
  expect(switchSpy).toHaveBeenCalledWith("mihomo");
});

test("mihomo power actions do not trigger QD reload (#3)", async () => {
  vi.spyOn(api, "coreStart").mockResolvedValue({ ...BASE_STATUS, active: "mihomo", running: true });
  vi.spyOn(api, "coreStatus").mockResolvedValue({
    ...BASE_STATUS,
    active: "mihomo",
    running: true,
  });
  const afterPower = vi.fn();

  let actions: ReturnType<typeof useConnectionActions> | null = null;
  function Probe() {
    actions = useConnectionActions({
      status: BASE_STATUS,
      setStatus: () => {},
      setSettings: () => {},
      engine: "mihomo",
      setJob: () => {},
      report: () => {},
      afterPower,
    });
    return null;
  }

  act(() => {
    root.render(
      <RootikProvider>
        <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
          <Probe />
        </ConfirmHost>
      </RootikProvider>,
    );
  });

  await act(async () => {
    await actions?.power();
  });
  expect(afterPower).not.toHaveBeenCalled();
});

test("Banner hides Restart as admin action on Linux (#19)", () => {
  const message: Message = {
    tone: "error",
    text: "Needs rights",
    details: [],
    kind: "needsElevation",
  };
  act(() => {
    root.render(
      <RootikProvider>
        <Banner
          os="linux"
          message={message}
          onInstall={() => {}}
          onElevate={() => {}}
          onRestart={() => {}}
        />
      </RootikProvider>,
    );
  });
  expect(host.textContent).toContain("Needs rights");
  expect(host.textContent).not.toContain("Restart as admin");
});

test("connectEngine starts qd when stopped and uses confirmed coreSwitch when mihomo is running (P2 #8)", async () => {
  const settingsUpdateSpy = vi.spyOn(api, "settingsUpdate").mockResolvedValue({
    version: 1,
    engine: "qd",
    refresh: { onStart: true, everyMinutes: 60 },
    theme: "midnight",
    scene: true,
    sceneBlur: 3,
    effects: true,
    private: false,
    killSwitch: false,
    killSwitchAllowLan: true,
    killSwitchAllowQdNodes: true,
    killSwitchAllowServiceTraffic: false,
    killSwitchPersistentAck: false,
    autoConnect: false,
    launch: "smart",
    adminOffer: true,
    setup: true,
    routing: true,
    groupIcons: {},
    windowFloating: false,
    gpuMode: "auto",
  });
  const startSpy = vi.spyOn(api, "coreStart").mockResolvedValue({ ...BASE_STATUS, active: "qd" });
  const switchSpy = vi.spyOn(api, "coreSwitch").mockResolvedValue({ ...BASE_STATUS, active: "qd" });
  vi.spyOn(api, "coreStatus").mockResolvedValue({ ...BASE_STATUS, active: "qd" });
  vi.spyOn(api, "settingsGet").mockResolvedValue({
    version: 1,
    engine: "qd",
    refresh: { onStart: true, everyMinutes: 60 },
    theme: "midnight",
    scene: true,
    sceneBlur: 3,
    effects: true,
    private: false,
    killSwitch: false,
    killSwitchAllowLan: true,
    killSwitchAllowQdNodes: true,
    killSwitchAllowServiceTraffic: false,
    killSwitchPersistentAck: false,
    autoConnect: false,
    launch: "smart",
    adminOffer: true,
    setup: true,
    routing: true,
    groupIcons: {},
    windowFloating: false,
    gpuMode: "auto",
  });

  // 1. Both stopped -> updates engine to qd and calls coreStart (no coreSwitch).
  let actions: ReturnType<typeof useConnectionActions> | null = null;
  function Probe({ active }: { active: api.Engine | null }) {
    actions = useConnectionActions({
      status: { ...BASE_STATUS, active, running: active === "mihomo" },
      setStatus: () => {},
      setSettings: () => {},
      engine: "mihomo",
      killSwitch: false,
      setJob: () => {},
      report: () => {},
      afterPower: () => {},
    });
    return null;
  }

  act(() => {
    root.render(
      <RootikProvider>
        <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
          <Probe active={null} />
        </ConfirmHost>
      </RootikProvider>,
    );
  });

  let ok = false;
  await act(async () => {
    ok = (await actions?.connectEngine("qd")) ?? false;
  });
  expect(ok).toBe(true);
  expect(settingsUpdateSpy).toHaveBeenCalledWith({ engine: "qd" });
  expect(startSpy).toHaveBeenCalledTimes(1);
  expect(switchSpy).not.toHaveBeenCalled();

  // 2. Mihomo running -> asks confirmation, cancel preserves mihomo, confirm calls coreSwitch("qd").
  act(() => {
    root.render(
      <RootikProvider>
        <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
          <Probe active="mihomo" />
        </ConfirmHost>
      </RootikProvider>,
    );
  });
  let pending: Promise<boolean> | undefined;
  act(() => {
    pending = actions?.connectEngine("qd");
  });
  expect(document.body.textContent).toContain("Switch to QD?");
  const cancelBtn = [...document.body.querySelectorAll("button")].find(
    (b) => b.textContent?.trim() === "Cancel",
  );
  await act(async () => {
    cancelBtn?.click();
    ok = (await pending) ?? true;
  });
  expect(ok).toBe(false);
  expect(switchSpy).not.toHaveBeenCalled();
});

test("switching mode away from TUN with Kill Switch on requires confirmation and never silently disables", async () => {
  const disableSpy = vi.spyOn(api, "systemKillSwitchSet").mockResolvedValue(BASE_STATUS);
  const modeSpy = vi
    .spyOn(api, "modeSet")
    .mockResolvedValue({ ...BASE_STATUS, desiredMode: "local" });
  vi.spyOn(api, "settingsGet").mockResolvedValue({
    version: 1,
    engine: "mihomo",
    refresh: { onStart: true, everyMinutes: 60 },
    theme: "midnight",
    scene: true,
    sceneBlur: 3,
    effects: true,
    private: false,
    killSwitch: false,
    killSwitchAllowLan: true,
    killSwitchAllowQdNodes: true,
    killSwitchAllowServiceTraffic: false,
    killSwitchPersistentAck: true,
    autoConnect: false,
    launch: "smart",
    adminOffer: true,
    setup: true,
    routing: true,
    groupIcons: {},
    windowFloating: false,
    gpuMode: "auto",
  });

  let actions: ReturnType<typeof useConnectionActions> | null = null;
  function Probe() {
    actions = useConnectionActions({
      status: { ...BASE_STATUS, desiredMode: "tun" },
      setStatus: () => {},
      setSettings: () => {},
      engine: "mihomo",
      killSwitch: true,
      setJob: () => {},
      report: () => {},
      afterPower: () => {},
    });
    return null;
  }

  act(() => {
    root.render(
      <RootikProvider>
        <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
          <Probe />
        </ConfirmHost>
      </RootikProvider>,
    );
  });

  let pending: Promise<unknown> | undefined;
  act(() => {
    pending = actions?.choose("local");
  });
  expect(document.body.textContent).toContain("Kill Switch requires TUN mode");
  const stayBtn = [...document.body.querySelectorAll("button")].find(
    (b) => b.textContent?.trim() === "Stay in TUN",
  );
  await act(async () => {
    stayBtn?.click();
    await pending;
  });
  expect(disableSpy).not.toHaveBeenCalled();
  expect(modeSpy).not.toHaveBeenCalled();

  act(() => {
    pending = actions?.choose("local");
  });
  const confirmBtn = [...document.body.querySelectorAll("button")].find(
    (b) => b.textContent?.trim() === "Disable Kill Switch and switch",
  );
  await act(async () => {
    confirmBtn?.click();
    await pending;
  });
  expect(disableSpy).toHaveBeenCalledWith(false);
  expect(modeSpy).toHaveBeenCalledWith("local");
});

test("power asks confirmation before connecting QD without qdKillSwitch when Kill Switch is on", async () => {
  setFeatures(["qd", "mirayCore", "killSwitch"]);
  const disableSpy = vi.spyOn(api, "systemKillSwitchSet").mockResolvedValue(BASE_STATUS);
  const startSpy = vi.spyOn(api, "coreStart").mockResolvedValue({ ...BASE_STATUS, active: "qd" });
  vi.spyOn(api, "coreStatus").mockResolvedValue({ ...BASE_STATUS, active: "qd" });
  vi.spyOn(api, "settingsGet").mockResolvedValue({
    version: 1,
    engine: "qd",
    refresh: { onStart: true, everyMinutes: 60 },
    theme: "midnight",
    scene: true,
    sceneBlur: 3,
    effects: true,
    private: false,
    killSwitch: false,
    killSwitchAllowLan: true,
    killSwitchAllowQdNodes: true,
    killSwitchAllowServiceTraffic: false,
    killSwitchPersistentAck: true,
    autoConnect: false,
    launch: "smart",
    adminOffer: true,
    setup: true,
    routing: true,
    groupIcons: {},
    windowFloating: false,
    gpuMode: "auto",
  });

  let actions: ReturnType<typeof useConnectionActions> | null = null;
  function Probe() {
    actions = useConnectionActions({
      status: BASE_STATUS,
      setStatus: () => {},
      setSettings: () => {},
      engine: "qd",
      killSwitch: true,
      setJob: () => {},
      report: () => {},
      afterPower: () => {},
    });
    return null;
  }

  act(() => {
    root.render(
      <RootikProvider>
        <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
          <Probe />
        </ConfirmHost>
      </RootikProvider>,
    );
  });

  let pending: Promise<void> | undefined;
  act(() => {
    pending = actions?.power();
  });
  expect(document.body.textContent).toContain("Kill Switch requires supported core");
  const cancelBtn = [...document.body.querySelectorAll("button")].find(
    (b) => b.textContent?.trim() === "Cancel",
  );
  await act(async () => {
    cancelBtn?.click();
    await pending;
  });
  expect(disableSpy).not.toHaveBeenCalled();
  expect(startSpy).not.toHaveBeenCalled();

  act(() => {
    pending = actions?.power();
  });
  const confirmBtn = [...document.body.querySelectorAll("button")].find(
    (b) => b.textContent?.trim() === "Disable Kill Switch and connect",
  );
  await act(async () => {
    confirmBtn?.click();
    await pending;
  });
  expect(disableSpy).toHaveBeenCalledWith(false);
  expect(startSpy).toHaveBeenCalledTimes(1);
});
