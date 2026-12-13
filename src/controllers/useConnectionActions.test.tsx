// @vitest-environment happy-dom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { RootikProvider } from "rootik";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import * as api from "../api";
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
  elevated: true,
  alwaysAdmin: false,
  systemProxy: false,
  foreignProxy: null,
  autostart: false,
  killSwitch: false,
  started: null,
};

let host: HTMLDivElement;
let root: Root;

beforeEach(() => {
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  setLang("en");
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
});

afterEach(() => {
  act(() => root.unmount());
  host.remove();
  vi.restoreAllMocks();
});

test("power refuses to start another engine while one is active and does not call coreStart (#5)", async () => {
  const startSpy = vi.spyOn(api, "coreStart").mockResolvedValue(BASE_STATUS);
  const stopSpy = vi.spyOn(api, "coreStop").mockResolvedValue(BASE_STATUS);
  vi.spyOn(api, "coreStatus").mockResolvedValue(BASE_STATUS);
  const report = vi.fn<(msg: Message | null) => void>();
  const afterPower = vi.fn();

  let actions: ReturnType<typeof useConnectionActions> | null = null;
  function Probe() {
    actions = useConnectionActions({
      status: { ...BASE_STATUS, active: "mihomo", running: true },
      setStatus: () => {},
      setSettings: () => {},
      engine: "qd",
      setJob: () => {},
      report,
      afterPower,
    });
    return null;
  }

  act(() => {
    root.render(
      <RootikProvider>
        <Probe />
      </RootikProvider>,
    );
  });

  await act(async () => {
    await actions?.power();
  });

  expect(startSpy).not.toHaveBeenCalled();
  expect(stopSpy).not.toHaveBeenCalled();
  expect(report).toHaveBeenCalledWith(
    expect.objectContaining({
      tone: "error",
      text: "Disconnect miray before switching to qd.",
    }),
  );

  await act(async () => {
    await actions?.stop();
  });
  expect(stopSpy).toHaveBeenCalledTimes(1);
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
        <Probe />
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
