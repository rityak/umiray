// @vitest-environment happy-dom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { RootikProvider } from "rootik";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import type * as api from "../api";
import { setLang } from "../i18n";
import TitleBar from "./TitleBar";

const BASE_PROTECTION: api.ProtectionStatus = {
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
});

test("TitleBar hides Kill Switch indicator when disabled and shows Popover actions when blocked", () => {
  const onConnect = vi.fn();
  const onDisableKillSwitch = vi.fn();

  act(() => {
    root.render(
      <RootikProvider>
        <TitleBar
          platform="none"
          headline={{ tone: "off", label: "Disconnected", detail: null }}
          showStatus={false}
          protection={BASE_PROTECTION}
          active={null}
          onAdd={() => {}}
          adds={[]}
          showAdvanced={false}
          advanced={false}
          onAdvanced={() => {}}
        />
      </RootikProvider>,
    );
  });
  expect(host.textContent).not.toContain("Kill Switch");

  act(() => {
    root.render(
      <RootikProvider>
        <TitleBar
          platform="none"
          headline={{ tone: "off", label: "Disconnected", detail: null }}
          showStatus={false}
          protection={{ ...BASE_PROTECTION, enabled: true, state: "blocked", verified: true }}
          active={null}
          onConnect={onConnect}
          onDisableKillSwitch={onDisableKillSwitch}
          onAdd={() => {}}
          adds={[]}
          showAdvanced={false}
          advanced={false}
          onAdvanced={() => {}}
        />
      </RootikProvider>,
    );
  });

  expect(host.textContent).toContain("Kill Switch is blocking internet");
  const trigger = host.querySelector<HTMLButtonElement>(
    'button[aria-label="Kill Switch is blocking internet"]',
  );
  expect(trigger).not.toBeNull();
  act(() => trigger?.click());

  const connectBtn = [...document.body.querySelectorAll("button")].find(
    (b) => b.textContent?.trim() === "Connect",
  );
  expect(connectBtn).toBeDefined();
  act(() => connectBtn?.click());
  expect(onConnect).toHaveBeenCalledTimes(1);

  act(() => trigger?.click());
  const disableBtn = [...document.body.querySelectorAll("button")].find(
    (b) => b.textContent?.trim() === "Turn off Kill Switch",
  );
  expect(disableBtn).toBeDefined();
  act(() => disableBtn?.click());
  expect(onDisableKillSwitch).toHaveBeenCalledTimes(1);
});

test("TitleBar renders compact icon-only shield when protected and warning when degraded", () => {
  const onVerify = vi.fn();
  act(() => {
    root.render(
      <RootikProvider>
        <TitleBar
          platform="none"
          headline={{ tone: "on", label: "Connected", detail: null }}
          showStatus
          protection={{
            ...BASE_PROTECTION,
            enabled: true,
            state: "protected",
            engine: "qd",
            verified: true,
          }}
          active="qd"
          onAdd={() => {}}
          adds={[]}
          showAdvanced={false}
          advanced={false}
          onAdvanced={() => {}}
        />
      </RootikProvider>,
    );
  });
  expect(host.querySelector('button[aria-label="Kill Switch active"]')).not.toBeNull();
  expect(host.textContent).not.toContain("Kill Switch active");

  act(() => {
    root.render(
      <RootikProvider>
        <TitleBar
          platform="none"
          headline={{ tone: "on", label: "Connected", detail: null }}
          showStatus
          protection={{
            ...BASE_PROTECTION,
            enabled: true,
            state: "degraded",
            verified: false,
            reason: "nft missing",
          }}
          active="qd"
          onVerifyKillSwitch={onVerify}
          onAdd={() => {}}
          adds={[]}
          showAdvanced={false}
          advanced={false}
          onAdvanced={() => {}}
        />
      </RootikProvider>,
    );
  });
  const degraded = host.querySelector<HTMLButtonElement>(
    'button[aria-label="Protection unverified"]',
  );
  expect(degraded).not.toBeNull();
  act(() => degraded?.click());
  expect(document.body.textContent).toContain("nft missing");
  const verifyBtn = [...document.body.querySelectorAll("button")].find(
    (b) => b.textContent?.trim() === "Verify again",
  );
  act(() => verifyBtn?.click());
  expect(onVerify).toHaveBeenCalledTimes(1);
});
