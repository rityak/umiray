// @vitest-environment happy-dom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setLang } from "../i18n";
import type * as qdApi from "./api";

const mocks = vi.hoisted(() => ({
  settings: vi.fn<() => Promise<qdApi.Settings>>(),
  saveSettings: vi.fn(),
}));

vi.mock("./api", async (actual) => {
  const real = await actual<typeof qdApi>();
  return {
    ...real,
    settings: mocks.settings,
    saveSettings: mocks.saveSettings,
  };
});

const { default: QdSettings } = await import("./QdSettings");

describe("QdSettings", () => {
  let host: HTMLDivElement;
  let root: Root;

  beforeEach(() => {
    (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
    setLang("en");
    vi.clearAllMocks();
    host = document.createElement("div");
    document.body.append(host);
    root = createRoot(host);
  });

  afterEach(async () => {
    await act(async () => root.unmount());
    host.remove();
  });

  async function renderSettings(props: {
    live: boolean;
    active?: boolean;
    onInstall?: () => Promise<boolean>;
  }) {
    const onInstall = props.onInstall ?? vi.fn(async () => true);
    const onMessage = vi.fn();
    await act(async () => {
      root.render(
        <QdSettings
          live={props.live}
          active={props.active}
          start={<span>qd Settings</span>}
          onInstall={onInstall}
          onMessage={onMessage}
        />,
      );
    });
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    return { onInstall, onMessage };
  }

  it("renders fixedRate read-only without editable input or saveSettings call", async () => {
    mocks.settings.mockResolvedValue({
      refreshMinutes: 60,
      refreshPinned: false,
      fixedRate: 250,
      ratePinned: true,
    });

    await renderSettings({ live: true, active: false });

    expect(host.textContent).toContain("250 Mbit/s");
    expect(host.textContent).toContain("read-only");
    expect(host.querySelector("input")).toBeNull();
    expect(mocks.saveSettings).not.toHaveBeenCalled();
  });

  it("shows Automatic when fixedRate is 0 and dash when not live", async () => {
    mocks.settings.mockResolvedValue({
      refreshMinutes: 60,
      refreshPinned: false,
      fixedRate: 0,
      ratePinned: false,
    });

    await renderSettings({ live: true, active: false });
    expect(host.textContent).toContain("Automatic");

    await renderSettings({ live: false, active: false });
    const rateRow = host.querySelector('[data-setting="qd-rate-value"]');
    expect(rateRow?.textContent).toContain("—");
  });

  it("blocks Update while qd is active and explains why", async () => {
    mocks.settings.mockResolvedValue({
      refreshMinutes: 60,
      refreshPinned: false,
      fixedRate: 0,
      ratePinned: false,
    });
    const onInstall = vi.fn(async () => true);

    await renderSettings({ live: true, active: true, onInstall });

    const updateBtn = [...host.querySelectorAll("button")].find(
      (btn) => btn.textContent?.trim() === "Update",
    );
    expect(updateBtn).toBeDefined();
    expect(updateBtn?.disabled).toBe(true);
    expect(host.textContent).toContain("Disconnect qd first — a running core cannot be replaced.");

    await act(async () => {
      updateBtn?.click();
      await Promise.resolve();
    });
    expect(onInstall).not.toHaveBeenCalled();
  });

  it("does not promise latest or brief drop, and lets App own the single update result notice", async () => {
    mocks.settings.mockResolvedValue({
      refreshMinutes: 60,
      refreshPinned: false,
      fixedRate: 0,
      ratePinned: false,
    });

    // Case 1: App reports failure and returns false — must NOT emit false "qd updated".
    const failedInstall = vi.fn(async () => false);
    const first = await renderSettings({ live: false, active: false, onInstall: failedInstall });

    expect(host.textContent).not.toContain("latest");
    expect(host.textContent).not.toContain("drops for a moment");
    expect(host.textContent).toContain("verified qd release");

    const updateBtn = [...host.querySelectorAll("button")].find(
      (btn) => btn.textContent?.trim() === "Update",
    );
    expect(updateBtn?.disabled).toBe(false);

    await act(async () => {
      updateBtn?.click();
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(failedInstall).toHaveBeenCalledTimes(1);
    expect(first.onMessage).not.toHaveBeenCalled();

    // Case 2: App reports success and returns true — must NOT emit duplicate "qd updated".
    const okInstall = vi.fn(async () => true);
    const second = await renderSettings({ live: false, active: false, onInstall: okInstall });
    const updateBtn2 = [...host.querySelectorAll("button")].find(
      (btn) => btn.textContent?.trim() === "Update",
    );
    await act(async () => {
      updateBtn2?.click();
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(okInstall).toHaveBeenCalledTimes(1);
    expect(second.onMessage).not.toHaveBeenCalled();

    // Case 3: Unexpected rejection reports failure, never success.
    const rejectingInstall = vi.fn(async () => {
      throw new Error("checksum mismatch");
    });
    const third = await renderSettings({
      live: false,
      active: false,
      onInstall: rejectingInstall,
    });
    const updateBtn3 = [...host.querySelectorAll("button")].find(
      (btn) => btn.textContent?.trim() === "Update",
    );
    await act(async () => {
      updateBtn3?.click();
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(third.onMessage).toHaveBeenCalledWith(expect.objectContaining({ tone: "error" }));
  });
});
