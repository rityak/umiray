// @vitest-environment happy-dom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { ConfirmHost } from "rootik";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setLang } from "../i18n";
import type * as qdApi from "./api";

const mocks = vi.hoisted(() => ({
  about: vi.fn<() => Promise<qdApi.About>>(),
  settings: vi.fn<() => Promise<qdApi.Settings>>(),
  saveSettings: vi.fn(),
  refresh: vi.fn<() => Promise<{ nodes: number }>>(),
  unlink: vi.fn<() => Promise<qdApi.State>>(),
}));

vi.mock("./api", async (actual) => {
  const real = await actual<typeof qdApi>();
  return {
    ...real,
    about: mocks.about,
    settings: mocks.settings,
    saveSettings: mocks.saveSettings,
    refresh: mocks.refresh,
    unlink: mocks.unlink,
  };
});

const { default: QdSourceRow } = await import("./QdSourceRow");

const liveState = (over: Partial<qdApi.State> = {}): qdApi.State => ({
  imported: true,
  connected: false,
  node: null,
  nodes: { total: 2, reachable: 2 },
  egress: false,
  adblock: true,
  allowExit: true,
  subscription: {
    lastRefresh: Date.now() - 60_000,
    intervalMinutes: 60,
    expiresAt: Date.now() + 86_400_000,
  },
  ...over,
});

describe("QdSourceRow", () => {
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

  async function mount(props: {
    state: qdApi.State | null;
    label?: string | null;
    elevated?: boolean;
    hidden?: boolean;
  }) {
    const onChanged = vi.fn();
    const onAdd = vi.fn();
    const onMessage = vi.fn();
    await act(async () => {
      root.render(
        <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
          <QdSourceRow
            state={props.state}
            label={props.label ?? null}
            elevated={props.elevated ?? true}
            hidden={props.hidden ?? false}
            onChanged={onChanged}
            onAdd={onAdd}
            onMessage={onMessage}
          />
        </ConfirmHost>,
      );
    });
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    return { onChanged, onAdd, onMessage };
  }

  it("does not promise automatic link replacement when no subscription is imported", async () => {
    mocks.settings.mockResolvedValue({
      refreshMinutes: 60,
      refreshPinned: false,
      fixedRate: 0,
      ratePinned: false,
    });
    await mount({ state: liveState({ imported: false }), label: null });
    expect(host.textContent).not.toContain("replaces the current one");
    expect(host.textContent).toContain("Remove the current one first");
  });

  it("shows full reset consequences in delete confirmation and masks name in private mode", async () => {
    const secret = "secret-provider.example";
    mocks.about.mockResolvedValue({
      tag: secret,
      version: "v0.4.5-alpha",
      up: 100,
      down: 200,
      expiresAt: Date.now() + 86_400_000,
    });
    mocks.settings.mockResolvedValue({
      refreshMinutes: 60,
      refreshPinned: false,
      fixedRate: 0,
      ratePinned: false,
    });
    mocks.unlink.mockResolvedValue(liveState({ imported: false }));

    await mount({ state: liveState(), label: secret, hidden: true });

    // Privacy check: raw subscription name must not leak into DOM, aria-label, or title.
    expect(host.innerHTML).not.toContain(secret);
    expect(host.textContent).not.toContain(secret);

    const deleteBtn = host.querySelector<HTMLButtonElement>('button[title="Delete"]');
    expect(deleteBtn).not.toBeNull();
    expect(deleteBtn?.disabled).toBe(false);

    await act(async () => {
      deleteBtn?.click();
    });

    // Confirmation dialog must stay masked AND state every reset consequence explicitly.
    expect(document.body.innerHTML).not.toContain(secret);
    expect(document.body.textContent).toContain(
      "This disconnects qd and deletes the subscription, its nodes, all qd settings, routing rules, service bundles and relays.",
    );

    const confirmBtn = [...document.querySelectorAll("button")].find(
      (btn) => btn.textContent?.trim() === "Delete",
    );
    expect(confirmBtn).toBeDefined();
    await act(async () => {
      confirmBtn?.click();
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(mocks.unlink).toHaveBeenCalledTimes(1);
  });

  it("omits Off (0) and allows repeated edits when refreshPinned is true", async () => {
    let currentSettings: qdApi.Settings = {
      refreshMinutes: 60,
      refreshPinned: true,
      fixedRate: 0,
      ratePinned: false,
    };
    mocks.about.mockResolvedValue({
      tag: "demo",
      version: "v0.4.5-alpha",
      up: 0,
      down: 0,
      expiresAt: 0,
    });
    mocks.settings.mockImplementation(async () => currentSettings);
    mocks.saveSettings.mockImplementation(async (patch: { refreshMinutes?: number }) => {
      currentSettings = {
        ...currentSettings,
        refreshMinutes: patch.refreshMinutes ?? currentSettings.refreshMinutes,
        refreshPinned: true,
      };
      return currentSettings;
    });

    await mount({ state: liveState(), label: "demo" });

    const detailsBtn = host.querySelector<HTMLButtonElement>('button[aria-label="Details"]');
    expect(detailsBtn).not.toBeNull();
    await act(async () => {
      detailsBtn?.click();
    });

    const select = [...host.querySelectorAll<HTMLSelectElement>("select")].find((el) =>
      (el.getAttribute("aria-label") ?? "").startsWith("Auto-refresh"),
    );
    expect(select).toBeDefined();
    expect(select?.disabled).toBe(false);

    const values = [...(select?.options ?? [])].map((opt) => opt.value);
    const labels = [...(select?.options ?? [])].map((opt) => opt.textContent?.trim());
    expect(values).not.toContain("0");
    expect(labels).not.toContain("Off");
    expect(labels).toContain("3 h");
    expect(labels).toContain("8 h");

    const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")?.set;
    await act(async () => {
      if (select) {
        setter?.call(select, "180");
        select.dispatchEvent(new Event("change", { bubbles: true }));
      }
      await Promise.resolve();
    });
    expect(mocks.saveSettings).toHaveBeenNthCalledWith(1, { refreshMinutes: 180 });

    // Still enabled after refreshPinned=true: user can change again.
    expect(select?.disabled).toBe(false);
    await act(async () => {
      if (select) {
        setter?.call(select, "480");
        select.dispatchEvent(new Event("change", { bubbles: true }));
      }
      await Promise.resolve();
    });
    expect(mocks.saveSettings).toHaveBeenNthCalledWith(2, { refreshMinutes: 480 });
  });

  it("enables API actions whenever state is live even if elevated is false", async () => {
    mocks.about.mockResolvedValue({
      tag: "linux-user",
      version: "v0.4.5-alpha",
      up: 0,
      down: 0,
      expiresAt: 0,
    });
    mocks.settings.mockResolvedValue({
      refreshMinutes: 60,
      refreshPinned: false,
      fixedRate: 0,
      ratePinned: false,
    });

    await mount({ state: liveState(), label: "linux-user", elevated: false });

    const refreshBtn = host.querySelector<HTMLButtonElement>('button[aria-label="Refresh"]');
    const deleteBtn = host.querySelector<HTMLButtonElement>('button[title="Delete"]');
    expect(refreshBtn?.disabled).toBe(false);
    expect(deleteBtn?.disabled).toBe(false);
    expect(host.textContent).not.toContain("qd needs administrator rights");

    // Without live state AND without elevation, API actions stay disabled and note appears.
    await mount({ state: null, label: "linux-user", elevated: false });
    const refreshBtnOff = host.querySelector<HTMLButtonElement>('button[aria-label="Refresh"]');
    const deleteBtnOff = host.querySelector<HTMLButtonElement>('button[title="Delete"]');
    expect(refreshBtnOff?.disabled).toBe(true);
    expect(deleteBtnOff?.disabled).toBe(true);
    expect(host.textContent).toContain("qd needs administrator rights");
  });
});
