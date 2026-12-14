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
  notifications: vi.fn<() => Promise<qdApi.Notifications>>(),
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
    notifications: mocks.notifications,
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
    mocks.notifications.mockResolvedValue({ items: [], unread: 0 });
    host = document.createElement("div");
    document.body.append(host);
    root = createRoot(host);
  });

  afterEach(async () => {
    await act(async () => root.unmount());
    host.remove();
  });

  async function mount(props: {
    status?: qdApi.Status | null;
    state?: qdApi.State | null;
    error?: string | null;
    label?: string | null;
    elevated?: boolean;
    hidden?: boolean;
  }) {
    const onChanged = vi.fn();
    const onRetry = vi.fn();
    const onAdd = vi.fn();
    const onMessage = vi.fn();
    const status: qdApi.Status | null =
      props.status !== undefined
        ? props.status
        : {
            present: true,
            elevated: props.elevated ?? true,
            running: props.state !== null,
            state: props.state ?? null,
            problem: null,
            conflict: false,
            pending: false,
            pendingConflict: null,
            hasRulesBackup: false,
          };
    await act(async () => {
      root.render(
        <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
          <QdSourceRow
            status={status}
            error={props.error ?? null}
            label={props.label ?? null}
            hidden={props.hidden ?? false}
            onChanged={onChanged}
            onRetry={onRetry}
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
    return { onChanged, onRetry, onAdd, onMessage };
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

    // Without live state AND without elevation, shows needs-rights state (no false "Add source").
    await mount({ state: null, label: "linux-user", elevated: false });
    expect(host.textContent).toContain("qd needs administrator rights");
    expect(host.textContent).not.toContain("Add source");
  });

  it("distinguishes loading, conflict, API error, and empty DB without inferring from label (P2 #6)", async () => {
    // 1. Cold start (status === null, error === null): loading, NOT "needs rights" or "Add source".
    await mount({ status: null, label: "SavedSub" });
    expect(host.textContent).toContain("Checking qd status…");
    expect(host.textContent).not.toContain("qd needs administrator rights");
    expect(host.textContent).not.toContain("Add source");

    // 2. External QD conflict: shows conflict text + Retry, NOT "Add source".
    const { onRetry } = await mount({
      status: {
        present: true,
        elevated: true,
        running: false,
        state: null,
        problem: "Another qd client is running",
        conflict: true,
        pending: false,
        pendingConflict: null,
        hasRulesBackup: false,
      },
      label: null,
    });
    expect(host.textContent).toContain("Another qd client is running");
    expect(host.textContent).not.toContain("Add source");
    const retryBtn = [...host.querySelectorAll("button")].find((b) =>
      b.textContent?.includes("Try again"),
    );
    await act(async () => retryBtn?.click());
    expect(onRetry).toHaveBeenCalledTimes(1);

    // 3. API error without label: shows error + Retry, NOT "Add source".
    await mount({ status: null, error: "IPC failed", label: null });
    expect(host.textContent).toContain("IPC failed");
    expect(host.textContent).not.toContain("Add source");
  });

  it("surfaces confirmed provider rejection vs tunnel error vs first unreachable, and drops late notifications from previous subscription (P2 #5)", async () => {
    const now = Date.now();
    mocks.about.mockResolvedValue({
      tag: "sub",
      version: "v0.4.5-alpha",
      createdAt: now - 5_000,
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
    mocks.notifications.mockResolvedValue({
      items: [
        {
          id: 1,
          severity: "error",
          text: "This subscription was disabled by the administrator. qd://secret-token@host:443?k=1234",
          ts: now,
          read: false,
        },
      ],
      unread: 1,
    });

    await mount({ state: liveState({ failed: false }), label: "sub" });
    expect(host.textContent).toContain("Rejected");
    expect(host.textContent).toContain("disabled by the administrator");
    expect(host.textContent).not.toContain("secret-token");

    // Tunnel failure alone (state.failed=true, no refusal) shows Tunnel error, NOT Rejected.
    await act(async () => root.unmount());
    root = createRoot(host);
    mocks.notifications.mockResolvedValue({ items: [], unread: 0 });
    await mount({ state: liveState({ failed: true, connected: false }), label: "sub" });
    expect(host.textContent).toContain("Tunnel error");
    expect(host.textContent).not.toContain("Rejected");

    // First unreachable check (lastRefresh=0 + warning) shows Unreachable + Check again, NOT Checking forever.
    await act(async () => root.unmount());
    root = createRoot(host);
    mocks.notifications.mockResolvedValue({
      items: [
        {
          id: 2,
          severity: "warning",
          text: "Couldn't reach any server to update the subscription. Nothing was changed.",
          ts: now,
          read: false,
        },
      ],
      unread: 1,
    });
    await mount({
      state: liveState({
        subscription: { lastRefresh: 0, intervalMinutes: 60, expiresAt: 0 },
      }),
      label: "sub",
    });
    expect(host.textContent).toContain("Unreachable");
    expect(host.textContent).toContain("Check again");
    expect(host.textContent).not.toContain("Verifying subscription…");

    // Late notification response from a previous subscription is ignored after about.createdAt changes.
    await act(async () => root.unmount());
    root = createRoot(host);
    let resolveLateNotes!: (val: qdApi.Notifications) => void;
    mocks.about.mockResolvedValueOnce({
      tag: "old-sub",
      version: "v0.4.5-alpha",
      createdAt: now - 100_000,
      up: 0,
      down: 0,
      expiresAt: 0,
    });
    mocks.notifications.mockImplementationOnce(
      () =>
        new Promise<qdApi.Notifications>((resolve) => {
          resolveLateNotes = resolve;
        }),
    );
    await mount({ state: liveState(), label: "old-sub" });
    // Subscription replaced underneath with a newer createdAt.
    mocks.about.mockResolvedValue({
      tag: "new-sub",
      version: "v0.4.5-alpha",
      createdAt: now + 1_000,
      up: 0,
      down: 0,
      expiresAt: 0,
    });
    mocks.notifications.mockResolvedValue({ items: [], unread: 0 });
    await mount({ state: liveState({ imported: false }), label: null });
    await mount({ state: liveState({ imported: true }), label: "new-sub" });
    await act(async () => {
      resolveLateNotes({
        items: [
          {
            id: 99,
            severity: "error",
            text: "This subscription has expired.",
            ts: now - 50_000,
            read: false,
          },
        ],
        unread: 1,
      });
      await Promise.resolve();
    });
    expect(host.textContent).not.toContain("Rejected");
  });

  it("masks both old and new subscription sentinel labels in pendingConflict when hidden=true and updates live on privacy toggle (P2 #6)", async () => {
    const conflictStatus: qdApi.Status = {
      present: true,
      elevated: true,
      running: true,
      state: liveState(),
      problem: null,
      conflict: false,
      pending: true,
      pendingConflict: {
        reason: "alreadySubscribed",
        existingLabel: "SENTINEL_OLD_ALPHA",
        pendingLabel: "SENTINEL_NEW_BETA",
        replaceable: true,
      },
      hasRulesBackup: false,
    };

    const renderWithHidden = async (hidden: boolean) => {
      await act(async () => {
        root.render(
          <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
            <QdSourceRow
              status={conflictStatus}
              label="SENTINEL_OLD_ALPHA"
              hidden={hidden}
              onChanged={vi.fn()}
              onResolvePending={vi.fn(async () => {})}
              onAdd={vi.fn()}
              onMessage={vi.fn()}
            />
          </ConfirmHost>,
        );
      });
      await act(async () => {
        await Promise.resolve();
      });
    };

    // Normal mode: user clearly sees which subscription is kept and which replaces it.
    await renderWithHidden(false);
    expect(host.textContent).toContain("SENTINEL_OLD_ALPHA");
    expect(host.textContent).toContain("SENTINEL_NEW_BETA");

    // Toggle privacy ON while conflict banner is open: neither sentinel appears anywhere in DOM/attrs.
    await renderWithHidden(true);
    expect(host.innerHTML).not.toContain("SENTINEL_OLD_ALPHA");
    expect(host.innerHTML).not.toContain("SENTINEL_NEW_BETA");

    // Opening Replace confirmation dialog while hidden=true also leaks neither sentinel.
    const replaceBtn = [...host.querySelectorAll("button")].find((b) =>
      b.textContent?.includes("Replace subscription"),
    );
    await act(async () => replaceBtn?.click());
    expect(document.body.innerHTML).not.toContain("SENTINEL_OLD_ALPHA");
    expect(document.body.innerHTML).not.toContain("SENTINEL_NEW_BETA");
  });
});
