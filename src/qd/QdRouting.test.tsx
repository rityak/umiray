// @vitest-environment happy-dom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { ConfirmHost } from "rootik";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setLang } from "../i18n";
import type * as qdApi from "./api";

const mocks = vi.hoisted(() => ({
  routing: vi.fn<() => Promise<qdApi.Routing>>(),
  saveRouting:
    vi.fn<(defaultRole: qdApi.SavedDefaultRole, rules: qdApi.Rule[]) => Promise<qdApi.Routing>>(),
  saveBundles:
    vi.fn<(bundles: { id: string; role: qdApi.BundleRole }[]) => Promise<qdApi.Routing>>(),
  saveDomains:
    vi.fn<(domains: { domain: string; role: qdApi.SavedRole }[]) => Promise<qdApi.Routing>>(),
  processes: vi.fn<() => Promise<qdApi.Process[]>>(),
  exportRules: vi.fn<() => Promise<string | null>>(),
  importRules: vi.fn<() => Promise<qdApi.RulesImportOutcome | null>>(),
  restoreRules: vi.fn<() => Promise<{ rules?: number }>>(),
  dismissRulesBackup: vi.fn<() => Promise<null>>(),
}));

vi.mock("./api", async (actual) => {
  const real = await actual<typeof qdApi>();
  return {
    ...real,
    routing: mocks.routing,
    saveRouting: mocks.saveRouting,
    saveBundles: mocks.saveBundles,
    saveDomains: mocks.saveDomains,
    processes: mocks.processes,
    exportRules: mocks.exportRules,
    importRules: mocks.importRules,
    restoreRules: mocks.restoreRules,
    dismissRulesBackup: mocks.dismissRulesBackup,
  };
});

const { default: QdRouting } = await import("./QdRouting");

const fixture = (over: Partial<qdApi.Routing> = {}): qdApi.Routing => ({
  defaultRole: "direct",
  allowExit: true,
  byDomain: true,
  rules: [
    { id: 1, process: "chrome.exe", role: "default" },
    { id: 2, process: "Telegram.exe", role: "egress" },
    { id: 3, process: "custom.exe", role: "futureRole" },
  ],
  bundles: [
    { id: "ai", name: "AI", role: "tunnel", services: [{ id: "openai", name: "OpenAI" }] },
    { id: "games", name: "Games", role: "direct", services: [{ id: "steam", name: "Steam" }] },
  ],
  domains: [
    { id: 1, domain: "secret.internal.example", role: "default" },
    { id: 2, domain: "corp.example", role: "direct" },
  ],
  ...over,
});

function findSelect(host: HTMLElement, contextLabel: string): HTMLSelectElement {
  const select = [...host.querySelectorAll<HTMLSelectElement>("select")].find((el) => {
    const label = el.getAttribute("aria-label") ?? "";
    return label === contextLabel || label.startsWith(`${contextLabel}:`);
  });
  expect(select, `select for ${contextLabel}`).toBeDefined();
  return select as HTMLSelectElement;
}

function chooseOption(select: HTMLSelectElement, value: string) {
  const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")?.set;
  setter?.call(select, value);
  select.dispatchEvent(new Event("change", { bubbles: true }));
}

describe("QdRouting", () => {
  let host: HTMLDivElement;
  let root: Root;

  beforeEach(() => {
    (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
    setLang("en");
    vi.resetAllMocks();
    host = document.createElement("div");
    document.body.append(host);
    root = createRoot(host);
  });

  afterEach(async () => {
    await act(async () => root.unmount());
    host.remove();
  });

  async function mount(props: { live?: boolean; hidden?: boolean; hasRulesBackup?: boolean } = {}) {
    const onMessage = vi.fn();
    await act(async () => {
      root.render(
        <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
          <QdRouting
            live={props.live ?? true}
            hidden={props.hidden}
            hasRulesBackup={props.hasRulesBackup}
            onMessage={onMessage}
          />
        </ConfirmHost>,
      );
    });
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    return { onMessage };
  }

  it("lets a path override a name rule and disables only an identical path", async () => {
    const state = fixture({
      defaultRole: "tunnel",
      rules: [
        { id: 1, process: "tool", role: "tunnel" },
        { id: 2, process: "tool", path: "/a/tool", role: "direct" },
      ],
    });
    mocks.routing.mockResolvedValue(state);
    mocks.processes.mockResolvedValue([
      { name: "tool", path: "/a/tool", connections: 3 },
      { name: "tool", path: "/b/tool", connections: 2 },
      { name: "tool", path: "/b/tool", connections: 2 },
    ]);
    mocks.saveRouting.mockImplementation(async (defaultRole, rules) => ({
      ...state,
      defaultRole,
      rules,
    }));
    await mount();
    const open = [...host.querySelectorAll("button")].find((b) => b.textContent?.trim() === "Rule");
    expect(open).toBeDefined();
    await act(async () => open?.click());
    const rows = [...document.querySelectorAll<HTMLElement>("dialog button")].filter((b) =>
      b.textContent?.includes("/"),
    );
    expect(rows.map((r) => r.textContent)).toEqual([
      expect.stringContaining("/b/tool"),
      expect.stringContaining("/a/tool"),
    ]);
    expect(rows[0].textContent).toContain("×2");
    await act(async () => rows[1].click());
    expect(mocks.saveRouting).not.toHaveBeenCalled();
    await act(async () => rows[0].click());
    expect(mocks.saveRouting).toHaveBeenCalledWith("tunnel", [
      ...state.rules,
      { id: 0, process: "tool", path: "/b/tool", role: "default" },
    ]);
  });

  it("displays default and unknown rule roles faithfully and preserves them when editing a neighbor", async () => {
    const state = fixture();
    mocks.routing.mockResolvedValue(state);
    mocks.saveRouting.mockImplementation(async (defaultRole, rules) => ({
      ...state,
      defaultRole,
      rules,
    }));

    await mount();

    const chromeSelect = findSelect(host, "chrome.exe");
    expect(chromeSelect.value).toBe("default");
    expect(chromeSelect.selectedOptions[0]?.textContent).toBe("Default");

    const customSelect = findSelect(host, "custom.exe");
    expect(customSelect.value).toBe("futureRole");
    expect(customSelect.selectedOptions[0]?.textContent).toBe("futureRole");

    // Change Telegram.exe -> "tunnel".
    const telegramSelect = findSelect(host, "Telegram.exe");
    await act(async () => {
      chooseOption(telegramSelect, "tunnel");
      await Promise.resolve();
    });

    expect(mocks.saveRouting).toHaveBeenCalledTimes(1);
    const [defaultRole, rules] = mocks.saveRouting.mock.calls[0];
    expect(defaultRole).toBe("direct");
    expect(rules.map((r) => [r.process, r.role])).toEqual([
      ["chrome.exe", "default"],
      ["Telegram.exe", "tunnel"],
      ["custom.exe", "futureRole"],
    ]);
  });

  it("sends the full bundle snapshot so Games survives changing and resetting AI", async () => {
    let state = fixture();
    mocks.routing.mockImplementation(async () => state);
    mocks.saveBundles.mockImplementation(async (bundles) => {
      const byId = new Map(bundles.map((b) => [b.id, b.role]));
      state = {
        ...state,
        bundles: state.bundles.map((b) => ({ ...b, role: byId.get(b.id) ?? "default" })),
      };
      return state;
    });

    await mount();

    // Change AI -> +Egress
    const aiSelect = findSelect(host, "AI");
    await act(async () => {
      chooseOption(aiSelect, "egress");
      await Promise.resolve();
    });

    expect(mocks.saveBundles).toHaveBeenNthCalledWith(1, [
      { id: "ai", role: "egress" },
      { id: "games", role: "direct" },
    ]);

    // Reset AI -> Default
    await act(async () => {
      chooseOption(aiSelect, "default");
      await Promise.resolve();
    });

    expect(mocks.saveBundles).toHaveBeenNthCalledWith(2, [
      { id: "ai", role: "default" },
      { id: "games", role: "direct" },
    ]);
  });

  it("adds, edits, and deletes domain rules and masks domains in private mode", async () => {
    let state = fixture();
    state.rules[0] = {
      id: 1,
      process: "chrome.exe",
      path: "/home/personal/chrome",
      role: "default",
    };
    mocks.routing.mockImplementation(async () => state);
    mocks.saveDomains.mockImplementation(async (domains) => {
      state = {
        ...state,
        domains: domains.map((d, idx) => ({ id: idx + 1, ...d })),
      };
      return state;
    });
    await mount({ hidden: false });
    expect(host.textContent).toContain("/home/personal/chrome");
    expect(host.textContent).toContain("Domains");
    expect(host.textContent).not.toContain("Read-only");
    expect(host.textContent).toContain("secret.internal.example");
    expect(host.textContent).toContain("corp.example");

    const input = host.querySelector<HTMLInputElement>('input[placeholder="example.com"]');
    expect(input).not.toBeNull();
    const inputSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
    await act(async () => {
      inputSetter?.call(input, "https://youtube.com/watch");
      input?.dispatchEvent(new Event("input", { bubbles: true }));
    });
    const form = input?.closest("form");
    await act(async () => {
      form?.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    expect(mocks.saveDomains).toHaveBeenNthCalledWith(1, [
      { domain: "secret.internal.example", role: "default" },
      { domain: "corp.example", role: "direct" },
      { domain: "youtube.com", role: "default" },
    ]);

    const corpSelect = findSelect(host, "corp.example");
    await act(async () => {
      chooseOption(corpSelect, "egress");
      await Promise.resolve();
    });
    expect(mocks.saveDomains).toHaveBeenNthCalledWith(2, [
      { domain: "secret.internal.example", role: "default" },
      { domain: "corp.example", role: "egress" },
      { domain: "youtube.com", role: "default" },
    ]);

    await act(async () => {
      root.render(
        <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
          <QdRouting live hidden onMessage={vi.fn()} />
        </ConfirmHost>,
      );
    });
    expect(host.innerHTML).not.toContain("secret.internal.example");
    expect(host.innerHTML).not.toContain("corp.example");
    expect(host.innerHTML).not.toContain("youtube.com");
    expect(host.innerHTML).not.toContain("/home/personal/chrome");
  });

  it("warns before .qdr import that MATCH, apps, domains and bundles will be replaced", async () => {
    mocks.routing.mockResolvedValue(fixture());
    mocks.importRules.mockResolvedValue({
      rules: 5,
      partial: false,
      diffs: [],
      canRestore: false,
      error: null,
    });

    const { onMessage } = await mount();

    const loadButton = [...host.querySelectorAll("button")].find((btn) =>
      btn.textContent?.includes("Load from file"),
    );
    expect(loadButton).toBeDefined();

    // First click -> cancel: must NOT call importRules.
    await act(async () => {
      loadButton?.click();
    });
    expect(document.body.textContent).toContain("Load rules from .qdr file?");
    expect(document.body.textContent).toContain(
      "This replaces the current MATCH exit, application rules, domain rules and service bundle assignments.",
    );
    const cancelBtn = [...document.querySelectorAll("button")].find(
      (btn) => btn.textContent?.trim() === "Cancel",
    );
    expect(cancelBtn).toBeDefined();
    await act(async () => {
      cancelBtn?.click();
      await Promise.resolve();
    });
    expect(mocks.importRules).not.toHaveBeenCalled();

    // Second click -> confirm: calls importRules.
    await act(async () => {
      loadButton?.click();
    });
    const confirmBtns = [...document.querySelectorAll("button")].filter(
      (btn) => btn.textContent?.trim() === "Load from file",
    );
    const dialogConfirm = confirmBtns.at(-1);
    expect(dialogConfirm).toBeDefined();
    await act(async () => {
      dialogConfirm?.click();
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(mocks.importRules).toHaveBeenCalledTimes(1);
    expect(onMessage).toHaveBeenCalledWith(
      expect.objectContaining({ tone: "info", text: "Loaded 5 rules" }),
    );
  });

  it("handles rapid consecutive bundle edits sequentially without losing either assignment", async () => {
    let resolveFirst!: (value: qdApi.Routing) => void;
    const firstPromise = new Promise<qdApi.Routing>((res) => {
      resolveFirst = res;
    });
    const base = fixture({
      bundles: [
        { id: "ai", name: "AI", role: "default", services: [] },
        { id: "games", name: "Games", role: "default", services: [] },
      ],
    });
    mocks.routing.mockResolvedValue(base);
    mocks.saveBundles
      .mockImplementationOnce(() => firstPromise)
      .mockImplementationOnce(async (bundles) => ({
        ...base,
        bundles: base.bundles.map((b) => ({
          ...b,
          role: bundles.find((item) => item.id === b.id)?.role ?? "default",
        })),
      }));

    await mount();

    const aiSelect = findSelect(host, "AI");
    const gamesSelect = findSelect(host, "Games");

    await act(async () => {
      chooseOption(aiSelect, "tunnel");
      chooseOption(gamesSelect, "direct");
    });

    expect(mocks.saveBundles).toHaveBeenCalledTimes(1);
    expect(mocks.saveBundles).toHaveBeenNthCalledWith(1, [
      { id: "ai", role: "tunnel" },
      { id: "games", role: "default" },
    ]);

    await act(async () => {
      resolveFirst({
        ...base,
        bundles: [
          { id: "ai", name: "AI", role: "tunnel", services: [] },
          { id: "games", name: "Games", role: "default", services: [] },
        ],
      });
      await Promise.resolve();
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(mocks.saveBundles).toHaveBeenCalledTimes(2);
    expect(mocks.saveBundles).toHaveBeenNthCalledWith(2, [
      { id: "ai", role: "tunnel" },
      { id: "games", role: "direct" },
    ]);
  });

  it("handles byDomain=false with existing domains vs empty domains", async () => {
    mocks.routing.mockResolvedValue(fixture({ byDomain: false }));
    await mount();
    expect(host.textContent).toContain("Domains");
    expect(host.textContent).toContain("Domain routing is inactive on this platform.");
    expect(host.textContent).toContain("corp.example");

    mocks.routing.mockResolvedValue(fixture({ byDomain: false, domains: [] }));
    await act(async () => root.unmount());
    root = createRoot(host);
    await mount();
    expect(host.textContent).not.toContain("Domains");
  });

  it("rejects CIDR and IP in domain form without POST, and previews normalized IDN/URL (P2 #10)", async () => {
    mocks.routing.mockResolvedValue(fixture());
    await mount();

    const input = host.querySelector<HTMLInputElement>('input[placeholder="example.com"]');
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
    const form = input?.closest("form");

    await act(async () => {
      setter?.call(input, "192.0.2.0/24");
      input?.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await act(async () => {
      form?.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    expect(mocks.saveDomains).not.toHaveBeenCalled();
    expect(host.textContent).toContain("CIDR");

    await act(async () => {
      setter?.call(input, "münchen.de");
      input?.dispatchEvent(new Event("input", { bubbles: true }));
    });
    expect(host.textContent).toContain("xn--mnchen-3ya.de");
  });

  it("shows load error with retry instead of empty state and fixes MATCH hint when domains exist (P2 #11)", async () => {
    mocks.routing.mockRejectedValueOnce({ kind: "network", message: "API timeout" });
    await mount();
    expect(host.textContent).toContain("Failed to load routing");
    expect(host.textContent).toContain("API timeout");
    expect(host.textContent).not.toContain("no rules — all traffic goes to MATCH below");

    // Retry succeeds with 0 app rules but active domain rule -> must NOT claim all traffic goes to MATCH.
    mocks.routing.mockResolvedValueOnce(
      fixture({
        rules: [],
        bundles: [{ id: "ai", name: "AI", role: "default", services: [] }],
        domains: [{ id: 1, domain: "example.com", role: "tunnel" }],
      }),
    );
    const retryBtn = [...host.querySelectorAll("button")].find((b) =>
      b.textContent?.includes("Try again"),
    );
    await act(async () => {
      retryBtn?.click();
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(host.textContent).toContain("No application rules yet.");
    expect(host.textContent).not.toContain("all traffic goes to MATCH below");
  });

  it("shows structured partial .qdr import diffs (masked in private mode), restores or dismisses backup (P2 #4)", async () => {
    mocks.routing.mockResolvedValue(fixture());
    mocks.importRules.mockResolvedValue({
      rules: 0,
      partial: true,
      diffs: [
        { kind: "defaultRole", before: "tunnel", after: "direct" },
        {
          kind: "processRoleChanged",
          target: "/opt/secret-app",
          before: "direct",
          after: "tunnel",
        },
        {
          kind: "domainRoleChanged",
          domain: "private.corp.example",
          before: "tunnel",
          after: "direct",
        },
      ],
      canRestore: true,
      error: "domain role invalid",
    });
    mocks.restoreRules
      .mockRejectedValueOnce(new Error("temporary restore error"))
      .mockResolvedValueOnce({ rules: 3 });
    mocks.dismissRulesBackup.mockResolvedValue(null);

    await mount({ hidden: true });
    const loadButton = [...host.querySelectorAll("button")].find((btn) =>
      btn.textContent?.includes("Load from file"),
    );
    await act(async () => loadButton?.click());
    const confirmBtn = [...document.querySelectorAll("button")]
      .filter((btn) => btn.textContent?.trim() === "Load from file")
      .at(-1);
    await act(async () => {
      confirmBtn?.click();
      await Promise.resolve();
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(host.textContent).toContain("MATCH: Tunnel (ingress) → Direct");
    expect(host.textContent).toContain("Restore previous rules");
    expect(host.textContent).toContain("Dismiss backup");
    // Private mode masks paths and domains in partial-import diffs while keeping role transitions.
    expect(host.textContent).not.toContain("/opt/secret-app");
    expect(host.textContent).not.toContain("private.corp.example");

    // First restore fails -> button stays available for retry.
    const restoreBtn = [...host.querySelectorAll("button")].find((btn) =>
      btn.textContent?.includes("Restore previous rules"),
    );
    await act(async () => {
      restoreBtn?.click();
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(host.textContent).toContain("Restore previous rules");

    // Second restore succeeds -> warning cleared.
    await act(async () => {
      restoreBtn?.click();
      await Promise.resolve();
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(host.textContent).not.toContain("MATCH: Tunnel (ingress) → Direct");
  });

  it("blocks stale writes while post-import/post-restore GET is pending, drops out-of-order GETs, and handles GET failure read-only mode (P1 #3)", async () => {
    function deferred<T>() {
      let resolve!: (val: T) => void;
      let reject!: (err: unknown) => void;
      const promise = new Promise<T>((res, rej) => {
        resolve = res;
        reject = rej;
      });
      return { promise, resolve, reject };
    }

    const initial = fixture({
      defaultRole: "direct",
      rules: [{ id: 1, process: "old.exe", role: "direct" }],
      domains: [{ id: 1, domain: "old.example", role: "direct" }],
    });
    const imported = fixture({
      defaultRole: "tunnel",
      rules: [{ id: 10, process: "imported.exe", role: "egress" }],
      domains: [{ id: 10, domain: "imported.example", role: "tunnel" }],
    });
    const restored = fixture({
      defaultRole: "direct",
      rules: [{ id: 20, process: "restored.exe", role: "tunnel" }],
      domains: [{ id: 20, domain: "restored.example", role: "direct" }],
    });

    const postImportGet = deferred<qdApi.Routing>();
    const postRestoreGet = deferred<qdApi.Routing>();
    const retryGet = deferred<qdApi.Routing>();

    mocks.routing
      .mockResolvedValueOnce(initial)
      .mockImplementationOnce(() => postImportGet.promise)
      .mockImplementationOnce(() => postRestoreGet.promise)
      .mockRejectedValueOnce(new Error("GET timeout"))
      .mockImplementationOnce(() => retryGet.promise);

    mocks.importRules.mockResolvedValue({
      rules: 2,
      partial: false,
      diffs: [],
      canRestore: false,
      error: null,
    });
    mocks.restoreRules.mockResolvedValue({ rules: 2 });
    mocks.saveRouting.mockImplementation(async (defaultRole, rules) => ({
      ...imported,
      defaultRole,
      rules,
    }));

    await mount({ hasRulesBackup: true });

    // Start import and confirm.
    const loadButton = [...host.querySelectorAll("button")].find((btn) =>
      btn.textContent?.includes("Load from file"),
    );
    await act(async () => loadButton?.click());
    const confirmBtn = [...document.querySelectorAll("button")]
      .filter((btn) => btn.textContent?.trim() === "Load from file")
      .at(-1);
    await act(async () => {
      confirmBtn?.click();
      await Promise.resolve();
      await Promise.resolve();
    });

    // While post-import GET is still pending, editing controls are disabled and attempting to
    // change a role must NOT fire any POST with the stale old.exe section!
    const matchSelectWhileLocked = findSelect(host, "Where to send everything else");
    expect(matchSelectWhileLocked.disabled).toBe(true);
    await act(async () => {
      chooseOption(matchSelectWhileLocked, "tunnel");
      await Promise.resolve();
    });
    expect(mocks.saveRouting).not.toHaveBeenCalled();

    // Now post-import GET resolves with imported rules -> editing unlocks with fresh confirmed state.
    await act(async () => {
      postImportGet.resolve(imported);
      await Promise.resolve();
      await Promise.resolve();
    });
    const matchSelectAfterSync = findSelect(host, "Where to send everything else");
    expect(matchSelectAfterSync.disabled).toBe(false);
    expect(host.textContent).toContain("imported.exe");

    // First allowed edit preserves ALL imported rules!
    await act(async () => {
      chooseOption(matchSelectAfterSync, "direct");
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(mocks.saveRouting).toHaveBeenCalledTimes(1);
    expect(mocks.saveRouting).toHaveBeenCalledWith(
      "direct",
      expect.arrayContaining([
        expect.objectContaining({ process: "imported.exe", role: "egress" }),
      ]),
    );

    // Trigger restore with delayed GET: controls lock until GET completes.
    const restoreBtn = [...host.querySelectorAll("button")].find((btn) =>
      btn.textContent?.includes("Restore previous rules"),
    );
    await act(async () => {
      restoreBtn?.click();
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(findSelect(host, "Where to send everything else").disabled).toBe(true);
    await act(async () => {
      postRestoreGet.resolve(restored);
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(host.textContent).toContain("restored.exe");

    // Trigger import whose post-import GET fails -> editor stays read-only until explicit Retry succeeds.
    await act(async () => loadButton?.click());
    const confirmBtn2 = [...document.querySelectorAll("button")]
      .filter((btn) => btn.textContent?.trim() === "Load from file")
      .at(-1);
    await act(async () => {
      confirmBtn2?.click();
      await Promise.resolve();
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(host.textContent).toContain("editing is paused until reloaded");
    expect(findSelect(host, "Where to send everything else").disabled).toBe(true);

    // Explicit Retry resolves with fresh state -> unlocks editing.
    const retryBtn = [...host.querySelectorAll("button")].find((btn) =>
      btn.textContent?.includes("Try again"),
    );
    await act(async () => {
      retryBtn?.click();
      await Promise.resolve();
    });
    await act(async () => {
      retryGet.resolve(imported);
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(findSelect(host, "Where to send everything else").disabled).toBe(false);
  });

  it("waits for an active queued edit to settle before opening import confirm dialog (P1 #3)", async () => {
    let finishEdit!: (val: qdApi.Routing) => void;
    const base = fixture({ defaultRole: "direct" });
    mocks.routing.mockResolvedValue(base);
    mocks.saveRouting.mockImplementationOnce(
      () =>
        new Promise<qdApi.Routing>((resolve) => {
          finishEdit = resolve;
        }),
    );

    await mount();
    const matchSelect = findSelect(host, "Where to send everything else");
    await act(async () => {
      chooseOption(matchSelect, "tunnel");
      await Promise.resolve();
    });
    expect(mocks.saveRouting).toHaveBeenCalledTimes(1);

    // Click "Load from file" while saveRouting is still in flight -> confirm dialog waits.
    const loadButton = [...host.querySelectorAll("button")].find((btn) =>
      btn.textContent?.includes("Load from file"),
    );
    await act(async () => {
      loadButton?.click();
      await Promise.resolve();
    });
    expect(document.body.textContent).not.toContain("Load rules from .qdr file?");

    // Once active edit finishes, confirm dialog opens cleanly.
    await act(async () => {
      finishEdit({ ...base, defaultRole: "tunnel" });
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(document.body.textContent).toContain("Load rules from .qdr file?");
  });

  it("drops an older in-flight GET that resolves after a newer post-import GET (P1 #3)", async () => {
    let resolveStaleGet!: (val: qdApi.Routing) => void;
    const stale = fixture({
      defaultRole: "direct",
      rules: [{ id: 1, process: "stale-old.exe", role: "direct" }],
    });
    const imported = fixture({
      defaultRole: "tunnel",
      rules: [{ id: 2, process: "fresh-new.exe", role: "tunnel" }],
    });

    // First GET hangs; retry succeeds with imported; then the older GET resolves late.
    mocks.routing
      .mockRejectedValueOnce(new Error("initial error"))
      .mockImplementationOnce(
        () =>
          new Promise<qdApi.Routing>((resolve) => {
            resolveStaleGet = resolve;
          }),
      )
      .mockResolvedValueOnce(imported);

    await mount();
    const retryBtn = [...host.querySelectorAll("button")].find((b) =>
      b.textContent?.includes("Try again"),
    );
    // Start retry #1 (will hang).
    await act(async () => {
      retryBtn?.click();
      await Promise.resolve();
    });
    // Remount / trigger a newer sync via live toggle or direct fresh fetch: instead verify via
    // a slow initial GET superseded by a fresh post-import GET.
    await act(async () => root.unmount());
    root = createRoot(host);

    mocks.routing.mockReset();
    let resolveSlowInitial!: (val: qdApi.Routing) => void;
    mocks.routing
      .mockImplementationOnce(
        () =>
          new Promise<qdApi.Routing>((resolve) => {
            resolveSlowInitial = resolve;
          }),
      )
      .mockResolvedValueOnce(imported);
    mocks.importRules.mockResolvedValue({
      rules: 1,
      partial: false,
      diffs: [],
      canRestore: false,
      error: null,
    });

    // Mount with live=true (initial GET hangs); then re-render with live=false -> live=true to
    // simulate QD process restart while an older GET is still in flight.
    await act(async () => {
      root.render(
        <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
          <QdRouting live onMessage={vi.fn()} />
        </ConfirmHost>,
      );
      await Promise.resolve();
    });
    await act(async () => {
      root.render(
        <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
          <QdRouting live={false} onMessage={vi.fn()} />
        </ConfirmHost>,
      );
      await Promise.resolve();
    });
    await act(async () => {
      root.render(
        <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
          <QdRouting live onMessage={vi.fn()} />
        </ConfirmHost>,
      );
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(host.textContent).toContain("fresh-new.exe");

    // Now the older GET from the previous session resolves late -> must be dropped!
    await act(async () => {
      resolveSlowInitial(stale);
      resolveStaleGet?.(stale);
      await Promise.resolve();
    });
    expect(host.textContent).toContain("fresh-new.exe");
    expect(host.textContent).not.toContain("stale-old.exe");
  });
});
