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
  processes: vi.fn<() => Promise<qdApi.Process[]>>(),
  exportRules: vi.fn<() => Promise<string | null>>(),
  importRules: vi.fn<() => Promise<{ rules: number } | null>>(),
}));

vi.mock("./api", async (actual) => {
  const real = await actual<typeof qdApi>();
  return {
    ...real,
    routing: mocks.routing,
    saveRouting: mocks.saveRouting,
    saveBundles: mocks.saveBundles,
    processes: mocks.processes,
    exportRules: mocks.exportRules,
    importRules: mocks.importRules,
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
    vi.clearAllMocks();
    host = document.createElement("div");
    document.body.append(host);
    root = createRoot(host);
  });

  afterEach(async () => {
    await act(async () => root.unmount());
    host.remove();
  });

  async function mount(props: { live?: boolean; hidden?: boolean } = {}) {
    const onMessage = vi.fn();
    await act(async () => {
      root.render(
        <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
          <QdRouting live={props.live ?? true} hidden={props.hidden} onMessage={onMessage} />
        </ConfirmHost>,
      );
    });
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    return { onMessage };
  }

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

  it("shows read-only domain rules and masks domains in private mode", async () => {
    const routes = fixture();
    routes.rules[0] = {
      id: 1,
      process: "chrome.exe",
      path: "/home/personal/chrome",
      role: "default",
    };
    mocks.routing.mockResolvedValue(routes);
    await mount({ hidden: false });
    expect(host.textContent).toContain("/home/personal/chrome");
    expect(host.textContent).toContain("Domains");
    expect(host.textContent).toContain("Read-only");
    expect(host.textContent).toContain("secret.internal.example");
    expect(host.textContent).toContain("corp.example");

    await act(async () => {
      root.render(
        <ConfirmHost confirmLabel="Confirm" cancelLabel="Cancel">
          <QdRouting live hidden onMessage={vi.fn()} />
        </ConfirmHost>,
      );
    });
    expect(host.innerHTML).not.toContain("secret.internal.example");
    expect(host.innerHTML).not.toContain("corp.example");
    expect(host.innerHTML).not.toContain("/home/personal/chrome");
  });

  it("warns before .qdr import that MATCH, apps, domains and bundles will be replaced", async () => {
    mocks.routing.mockResolvedValue(fixture());
    mocks.importRules.mockResolvedValue({ rules: 5 });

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
});
