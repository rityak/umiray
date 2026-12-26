// @vitest-environment happy-dom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ToastProvider } from "rootik";
import Desktop from "./AppV2";
import AppearanceProvider from "./settings/AppearanceProvider";
import { listNodes, queryDiagnostics, type JournalEntry } from "./v2Api";

function AppV2() {
  return (
    <AppearanceProvider>
      <ToastProvider>
        <Desktop />
      </ToastProvider>
    </AppearanceProvider>
  );
}

vi.mock("./v2Api", async (load) => ({
  ...(await load<typeof import("./v2Api")>()),
  isTauriRuntime: () => true,
  pollSnapshot: vi.fn(),
  listNodes: vi.fn(),
  queryDiagnostics: vi.fn(),
}));

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

function makeEntries(count: number, startId = 1): JournalEntry[] {
  return Array.from({ length: count }, (_, i) => ({
    id: startId + i,
    timestamp: 1797842479 + i,
    level: i % 5 === 0 ? "error" : "info",
    source: "core",
    message: `log-entry-${startId + i}`,
  }));
}

function keyDown(el: Element, key: string) {
  return el.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true }));
}

describe("T-012 Desktop journal, keyboard navigation, and overflow safety", () => {
  it("loads journal entries beyond 200 via limit selector and Show more button", async () => {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    vi.mocked(listNodes).mockResolvedValue([]);
    vi.mocked(queryDiagnostics).mockImplementation(async (limit = 100) => {
      const total = 1200;
      const count = Math.min(limit, total);
      return {
        events: makeEntries(count),
        total_matched: total,
        truncated: total > count,
      };
    });

    const el = document.createElement("div");
    document.body.append(el);
    const root = createRoot(el);
    try {
      await act(async () => root.render(<AppV2 />));
      const dockTabs = el.querySelectorAll<HTMLButtonElement>('.um-dock [role="tab"]');
      await act(async () => dockTabs[2].click());

      expect(queryDiagnostics).toHaveBeenLastCalledWith(100);
      expect(el.querySelectorAll(".um-event")).toHaveLength(100);

      // Step 100 -> 200 -> 500 -> 1000 via "Show more"
      const clickMore = async () => {
        const btn = el.querySelector<HTMLButtonElement>(".um-journal-more button");
        expect(btn).toBeTruthy();
        await act(async () => btn?.click());
      };

      await clickMore();
      expect(queryDiagnostics).toHaveBeenLastCalledWith(200);
      expect(el.querySelectorAll(".um-event")).toHaveLength(200);

      await clickMore();
      expect(queryDiagnostics).toHaveBeenLastCalledWith(500);
      expect(el.querySelectorAll(".um-event")).toHaveLength(500);

      await clickMore();
      expect(queryDiagnostics).toHaveBeenLastCalledWith(1000);
      expect(el.querySelectorAll(".um-event")).toHaveLength(1000);

      // At cap (1000 < 1200), show cap notice instead of button
      expect(el.querySelector(".um-journal-more button")).toBeNull();
      expect(el.querySelector(".um-journal-more")?.textContent).toContain("1000");

      // Limit select exposes [50, 100, 200, 500, 1000]
      const trigger = el.querySelector<HTMLButtonElement>('button[aria-label="Лимит записей"]');
      expect(trigger).toBeTruthy();
      await act(async () => trigger?.click());
      const options = [...document.querySelectorAll('[role="menuitemradio"].rk-select-option')].map((o) =>
        o.textContent?.trim(),
      );
      expect(options).toEqual(["50 строк", "100 строк", "200 строк", "500 строк", "1000 строк"]);
    } finally {
      await act(async () => root.unmount());
      el.remove();
    }
  });

  it("preserves scroll position when loading more journal entries and keeps unchanged rows stable", async () => {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    vi.mocked(listNodes).mockResolvedValue([]);
    const baseEntries = makeEntries(100);
    vi.mocked(queryDiagnostics)
      .mockResolvedValueOnce({ events: baseEntries, total_matched: 250, truncated: true })
      .mockResolvedValueOnce({
        events: [...baseEntries.map((e) => ({ ...e })), ...makeEntries(100, 101)],
        total_matched: 250,
        truncated: true,
      });

    const el = document.createElement("div");
    document.body.append(el);
    const root = createRoot(el);
    try {
      await act(async () => root.render(<AppV2 />));
      await act(async () => el.querySelectorAll<HTMLButtonElement>('.um-dock [role="tab"]')[2].click());

      const journal = el.querySelector<HTMLDivElement>(".um-journal")!;
      const firstRowBefore = el.querySelector(".um-event");
      journal.scrollTop = 340;

      const moreBtn = el.querySelector<HTMLButtonElement>(".um-journal-more button")!;
      await act(async () => moreBtn.click());

      expect(el.querySelectorAll(".um-event")).toHaveLength(200);
      expect(journal.scrollTop).toBe(340);
      expect(el.querySelector(".um-event")).toBe(firstRowBefore);
    } finally {
      await act(async () => root.unmount());
      el.remove();
    }
  });

  it("supports arrow, Home, and End keyboard navigation across dock, settings, and log filter tabs", async () => {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    vi.mocked(listNodes).mockResolvedValue([]);
    vi.mocked(queryDiagnostics).mockResolvedValue({ events: makeEntries(3), total_matched: 3, truncated: false });

    const el = document.createElement("div");
    document.body.append(el);
    const root = createRoot(el);
    try {
      await act(async () => root.render(<AppV2 />));

      const dockTabs = () => el.querySelectorAll<HTMLButtonElement>('.um-dock [role="tab"]');
      expect(dockTabs()[0].getAttribute("aria-selected")).toBe("true");
      expect(dockTabs()[0].tabIndex).toBe(0);
      expect(dockTabs()[1].tabIndex).toBe(-1);

      await act(async () => {
        dockTabs()[0].focus();
        keyDown(dockTabs()[0], "ArrowRight");
      });
      expect(dockTabs()[1].getAttribute("aria-selected")).toBe("true");
      expect(document.activeElement).toBe(dockTabs()[1]);

      await act(async () => {
        keyDown(dockTabs()[1], "End");
      });
      expect(dockTabs()[3].getAttribute("aria-selected")).toBe("true");
      expect(document.activeElement).toBe(dockTabs()[3]);

      // Settings sub-tabs keyboard nav
      const settingsTabs = () => el.querySelectorAll<HTMLButtonElement>('[aria-label="Раздел настроек"] [role="tab"]');
      await act(async () => {
        settingsTabs()[0].focus();
        keyDown(settingsTabs()[0], "ArrowLeft"); // wraps to last (advanced)
      });
      expect(settingsTabs()[4].getAttribute("aria-selected")).toBe("true");
      expect(document.activeElement).toBe(settingsTabs()[4]);

      // Jump to Monitor via dock Home -> ArrowRight -> ArrowRight
      await act(async () => {
        dockTabs()[3].focus();
        keyDown(dockTabs()[3], "ArrowLeft");
      });
      expect(dockTabs()[2].getAttribute("aria-selected")).toBe("true");

      // Monitor log filter keyboard nav
      const logTabs = () => el.querySelectorAll<HTMLButtonElement>('[aria-label="Уровень журнала"] [role="tab"]');
      await act(async () => {
        logTabs()[0].focus();
        keyDown(logTabs()[0], "ArrowRight");
      });
      expect(logTabs()[1].getAttribute("aria-selected")).toBe("true");
      expect(document.activeElement).toBe(logTabs()[1]);

      await act(async () => {
        keyDown(logTabs()[1], "Home");
      });
      expect(logTabs()[0].getAttribute("aria-selected")).toBe("true");
      expect(document.activeElement).toBe(logTabs()[0]);
    } finally {
      await act(async () => root.unmount());
      el.remove();
    }
  });

  it("renders very long node names and long error toasts safely without dropping content", async () => {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const longName = "VeryLongEuropeanRelayNodeNameWithoutSpacesOrBreaks_1234567890_ABCDEFGHIJKLMN";
    const longError = `https://example.invalid/${"segment".repeat(30)}/error-code-999999`;
    vi.mocked(listNodes).mockResolvedValue([
      {
        id: "long-node",
        name: longName,
        display_name: longName,
        protocol: "vless",
        transport: "reality",
        country: "DE",
        compatible: true,
      },
    ]);
    vi.mocked(queryDiagnostics).mockRejectedValueOnce(new Error(longError));

    const el = document.createElement("div");
    document.body.append(el);
    const root = createRoot(el);
    try {
      await act(async () => root.render(<AppV2 />));

      const hostSpan = el.querySelector(".um-host > span");
      expect(hostSpan?.textContent).toBe(longName);

      // Open monitor to trigger long error toast
      await act(async () => el.querySelectorAll<HTMLButtonElement>('.um-dock [role="tab"]')[2].click());
      const toastText = document.querySelector(".um-toast-text");
      expect(toastText?.textContent).toContain(longError);
      expect(toastText?.getAttribute("tabindex")).toBe("0");
    } finally {
      await act(async () => root.unmount());
      el.remove();
    }
  });
});
