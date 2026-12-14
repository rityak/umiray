// @vitest-environment happy-dom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as api from "../api";
import { setLang } from "../i18n";
import { ruleTargetKey } from "../qd/routing";
import ProcessPicker, { type Process } from "./ProcessPicker";

describe("ProcessPicker (P2 #9 & #11)", () => {
  let host: HTMLDivElement;
  let root: Root;

  beforeEach(() => {
    (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
    setLang("en");
    host = document.createElement("div");
    document.body.append(host);
    root = createRoot(host);
  });

  afterEach(async () => {
    await act(async () => root.unmount());
    host.remove();
    vi.restoreAllMocks();
  });

  it("parses connections through the real api.Process schema without losing zero or missing counts", () => {
    expect(
      api.Process.parse({
        name: "firefox",
        path: "/usr/bin/firefox",
        isGui: true,
        instances: 2,
        connections: 4,
      }).connections,
    ).toBe(4);
    expect(api.Process.parse({ name: "idle", connections: 0 }).connections).toBe(0);
    expect(api.Process.parse({ name: "nostats" }).connections).toBeUndefined();
  });

  it("folds QD paths via ruleTargetKey, sorts 2x2=4 above 3, supports search/case/manual entry", async () => {
    const taken = new Set([
      ruleTargetKey({ process: "foo.exe" }),
      ruleTargetKey({ process: "foo.exe", path: "/a/foo.exe" }),
    ]);
    const onPick = vi.fn();
    const onClose = vi.fn();
    const load = vi.fn<() => Promise<Process[]>>().mockResolvedValue([
      { name: "foo.exe", path: "/a/foo.exe", connections: 3 },
      { name: "FOO.EXE", path: "/b/foo.exe", connections: 2 },
      { name: "foo.exe", path: "/B/FOO.EXE", connections: 2 },
      { name: "nopath.exe", connections: 0 },
    ]);

    await act(async () => {
      root.render(
        <ProcessPicker
          taken={taken}
          targetKey={ruleTargetKey}
          onPick={onPick}
          onClose={onClose}
          load={load}
          cacheKey="test.picker.qd.1"
          title="New rule"
          searchLabel="Search by name or path"
        />,
      );
    });
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    const buttons = [...document.querySelectorAll<HTMLButtonElement>("dialog button")].filter(
      (b) =>
        b.textContent?.includes("foo.exe") ||
        b.textContent?.includes("FOO.EXE") ||
        b.textContent?.includes("nopath.exe"),
    );
    // /b/foo.exe merged (2+2=4 connections, ×2) must sort BEFORE /a/foo.exe (3 connections) and nopath.exe (0).
    expect(buttons).toHaveLength(3);
    expect(buttons[0]?.textContent).toContain("/b/foo.exe");
    expect(buttons[0]?.textContent).toContain("×2");
    expect(buttons[0]?.textContent).toContain("4");
    expect(buttons[1]?.textContent).toContain("/a/foo.exe");
    expect(buttons[1]?.disabled).toBe(true);
    expect(buttons[2]?.textContent).toContain("nopath.exe");
    expect(buttons[2]?.disabled).toBe(false);

    // Search + manual entry for an unlisted process.
    const search = document.querySelector<HTMLInputElement>('dialog input[type="search"]');
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
    await act(async () => {
      setter?.call(search, "custom-cli.exe");
      search?.dispatchEvent(new Event("input", { bubbles: true }));
    });
    const manualRow = [...document.querySelectorAll<HTMLButtonElement>("dialog button")].find((b) =>
      b.textContent?.includes("custom-cli.exe"),
    );
    expect(manualRow).toBeDefined();
    expect(manualRow?.disabled).toBe(false);
    await act(async () => manualRow?.click());
    expect(onPick).toHaveBeenCalledWith({
      process: "custom-cli.exe",
      processes: ["custom-cli.exe"],
    });
  });

  it("distinguishes load errors from empty list and keeps stale rows on refresh failure (P2 #11)", async () => {
    const load = vi
      .fn<() => Promise<Process[]>>()
      .mockRejectedValueOnce({ kind: "network", message: "QD API down" })
      .mockResolvedValueOnce([{ name: "chrome", path: "/usr/bin/chrome", connections: 5 }])
      .mockRejectedValueOnce({ kind: "network", message: "Temporary poll timeout" });

    await act(async () => {
      root.render(
        <ProcessPicker
          taken={new Set()}
          onPick={vi.fn()}
          onClose={vi.fn()}
          load={load}
          cacheKey="test.picker.err.1"
          title="New rule"
          searchLabel="Search"
        />,
      );
    });
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    // 1. Initial load failure must NOT say "No running apps".
    expect(document.body.textContent).toContain("Failed to load running processes");
    expect(document.body.textContent).toContain("QD API down");
    expect(document.body.textContent).not.toContain("No running apps");

    // 2. Retry succeeds and shows chrome.
    const retryBtn = [...document.querySelectorAll<HTMLButtonElement>("dialog button")].find((b) =>
      b.textContent?.includes("Try again"),
    );
    await act(async () => {
      retryBtn?.click();
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(document.body.textContent).toContain("chrome");
    expect(document.body.textContent).not.toContain("Failed to load running processes");
  });
});
