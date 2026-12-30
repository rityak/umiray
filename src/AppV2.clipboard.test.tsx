// @vitest-environment happy-dom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ToastProvider } from "rootik";
import Desktop from "./AppV2";
import {
  fetchSubscriptionUrl, importSubscription, initialSnapshot, previewDesktopClipboardImport,
  readClipboard, type DesktopClipboardImportPreview, type SubscriptionRefreshResult,
} from "./v2Api";

vi.mock("./v2Api", async (load) => ({
  ...(await load<typeof import("./v2Api")>()),
  isTauriRuntime: () => false,
  readClipboard: vi.fn(),
  previewDesktopClipboardImport: vi.fn(),
  fetchSubscriptionUrl: vi.fn(),
  importSubscription: vi.fn(),
}));

const url = "https://private.example.org/feed";
const node = "vless://11111111-2222-3333-4444-555555555555@hidden.invalid:443#Secret-Node";
const preview: DesktopClipboardImportPreview = {
  kind: "nodes", total_count: 1, new_count: 1, existing_count: 0, duplicate_url: false,
};
let host: HTMLDivElement;
let root: Root;

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((settle) => { resolve = settle; });
  return { promise, resolve };
}

function button(label: string): HTMLButtonElement {
  const match = [...host.querySelectorAll("button")].find((item) =>
    item.getAttribute("aria-label") === label || item.textContent?.trim() === label,
  );
  expect(match).toBeDefined();
  return match!;
}

function field(selector: string): HTMLInputElement | HTMLTextAreaElement {
  return host.querySelector<HTMLInputElement | HTMLTextAreaElement>(`[role="dialog"] ${selector}`)!;
}

function notice() {
  return document.querySelector(".rk-toast")?.textContent;
}

function pressPasteShortcut(target: EventTarget = window) {
  const event = new KeyboardEvent("keydown", {
    key: "v", ctrlKey: true, bubbles: true, cancelable: true,
  });
  target.dispatchEvent(event);
  return event;
}

function paste(raw: string, target: EventTarget = window) {
  const event = new Event("paste", { bubbles: true, cancelable: true });
  Object.defineProperty(event, "clipboardData", { value: { getData: () => raw } });
  target.dispatchEvent(event);
}

function edit(input: HTMLInputElement | HTMLTextAreaElement, value: string) {
  const proto = input instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  Object.getOwnPropertyDescriptor(proto, "value")?.set?.call(input, value);
  input.dispatchEvent(new Event("input", { bubbles: true }));
}

const openImport = () => act(async () => button("Импорт подписки").click());
const waitForFallback = () => new Promise((resolve) => setTimeout(resolve, 85));

beforeEach(async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("crypto", {});
  vi.spyOn(document, "hasFocus").mockReturnValue(true);
  vi.mocked(readClipboard).mockResolvedValue("");
  vi.mocked(previewDesktopClipboardImport).mockResolvedValue(preview);
  const snapshot = await initialSnapshot();
  vi.mocked(importSubscription).mockResolvedValue({ ...snapshot, added: 1, skipped_existing: 0, conflict: false });
  vi.mocked(fetchSubscriptionUrl).mockResolvedValue({
    snapshot, not_modified: false, added: 2, updated: 0, removed: 0, transport: "direct",
  });
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
  await act(async () => root.render(<ToastProvider><Desktop /></ToastProvider>));
});

afterEach(async () => {
  await act(async () => root.unmount());
  host.remove();
  vi.resetAllMocks();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("T-026 desktop clipboard", () => {
  it("prefills a URL once, then allows it again after observing plain text", async () => {
    vi.mocked(readClipboard)
      .mockResolvedValueOnce(url)
      .mockResolvedValueOnce(url)
      .mockResolvedValueOnce("ordinary text")
      .mockResolvedValueOnce(url);
    vi.mocked(previewDesktopClipboardImport).mockResolvedValue({ ...preview, kind: "url" });

    await openImport();
    expect(field('input[type="url"]').value).toBe(url);
    expect(host.textContent).toContain("Подставлено из буфера");
    expect(document.activeElement).toBe(button("Импортировать"));
    await act(async () => button("Отмена").click());

    await openImport();
    expect(field('input[type="url"]').value).toBe("");
    await act(async () => button("Отмена").click());

    await openImport();
    expect(field('input[type="url"]').value).toBe("");
    await act(async () => button("Отмена").click());

    await openImport();
    expect(field('input[type="url"]').value).toBe(url);
    expect(readClipboard).toHaveBeenCalledTimes(4);
    expect(previewDesktopClipboardImport).toHaveBeenCalledTimes(2);
  });

  it("shows configuration type, the number of new nodes and focuses confirmation", async () => {
    vi.mocked(readClipboard).mockResolvedValue(node);
    vi.mocked(previewDesktopClipboardImport).mockResolvedValue({ ...preview, total_count: 3, new_count: 3 });
    await openImport();
    expect(field("textarea").value).toBe(node);
    expect(host.textContent).toContain("Подставлено из буфера: VLESS · 3 узла");
    expect(document.activeElement).toBe(button("Импортировать"));
    await act(async () => edit(field('input[type="text"]'), "Edited"));
    expect(host.textContent).not.toContain("Подставлено из буфера");
  });

  it.each(['input[type="text"]', 'input[type="url"]', "textarea"])(
    "keeps manual edits to %s made before clipboard read completes",
    async (selector) => {
      const reading = deferred<string>();
      vi.mocked(readClipboard).mockReturnValue(reading.promise);
      await openImport();
      await act(async () => edit(field(selector), "Manual value"));
      await act(async () => reading.resolve(node));
      expect(field(selector).value).toBe("Manual value");
      expect(previewDesktopClipboardImport).not.toHaveBeenCalled();
      expect(host.textContent).not.toContain("Подставлено из буфера");
    },
  );

  it("prefers native paste over keydown and never cancels the shortcut", async () => {
    await act(async () => {
      expect(pressPasteShortcut().defaultPrevented).toBe(false);
      paste(node);
      await waitForFallback();
    });
    expect(readClipboard).not.toHaveBeenCalled();
    expect(previewDesktopClipboardImport).toHaveBeenCalledExactlyOnceWith(node);
    expect(importSubscription).toHaveBeenCalledTimes(1);
    expect(notice()).toContain("Добавлено узлов: +1");
    expect(notice()).not.toContain("Secret-Node");
  });

  it("runs the delayed fallback when there is no paste event", async () => {
    vi.mocked(readClipboard).mockResolvedValue(node);
    await act(async () => {
      pressPasteShortcut();
      expect(readClipboard).not.toHaveBeenCalled();
      await waitForFallback();
    });
    expect(readClipboard).toHaveBeenCalledExactlyOnceWith({ automatic: true });
    expect(importSubscription).toHaveBeenCalledTimes(1);
  });

  it("checks the event target and the active editor independently", async () => {
    const input = document.createElement("input");
    host.append(input);
    await act(async () => {
      pressPasteShortcut(input);
      paste(node, input);
      input.focus();
      pressPasteShortcut();
      paste(node);
      await waitForFallback();
    });
    expect(readClipboard).not.toHaveBeenCalled();
    expect(previewDesktopClipboardImport).not.toHaveBeenCalled();
  });

  it("holds the operation lock while reading and rechecks window focus before writing", async () => {
    const reading = deferred<string>();
    const pending = deferred<DesktopClipboardImportPreview>();
    vi.mocked(readClipboard).mockReturnValue(reading.promise);
    vi.mocked(previewDesktopClipboardImport).mockReturnValue(pending.promise);
    await act(async () => {
      pressPasteShortcut();
      await waitForFallback();
      paste(url);
      reading.resolve(node);
    });
    expect(previewDesktopClipboardImport).toHaveBeenCalledExactlyOnceWith(node);
    await act(async () => {
      paste(url);
      vi.mocked(document.hasFocus).mockReturnValue(false);
      pending.resolve(preview);
    });
    expect(importSubscription).not.toHaveBeenCalled();
    expect(fetchSubscriptionUrl).not.toHaveBeenCalled();
  });

  it.each(["paste", "confirmation"])("hides URL host in privacy mode for %s", async (method) => {
    vi.mocked(readClipboard).mockResolvedValue(url);
    vi.mocked(previewDesktopClipboardImport).mockResolvedValue({ ...preview, kind: "url" });
    if (method === "confirmation") {
      await openImport();
      await act(async () => button("Импортировать").click());
    } else {
      await act(async () => paste(url));
    }
    expect(fetchSubscriptionUrl).toHaveBeenCalledTimes(1);
    expect(notice()).toContain("Добавлено узлов: +2");
    expect(notice()).not.toContain("private.example.org");
  });

  it.each(["paste", "confirmation"])("reads the current privacy setting after an in-flight %s", async (method) => {
    const request = deferred<SubscriptionRefreshResult>();
    const snapshot = await initialSnapshot();
    vi.mocked(fetchSubscriptionUrl).mockReturnValue(request.promise);
    vi.mocked(readClipboard).mockResolvedValue(url);
    vi.mocked(previewDesktopClipboardImport).mockResolvedValue({ ...preview, kind: "url" });

    await act(async () => button("Показать адреса").click());
    if (method === "confirmation") {
      await openImport();
      await act(async () => button("Импортировать").click());
    } else {
      await act(async () => paste(url));
    }
    expect(fetchSubscriptionUrl).toHaveBeenCalledTimes(1);
    await act(async () => {
      button("Скрыть адреса").click();
      request.resolve({ snapshot, not_modified: false, added: 2, updated: 0, removed: 0, transport: "direct" });
    });
    expect(notice()).toContain("Добавлено узлов: +2");
    expect(notice()).not.toContain("private.example.org");
  });

  it.each([false, true])("uses persisted counts when preview was positive (conflict=%s)", async (conflict) => {
    vi.mocked(importSubscription).mockResolvedValue({
      ...await initialSnapshot(), added: 0, skipped_existing: Number(!conflict), conflict,
    });
    await act(async () => paste(node));
    expect(notice()).toContain(conflict ? "Конфликт при импорте" : "Уже добавлено ранее");
    expect(notice()).not.toContain("+1");
  });

  it("keeps a second payload out until the first write finishes", async () => {
    const pending = deferred<Awaited<ReturnType<typeof importSubscription>>>();
    vi.mocked(importSubscription).mockReturnValueOnce(pending.promise);
    await act(async () => paste(node));
    expect(importSubscription).toHaveBeenCalledTimes(1);

    await act(async () => paste(url));
    expect(previewDesktopClipboardImport).toHaveBeenCalledTimes(1);
    expect(fetchSubscriptionUrl).not.toHaveBeenCalled();

    const snapshot = await initialSnapshot();
    await act(async () => pending.resolve({ ...snapshot, added: 1, skipped_existing: 0, conflict: false }));
    vi.mocked(previewDesktopClipboardImport).mockResolvedValueOnce({ ...preview, kind: "url" });
    await act(async () => paste(url));
    expect(fetchSubscriptionUrl).toHaveBeenCalledTimes(1);
  });

  it("hides the node label when the user confirms a prefilled configuration", async () => {
    vi.mocked(readClipboard).mockResolvedValue(node);
    await openImport();
    await act(async () => button("Импортировать").click());
    expect(importSubscription).toHaveBeenCalledWith(expect.objectContaining({
      sourceName: "Secret-Node",
      deduplicateExistingNodes: true,
    }));
    expect(notice()).toContain("Добавлено узлов: +1");
    expect(notice()).not.toContain("Secret-Node");
  });

  it("offers a prefilled form on a subscription download failure", async () => {
    vi.mocked(fetchSubscriptionUrl).mockRejectedValue("subscription_fetch_failed");
    vi.mocked(previewDesktopClipboardImport).mockResolvedValue({ ...preview, kind: "url" });
    await act(async () => paste(url));
    expect(notice()).toContain("Не удалось загрузить подписку");
    expect(notice()).not.toContain("private.example.org");

    const action = document.querySelector<HTMLButtonElement>(".um-toast-action")!;
    expect(action.textContent).toBe("Открыть форму");
    await act(async () => action.click());
    expect(field('input[type="url"]').value).toBe(url);
  });

  it.each([
    ['input[type="text"]', "Manual name"],
    ['input[type="url"]', "https://manual.invalid/feed"],
    ["textarea", node],
  ])("keeps a closed manual draft in %s when opening the failed paste form", async (selector, value) => {
    await openImport();
    await act(async () => edit(field(selector), value));
    await act(async () => button("Отмена").click());
    expect(host.querySelector('[role="dialog"]')).toBeNull();

    vi.mocked(fetchSubscriptionUrl).mockRejectedValue("subscription_fetch_failed");
    vi.mocked(previewDesktopClipboardImport).mockResolvedValue({ ...preview, kind: "url" });
    await act(async () => paste(url));
    expect(notice()).toContain("Не удалось загрузить подписку");

    const action = document.querySelector<HTMLButtonElement>(".um-toast-action")!;
    await act(async () => action.click());
    expect(field(selector).value).toBe(value);
    expect(field('input[type="url"]').value).not.toBe(url);
    expect(host.textContent).not.toContain("Подставлено из буфера");
  });

  it("does not display raw provider errors from a clipboard import", async () => {
    vi.mocked(fetchSubscriptionUrl).mockRejectedValue("provider message with private.example.org/secret");
    vi.mocked(previewDesktopClipboardImport).mockResolvedValue({ ...preview, kind: "url" });
    await act(async () => paste(url));
    expect(notice()).toContain("Не удалось импортировать подписку");
    expect(notice()).not.toContain("private.example.org");
  });
});
