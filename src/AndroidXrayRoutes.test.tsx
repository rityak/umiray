// @vitest-environment happy-dom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vitest";
import AndroidXrayRoutes from "./AndroidXrayRoutes";
import { editXrayRoutes, readClipboard } from "./v2Api";

vi.mock("./v2Api", () => ({ editXrayRoutes: vi.fn(), readClipboard: vi.fn() }));

it("only submits the displayed revision, keeps the old state on failure and never displays clipboard data", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const el = document.createElement("div");
  const root = createRoot(el);
  const saved = { id: 4, version: 7, enabled: true, total: 3, included: 3, balancers: 1 };
  const off = { ...saved, enabled: false, version: 8, included: 0 };
  const edit = vi.mocked(editXrayRoutes);
  edit
    .mockResolvedValueOnce([])
    .mockResolvedValueOnce([saved])
    .mockResolvedValueOnce([off])
    .mockRejectedValueOnce(new Error("secret"))
    .mockResolvedValueOnce([off])
    .mockResolvedValueOnce([{ ...saved, version: 9 }]);
  vi.mocked(readClipboard).mockResolvedValue("secret");
  const click = async (selector: string) =>
    act(async () => {
      el.querySelector<HTMLButtonElement>(selector)?.click();
    });
  try {
    await act(async () => root.render(<AndroidXrayRoutes />));
    expect(readClipboard).not.toHaveBeenCalled();
    await click("button");
    expect(edit).toHaveBeenLastCalledWith({ action: "add", raw: "secret" });
    await click('[role="switch"]');
    expect(edit).toHaveBeenLastCalledWith({ action: "toggle", id: 4, version: 7, enabled: false });
    expect(el.querySelector('[aria-checked="false"]')?.textContent).toContain("0");
    await click('[role="switch"]');
    expect(el.querySelector('[role="alert"]')).not.toBeNull();
    expect(el.textContent).not.toContain("secret");
    expect(el.querySelector('[aria-checked="false"]')).not.toBeNull();
    await click('[role="switch"]');
    expect(edit).toHaveBeenLastCalledWith({ action: "toggle", id: 4, version: 8, enabled: true });
    expect(el.querySelector('[aria-checked="true"]')).not.toBeNull();
    expect(readClipboard).toHaveBeenCalledTimes(1);
  } finally {
    await act(async () => root.unmount());
    vi.unstubAllGlobals();
  }
});
