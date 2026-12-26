// @vitest-environment happy-dom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vitest";
import { t } from "./i18n";
import { SmartComparison } from "./SmartComparison";
import { compareSmartService, DEFAULT_MOBILE_SMART_SETTINGS } from "./v2Api";

vi.mock("./v2Api", async (load) => ({
  ...(await load<typeof import("./v2Api")>()),
  compareSmartService: vi.fn(),
}));

it("checks only the selected service on click and clears stale results on errors", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const el = document.createElement("div");
  const root = createRoot(el);
  try {
    await act(async () =>
      root.render(
        <SmartComparison
          active={{ id: "A", name: "First" }}
          reserve={{ id: "B", name: "Second" }}
          settings={{
            ...DEFAULT_MOBILE_SMART_SETTINGS,
            check_telegram: true,
            check_youtube: false,
          }}
        />,
      ),
    );
    expect(compareSmartService).not.toHaveBeenCalled();
    expect(el.textContent).not.toContain("YouTube");
    const button = el.querySelector<HTMLButtonElement>(
      `[aria-label="${t("Compare {service}", { service: "Telegram" }, "ru")}"]`,
    )!;
    const result = {
      service: "telegram",
      active: { ok: false, ms: 6000 },
      reserve: { ok: true, ms: 135 },
    };
    let finish!: (value: typeof result) => void;
    vi.mocked(compareSmartService).mockReturnValueOnce(
      new Promise((resolve) => {
        finish = resolve;
      }),
    );
    await act(async () => button.click());
    expect(button.disabled).toBe(true);
    expect(compareSmartService).toHaveBeenCalledWith("telegram", "A", "B");
    await act(async () => finish(result));
    expect(el.textContent).toContain(
      t(
        "{service} · Primary — {primary}. Reserve — {reserve}.",
        {
          service: "Telegram",
          primary: t("check failed", undefined, "ru"),
          reserve: t("response in {ms} ms", { ms: 135 }, "ru"),
        },
        "ru",
      ),
    );
    vi.mocked(compareSmartService).mockRejectedValueOnce(new Error());
    await act(async () => button.click());
    expect(el.textContent).toContain(
      t("Comparison interrupted. Check your connection and try again.", undefined, "ru"),
    );
    expect(el.textContent).not.toContain(t("response in {ms} ms", { ms: 135 }, "ru"));
    expect(button.disabled).toBe(false);
    vi.mocked(compareSmartService).mockRejectedValueOnce("comparison_denied");
    await act(async () => button.click());
    expect(el.textContent).toContain(
      t("Smart is busy or has reached its traffic limit. Try again later.", undefined, "ru"),
    );
  } finally {
    await act(async () => root.unmount());
    vi.unstubAllGlobals();
  }
});
