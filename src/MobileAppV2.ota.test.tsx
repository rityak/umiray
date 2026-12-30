// @vitest-environment happy-dom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { t } from "./i18n";
import MobileAppV2 from "./MobileAppV2";
import * as api from "./v2Api";

const { toast } = vi.hoisted(() => ({ toast: vi.fn() }));
vi.mock("rootik", async (load) => ({
  ...await load<typeof import("rootik")>(),
  useToast: () => ({ toast }),
}));

vi.mock("./v2Api", async (load) => ({
  ...await load<typeof import("./v2Api")>(),
  getMobileRulesetsOtaStatus: vi.fn(),
  checkMobileRulesetsOta: vi.fn(),
}));

const initialStatus: api.MobileRulesetsOtaStatus = {
  serial: 2026122900,
  last_check_at_ms: Date.now() - 120_000,
  last_status: "up_to_date",
  has_trusted_keys: true,
  in_progress: false,
};

const getStatus = vi.mocked(api.getMobileRulesetsOtaStatus);
const check = vi.mocked(api.checkMobileRulesetsOta);

let host: HTMLDivElement;
let root: Root;

async function openRouting() {
  await act(async () => { root.render(<MobileAppV2 />); });
  await act(async () => {
    host.querySelectorAll<HTMLButtonElement>(".umm-b-tab")[1].click();
  });
}

function otaSection() {
  return host.querySelector<HTMLElement>('section[aria-labelledby="rulesets-ota-title"]');
}

function checkButton() {
  return otaSection()!.querySelector<HTMLButtonElement>("button")!;
}

describe("MobileAppV2 rulesets OTA", () => {
  beforeEach(() => {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    getStatus.mockResolvedValue(initialStatus);
    host = document.createElement("div");
    document.body.appendChild(host);
    root = createRoot(host);
  });

  afterEach(async () => {
    await act(async () => { root.unmount(); });
    host.remove();
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.resetAllMocks();
  });

  it("shows the version, last check, missing key and VPN requirement in Routing", async () => {
    getStatus.mockResolvedValue({ ...initialStatus, has_trusted_keys: false });
    await openRouting();

    expect(otaSection()?.textContent).toContain(t("Routing rules updates", undefined, "ru"));
    expect(otaSection()?.textContent).toContain(t("Ruleset version: {serial}", { serial: 2026122900 }, "ru"));
    expect(otaSection()?.textContent).toContain(t("Rulesets are up to date", undefined, "ru"));
    expect(otaSection()?.textContent).toContain(
      t("Using built-in rules. No trusted update signing key is configured.", undefined, "ru"),
    );
    expect(otaSection()?.textContent).toContain(
      t("Connect to VPN to check for rule updates. Downloads use the VPN tunnel.", undefined, "ru"),
    );
  });

  it("forces one check per click sequence, explains next connect/reload, and never leaks raw error", async () => {
    let resolveCheck!: (result: api.MobileRulesetsOtaCheckResult) => void;
    check.mockReturnValue(new Promise((resolve) => { resolveCheck = resolve; }));
    await openRouting();
    expect(checkButton().textContent).toBe(t("Check for rule updates", undefined, "ru"));

    await act(async () => {
      checkButton().click();
      checkButton().click();
    });
    expect(check).toHaveBeenCalledExactlyOnceWith(true);
    expect(checkButton().disabled).toBe(true);

    await act(async () => {
      resolveCheck({
        ...initialStatus,
        serial: 2026123000,
        last_status: "updated",
        status: "updated",
        error: "internal-secret-detail",
      });
    });
    const expectedMsg = t(
      "Rulesets updated. New rules will apply on the next VPN connection or reload.",
      undefined,
      "ru",
    );
    expect(checkButton().disabled).toBe(false);
    expect(otaSection()?.textContent).toContain(t("Ruleset version: {serial}", { serial: 2026123000 }, "ru"));
    expect(otaSection()?.textContent).toContain(expectedMsg);
    expect(otaSection()?.textContent).not.toContain("internal-secret-detail");
    expect(toast).toHaveBeenCalledWith({ title: expectedMsg, tone: "success" });
  });

  it.each([
    ["up_to_date", "Rulesets are up to date", "success"],
    ["vpn_required", "Connect to VPN to check for rule updates. Downloads use the VPN tunnel.", "warning"],
    ["download_failed", "Could not download rule updates", "danger"],
    ["signature_untrusted", "Could not verify the rule update signature", "danger"],
    ["install_failed", "Could not check for rule updates", "danger"],
  ])("shows the matching toast for %s without leaking result.error", async (status, key, tone) => {
    check.mockResolvedValue({ ...initialStatus, status, error: "raw-native-stacktrace" });
    await openRouting();

    await act(async () => { checkButton().click(); });

    const expectedTitle = t(key, undefined, "ru");
    expect(check).toHaveBeenCalledExactlyOnceWith(true);
    expect(checkButton().disabled).toBe(false);
    expect(otaSection()?.textContent).not.toContain("raw-native-stacktrace");
    expect(toast).toHaveBeenCalledWith({ title: expectedTitle, tone });
  });

  it("re-enables the button and shows an error when the command rejects", async () => {
    check.mockRejectedValue(new Error("rulesets_ota_failed"));
    await openRouting();

    await act(async () => { checkButton().click(); });

    expect(checkButton().disabled).toBe(false);
    expect(toast).toHaveBeenCalledWith({
      title: t("Could not check for rule updates", undefined, "ru"),
      tone: "danger",
    });
  });

  it("shows interrupted status when last_status is checking but in_progress is false", async () => {
    getStatus.mockResolvedValue({
      ...initialStatus,
      last_status: "checking",
      in_progress: false,
    });
    await openRouting();

    expect(checkButton().disabled).toBe(false);
    expect(otaSection()?.textContent).toContain(
      t("Previous rule update check was interrupted", undefined, "ru"),
    );
  });

  it("refreshes status on umiray:android-resume when Routing tab is open", async () => {
    vi.useFakeTimers();
    getStatus
      .mockResolvedValueOnce(initialStatus)
      .mockResolvedValueOnce(initialStatus)
      .mockResolvedValueOnce({ ...initialStatus, serial: 2026123100, last_status: "updated" });
    await openRouting();
    expect(otaSection()?.textContent).toContain("2026122900");

    await act(async () => {
      window.dispatchEvent(new Event("umiray:android-resume"));
      await Promise.resolve();
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1600);
    });

    expect(otaSection()?.textContent).toContain("2026123100");
  });

  it("stops polling and unlocks the button after repeated status read failures", async () => {
    vi.useFakeTimers();
    getStatus
      .mockResolvedValueOnce({ ...initialStatus, in_progress: true })
      .mockRejectedValueOnce(new Error("ipc"))
      .mockResolvedValueOnce(null)
      .mockRejectedValueOnce(new Error("ipc"));
    await openRouting();
    expect(checkButton().disabled).toBe(true);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(6500);
    });

    expect(checkButton().disabled).toBe(false);
    expect(otaSection()?.textContent).toContain(
      t("Could not refresh rule update status", undefined, "ru"),
    );
  });

  it("ignores stale status read after manual check and handles unmount safely", async () => {
    let resolveInitial!: (status: api.MobileRulesetsOtaStatus | null) => void;
    getStatus.mockReturnValueOnce(new Promise((resolve) => { resolveInitial = resolve; }));
    await openRouting();

    // Unmount before initial status resolves — must not throw or toast.
    await act(async () => { root.unmount(); });
    await act(async () => { resolveInitial(initialStatus); });
    expect(toast).not.toHaveBeenCalled();

    // Re-mount and verify late status read cannot overwrite a newer manual check result.
    root = createRoot(host);
    let resolveLateStatus!: (status: api.MobileRulesetsOtaStatus | null) => void;
    getStatus
      .mockResolvedValueOnce(initialStatus)
      .mockReturnValueOnce(new Promise((resolve) => { resolveLateStatus = resolve; }));
    check.mockResolvedValue({
      ...initialStatus,
      serial: 2026123100,
      last_status: "updated",
      status: "updated",
      error: null,
    });
    await openRouting();
    await act(async () => {
      window.dispatchEvent(new Event("umiray:android-resume"));
      await Promise.resolve();
    });
    await act(async () => { checkButton().click(); });
    expect(otaSection()?.textContent).toContain("2026123100");

    await act(async () => { resolveLateStatus({ ...initialStatus, serial: 2026120100 }); });
    expect(otaSection()?.textContent).toContain("2026123100");
  });

  it("hides the OTA block when status is unavailable", async () => {
    getStatus.mockResolvedValue(null);
    await openRouting();
    expect(otaSection()).toBeNull();
  });
});
