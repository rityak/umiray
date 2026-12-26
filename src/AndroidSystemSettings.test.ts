// @vitest-environment happy-dom
import { act, createElement } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import AndroidSystemSettings from "./AndroidSystemSettings";
import { getAndroidSystemSettings, openAndroidSystemSettings } from "./v2Api";

vi.mock("./v2Api", () => ({
  getAndroidSystemSettings: vi.fn(),
  openAndroidSystemSettings: vi.fn(),
}));

const readSettings = vi.mocked(getAndroidSystemSettings);
const openSettings = vi.mocked(openAndroidSystemSettings);
const element = document.createElement("div");
let root: ReturnType<typeof createRoot>;

beforeEach(() => {
  vi.resetAllMocks();
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  root = createRoot(element);
});

afterEach(async () => {
  await act(async () => root.unmount());
  vi.unstubAllGlobals();
});

function buttons() {
  return [...element.querySelectorAll("button")];
}

it("shows readable states and only marks confirmed restrictions red", async () => {
  readSettings.mockResolvedValue({
    notifications: false,
    battery: false,
    vpn: false,
    autostart: null,
  });
  await act(async () => root.render(createElement(AndroidSystemSettings)));

  expect(buttons().map((button) => button.textContent)).toEqual([
    "УведомленияЗаблокировано",
    "Оптимизация батареиОптимизация включена. Android может остановить Umiray в фоне.",
    "Постоянная VPNUmiray не выбран",
    "АвтозапускПроверьте вручную",
  ]);
  expect(buttons().map((button) => Boolean(button.querySelector(".is-restricted")))).toEqual([
    true,
    true,
    false,
    false,
  ]);
});

it("refreshes statuses after returning and offers manual instructions after a fallback", async () => {
  readSettings.mockResolvedValue({
    notifications: false,
    battery: null,
    vpn: null,
    autostart: null,
  });
  await act(async () => root.render(createElement(AndroidSystemSettings)));

  openSettings.mockResolvedValueOnce("opened");
  await act(async () => buttons()[0].click());
  expect(openSettings).toHaveBeenLastCalledWith("notifications");
  expect(readSettings).toHaveBeenCalledTimes(1);

  readSettings.mockResolvedValue({
    notifications: true,
    battery: true,
    vpn: true,
    autostart: null,
  });
  await act(async () => window.dispatchEvent(new Event("umiray:android-resume")));
  expect(buttons()[0].textContent).toBe("УведомленияРазрешено");
  expect(buttons()[2].textContent).toBe("Постоянная VPNВыбран Umiray");
  expect(element.querySelector('[role="status"]')?.textContent).toBe("");

  openSettings.mockResolvedValueOnce("app_details");
  await act(async () => buttons()[3].click());
  expect(openSettings).toHaveBeenLastCalledWith("autostart");
  expect(element.querySelector('[role="status"]')?.textContent).toContain(
    "проверьте, есть ли настройка автозапуска",
  );

  openSettings.mockResolvedValueOnce("unavailable");
  await act(async () => buttons()[1].click());
  expect(openSettings).toHaveBeenLastCalledWith("battery");
  expect(element.querySelector('[role="status"]')?.textContent).toContain(
    "найдите раздел оптимизации батареи",
  );
});
