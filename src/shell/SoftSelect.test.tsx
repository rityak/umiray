// @vitest-environment happy-dom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { RootikProvider } from "rootik";
import { afterEach, beforeEach, expect, test } from "vitest";
import SoftSelect, { selectAccessibleName } from "./SoftSelect";

let host: HTMLDivElement;
let root: Root;

beforeEach(() => {
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
});

afterEach(() => {
  act(() => root.unmount());
  host.remove();
});

test("selectAccessibleName includes the visible selected value without duplicating it", () => {
  expect(selectAccessibleName("chrome.exe", "Tunnel (ingress)")).toBe(
    "chrome.exe: Tunnel (ingress)",
  );
  expect(selectAccessibleName("Interface language", "Russian")).toBe("Interface language: Russian");
  expect(selectAccessibleName("Russian", "Russian")).toBe("Russian");
});

test("SoftSelect button accessible name contains both context and visible selected label", () => {
  act(() => {
    root.render(
      <RootikProvider>
        <SoftSelect
          ariaLabel="chrome.exe"
          value="tunnel"
          options={[
            { value: "direct", label: "Direct" },
            { value: "tunnel", label: "Tunnel (ingress)" },
          ]}
          onValueChange={() => {}}
        />
      </RootikProvider>,
    );
  });

  const trigger = host.querySelector<HTMLSelectElement | HTMLButtonElement>(
    "select, button[aria-label]",
  );
  expect(trigger).not.toBeNull();
  const visibleText =
    trigger instanceof HTMLSelectElement
      ? trigger.selectedOptions[0]?.textContent
      : trigger?.textContent?.trim();
  const ariaLabel = trigger?.getAttribute("aria-label") ?? "";
  expect(visibleText).toBe("Tunnel (ingress)");
  expect(ariaLabel).toContain("chrome.exe");
  expect(ariaLabel).toContain(visibleText);
});
