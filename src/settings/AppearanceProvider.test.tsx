// @vitest-environment happy-dom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, test } from "vitest";
import AppearanceProvider, { useAppearance } from "./AppearanceProvider";
import { APPEARANCE_KEY } from "./appearance";

function Controls() {
  const { value, change } = useAppearance();
  return (
    <>
      <button
        type="button"
        onClick={() => {
          change({ mode: "light" });
          change({ clarity: "minimal" });
        }}
      >
        Change appearance
      </button>
      <output>{JSON.stringify(value)}</output>
    </>
  );
}

test("appearance changes in one event preserve and persist both preferences", async () => {
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  localStorage.clear();
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  try {
    await act(async () =>
      root.render(
        <AppearanceProvider>
          <Controls />
        </AppearanceProvider>,
      ),
    );
    await act(async () => host.querySelector("button")?.click());
    expect(JSON.parse(host.querySelector("output")?.textContent ?? "{}")).toMatchObject({
      mode: "light",
      clarity: "minimal",
    });
    expect(JSON.parse(localStorage.getItem(APPEARANCE_KEY) ?? "{}")).toMatchObject({
      mode: "light",
      clarity: "minimal",
    });
  } finally {
    await act(async () => root.unmount());
    host.remove();
    localStorage.clear();
  }
});
