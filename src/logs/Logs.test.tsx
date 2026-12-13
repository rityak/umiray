// @vitest-environment happy-dom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { RootikProvider } from "rootik";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import * as api from "../api";
import { setLang } from "../i18n";
import Logs, { filterLogItems, parseLogEntries } from "./Logs";

let host: HTMLDivElement;
let root: Root;

beforeEach(() => {
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  setLang("en");
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
});

afterEach(() => {
  act(() => root.unmount());
  host.remove();
  vi.restoreAllMocks();
});

test("raw qd and Go panic lines normalize to info and are visible in both LogView and copy filter", async () => {
  const lines = [
    "2026/12/13 18:00:01 qd-tun started on tun0",
    "panic: runtime error: invalid memory address",
    'time="2026-12-13T18:00:02Z" level=warning msg="dial timeout"',
  ];

  const parsed = parseLogEntries(lines, "qd");
  expect(parsed.map((item) => item.entry.level)).toEqual(["info", "info", "warning"]);

  const visible = filterLogItems(parsed, ["umiray", "qd"], ["info", "warning", "error"], "");
  expect(visible.map((item) => item.raw)).toEqual(lines);

  const onlyWarnings = filterLogItems(parsed, ["umiray", "qd"], ["warning"], "");
  expect(onlyWarnings.map((item) => item.raw)).toEqual([lines[2]]);

  vi.spyOn(api, "coreLogs").mockResolvedValue(lines);
  await act(async () => {
    root.render(
      <RootikProvider>
        <Logs engine="qd" hidden={false} />
      </RootikProvider>,
    );
  });

  const logRegion = host.querySelector('[role="log"]');
  expect(logRegion).not.toBeNull();
  expect(logRegion?.textContent).toContain("qd-tun started on tun0");
  expect(logRegion?.textContent).toContain("panic: runtime error: invalid memory address");
  expect(logRegion?.textContent).toContain("dial timeout");
});
