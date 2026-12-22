// @vitest-environment happy-dom
import { act, Profiler } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vitest";
import { ToastProvider, useToast } from "rootik";
import Desktop from "./AppV2";

import AppearanceProvider from "./settings/AppearanceProvider";
import { APPEARANCE_KEY } from "./settings/appearance";
import { initialSnapshot, pingNodes, pollSnapshot, queryDiagnostics } from "./v2Api";

function AppV2() {
  return <ToastProvider><Desktop /></ToastProvider>;
}

vi.mock("./v2Api", async (load) => ({
  ...await load<typeof import("./v2Api")>(),
  isTauriRuntime: () => true,
  pollSnapshot: vi.fn(),
  pingNodes: vi.fn(),
  queryDiagnostics: vi.fn(),
}));

it("открытое окно видит внешнюю ревизию, MCP и смену состояния без записи", async () => {
  vi.useFakeTimers();
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const el = document.createElement("div");
  const root = createRoot(el);
  const tick = () => act(async () => { await vi.advanceTimersByTimeAsync(2000); });
  try {
    await act(async () => root.render(<AppV2 />));
    expect(el.querySelectorAll(".um-servers [aria-pressed=true]")).toHaveLength(0);
    const s = { ...await initialSnapshot(), revision: 97, mcp_enabled: true, active_target: { kind: "direct" as const } };
    vi.mocked(pollSnapshot).mockResolvedValueOnce(s).mockRejectedValueOnce(new Error("IPC"))
      .mockResolvedValueOnce({ ...s, connection: { state: "connected", pid: 123,
        engine: "mihomo", config_sha256: "test", mixed_port: 7890, rulesets_materialized: true } });
    await tick();
    expect(el.querySelector<HTMLElement>('[role="status"]')?.title).toBe("rev 97");
    expect(el.querySelector('[aria-label="MCP включён"]')?.getAttribute("data-enabled")).toBe("true");
    await tick();
    expect(el.querySelector<HTMLElement>('[role="status"]')?.title).toBe("rev 97");
    await tick();
    expect(el.textContent).toContain("Подключено");
    expect(el.querySelector(".um-targets [aria-pressed=true]")?.textContent).toContain("DIRECT");
    expect(el.querySelectorAll(".um-servers [aria-pressed=true]")).toHaveLength(0);
  } finally {
    await act(async () => root.unmount());
    vi.unstubAllGlobals();
    vi.useRealTimers();
  }
});

it("keeps feature actions after the brand and saves local appearance independently", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const el = document.createElement("div");
  document.body.append(el);
  const root = createRoot(el);
  const click = async (selector: string) => {
    const button = el.querySelector<HTMLElement>(selector);
    expect(button).toBeTruthy();
    await act(async () => button?.click());
  };
  try {
    localStorage.clear();
    await act(async () => root.render(<AppearanceProvider><AppV2 /></AppearanceProvider>));
    expect(el.querySelector(".um-brand")?.textContent?.trim()).toBe("umiray");
    const title = el.querySelector("header");
    expect(title?.querySelectorAll(".um-feature[data-enabled=false]")).toHaveLength(2);
    expect(title?.firstElementChild?.classList.contains("um-brand")).toBe(true);
    const features = el.querySelectorAll("header .um-feature");
    expect(features[0].classList.contains("um-mcp")).toBe(true);
    expect(features[1].classList.contains("um-kill")).toBe(true);
    await click(".um-kill");
    expect(title?.querySelector(".um-kill")?.getAttribute("aria-pressed")).toBe("true");
    await click(".um-kill");
    await click(".um-dock button:last-child");
    await click(".um-appearance .rk-segment:last-child");
    await click(".um-appearance input[type=checkbox]");
    expect(JSON.parse(localStorage.getItem(APPEARANCE_KEY) ?? "{}")).toMatchObject({
      mode: "light",
      clarity: "minimal",
    });
  } finally {
    await act(async () => root.unmount());
    el.remove();
    localStorage.clear();
    vi.unstubAllGlobals();
  }
});

it("checks one server without changing the route or adjacent results", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const el = document.createElement("div");
  const root = createRoot(el);
  try {
    await act(async () => root.render(<AppV2 />));
    const [first, second] = el.querySelectorAll<HTMLButtonElement>(".um-latency");
    const previous = second.textContent;
    const result = { node_id: "de-fra-01", latency_ms: null, error: "timeout" };
    vi.mocked(pingNodes).mockResolvedValueOnce({ results: [result], throttled: 0 });
    await act(async () => first.click());
    expect(pingNodes).toHaveBeenCalledWith(["de-fra-01"], 1500);
    expect(first.textContent).toContain("Нет ответа");
    vi.mocked(pingNodes).mockResolvedValueOnce({
      results: [{ ...result, latency_ms: 0, error: null }],
      throttled: 0,
    });
    await act(async () => first.click());
    expect(first.textContent).toContain("0 мс");
    expect(second.textContent).toBe(previous);
    expect(el.querySelector(".um-targets [aria-pressed=true]")?.textContent).toContain("AUTO");
  } finally {
    await act(async () => root.unmount());
    vi.unstubAllGlobals();
  }
});

it("shows Unix time and filters DEBUG separately within the loaded journal page", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const el = document.createElement("div");
  const root = createRoot(el);
  const timestamp = 1797842479;
  vi.mocked(queryDiagnostics).mockResolvedValue({
    total_matched: 105,
    truncated: true,
    events: [
      { id: 1, timestamp, level: "debug", source: "core", message: "trace" },
      { id: 2, timestamp, level: "info", source: "service", message: "ready" },
    ],
  });
  try {
    await act(async () => root.render(<AppV2 />));
    await act(async () => el.querySelectorAll<HTMLButtonElement>(".um-dock button")[2].click());
    const time = new Intl.DateTimeFormat("ru-RU", { timeStyle: "medium" }).format(timestamp * 1000);
    expect(el.querySelector(".um-event .um-num")?.textContent).toBe(time);
    expect(el.querySelector(".um-page small")?.textContent).toContain("105");
    const filters = el.querySelectorAll<HTMLButtonElement>(".um-views button");
    await act(async () => filters[1].click());
    expect(el.querySelectorAll(".um-event")).toHaveLength(1);
    expect(el.querySelector(".um-event")?.textContent).toContain("trace");
    await act(async () => filters[2].click());
    expect(el.querySelectorAll(".um-event")).toHaveLength(1);
    expect(el.querySelector(".um-event")?.textContent).toContain("ready");
  } finally {
    await act(async () => root.unmount());
    vi.unstubAllGlobals();
  }
});

it("separates everyday controls from advanced pages and lists per-engine overrides", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const el = document.createElement("div");
  const root = createRoot(el);
  const click = async (group: string, index: number) =>
    act(async () => el.querySelectorAll<HTMLButtonElement>(group + " button")[index].click());
  try {
    await act(async () => root.render(<AppearanceProvider><AppV2 /></AppearanceProvider>));
    await click(".um-dock", 3);
    expect(el.querySelector(".um-appearance")).toBeTruthy();
    await click(".um-views", 1);
    expect(el.querySelector(".um-preferences")?.textContent).toContain("Локальный MCP");
    await click(".um-views", 2);
    expect(el.querySelector(".um-fields")?.textContent).toContain("IPv6");
    expect(el.querySelector(".um-fields")?.textContent).not.toContain("MTU");
    await click(".um-views", 4);
    expect(el.querySelector(".um-fields")?.textContent).toContain("TUN MTU");
    expect(el.querySelectorAll(".um-manual-list button")).toHaveLength(3);
    await click(".um-advanced-nav", 2);
    expect(el.querySelector(".um-fields")?.textContent).toContain("QD");
    expect(el.querySelector(".um-fields")?.textContent).not.toContain("TUN MTU");
  } finally {
    await act(async () => root.unmount());
    vi.unstubAllGlobals();
  }
});

it("не обновляет рабочую область при одинаковых ответах службы и показе уведомления", async () => {
  vi.useFakeTimers();
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const el = document.createElement("div");
  const root = createRoot(el);
  const commits = vi.fn();
  const poll = vi.mocked(pollSnapshot);
  poll.mockReset();
  const s = await initialSnapshot();
  poll.mockImplementation(async () => structuredClone(s));
  function Trigger() {
    const { toast } = useToast();
    return <button onClick={() => toast({ title: "Test", duration: 500 })}>Test</button>;
  }
  const tick = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
  try {
    await act(async () => root.render(
      <ToastProvider>
        <Trigger />
        <Profiler id="desktop" onRender={commits}><Desktop /></Profiler>
      </ToastProvider>,
    ));
    // Первый успешный опрос снимает отметку об отключении службы в тестовом профиле.
    await tick(2000);
    expect(el.textContent).not.toContain("Служба недоступна");
    poll.mockClear();
    commits.mockClear();
    for (let i = 0; i < 5; i++) await tick(2000);
    expect(poll).toHaveBeenCalledTimes(5);
    expect(commits).not.toHaveBeenCalled();
    await act(async () => el.querySelector("button")?.click());
    expect(document.querySelector(".rk-toast")).toBeTruthy();
    await tick(600);
    expect(document.querySelector(".rk-toast")).toBeNull();
    expect(commits).not.toHaveBeenCalled();
    poll.mockResolvedValueOnce({ ...s, mcp_enabled: !s.mcp_enabled });
    await tick(1400);
    expect(commits).toHaveBeenCalledTimes(1);
  } finally {
    await act(async () => root.unmount());
    poll.mockReset();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  }
});
