// @vitest-environment happy-dom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { ToastProvider } from "rootik";
import { describe, expect, it, vi } from "vitest";
import { t } from "./i18n";
import MobileAppV2 from "./MobileAppV2";
import * as api from "./v2Api";

vi.mock("./v2Api", async (load) => {
  const actual = await load<typeof import("./v2Api")>();
  return {
    ...actual,
    appMeta: vi.fn(),
    readClipboard: vi.fn(),
    previewClipboardImport: vi.fn(),
    importClipboardNodes: vi.fn(),
    fetchSubscriptionUrl: vi.fn(),
    scanQrCode: vi.fn(),
    takePendingImport: vi.fn(async () => null),
    pickQrImage: vi.fn(),
    pickImportFile: vi.fn(),
    initialSnapshot: vi.fn(),
    listNodes: vi.fn(),
    listSources: vi.fn(),
    getMobileRouting: vi.fn(),
    getSettings: vi.fn(),
    listInstalledApps: vi.fn(),
    getExcludedApps: vi.fn(),
    getSmartSettings: vi.fn(),
    getDnsState: vi.fn(),
    getDeviceIdentity: vi.fn(),
    getSmartState: vi.fn(),
    getSmartPoolCache: vi.fn(),
    getVpnStats: vi.fn(),
    getTrafficStats: vi.fn(),
    runSmartSelection: vi.fn(),
    compareSmartService: vi.fn(),
    selectTarget: vi.fn(),
    switchActiveProxy: vi.fn(),
    setSmartManualMode: vi.fn(),
    disconnectVpn: vi.fn(),
    cancelConnectVpn: vi.fn(),
    deleteSource: vi.fn(),
    connectVpn: vi.fn(),
    refreshAllSubscriptions: vi.fn(),
    flushStatsCheckpoint: vi.fn(),
  };
});

function setupConnectedMocks() {
  const now = Date.now();
  const connectedSnap: api.ServiceSnapshot = {
    revision: 5,
    active_connection_id: "default",
    active_engine: "xray",
    active_route_profile_id: "preset-smart-ru",
    active_target: { kind: "node", node_id: "n-fi" },
    sources_count: 1,
    nodes_count: 2,
    groups_count: 0,
    rules_count: 0,
    mcp_enabled: false,
    protection: {
      kill_switch_enabled: false,
      mode: "single-owner",
      allow_service_network: true,
      allow_bootstrap_dns: true,
      allow_lan: true,
    },
    connection: {
      state: "connected",
      engine: "xray",
      pid: 1234,
      mixed_port: 2080,
      config_sha256: "abc",
      rulesets_materialized: true,
    },
  };
  const smartState: api.SmartStateView = {
    phase: "idle",
    phase_label: "",
    check_depth_setting: "auto",
    effective_depth: "basic",
    network_kind: "wifi",
    network_key: "wifi:wlan0:home",
    network_generation: 1,
    session_generation: 1,
    run_id: 1,
    connected: true,
    manual_mode: false,
    progress_watch_enabled: false,
    active_node_id: "n-fi",
    consecutive_active_failures: 0,
    cooling_down: false,
    backoff_active: false,
    bytes_spent_hour: 0,
    bytes_budget_hour: 4_000_000,
    budget_limited: false,
    last_decision: { kind: "idle" },
    ranked_nodes: [], // Имитируем ситуацию после закрытия приложения / истечения 10-мин TTL
  };
  const cache: api.SmartPoolCache = {
    version: 1,
    service_session: 1, service_network: 1, service_run: 1,
    updated_at_ms: now - 3 * 3_600_000,
    network_key: "wifi:wlan0:home",
    network_kind: "wifi",
    active_node_id: "n-fi",
    nodes: [
      {
        node_id: "n-fi",
        ping_ms: 42,
        speed_kbps: 21_000,
        transfer_64k_ms: 420,
        last_outcome: "ready" as const,
        tg_ok: true,
        yt_ok: true,
        ig_ok: null,
        openai_ok: null,
        cf_ok: null,
        admitted: true,
        checked_at_ms: now - 3 * 3_600_000,
      },
      {
        node_id: "n-de",
        ping_ms: 58,
        speed_kbps: 17_500,
        transfer_64k_ms: 520,
        last_outcome: "ready" as const,
        tg_ok: true,
        yt_ok: false,
        ig_ok: null,
        openai_ok: null,
        cf_ok: null,
        admitted: true,
        checked_at_ms: now - 3 * 3_600_000,
      },
    ],
    manual_pings: { "n-fi": 42, "n-de": 58 },
    manual_pings_updated_at_ms: now - 3 * 3_600_000,
  };
  const stats: api.VpnStatsSnapshot = {
    is_connected: true,
    session_started_at_ms: now - 700 * 3_600_000,
    session_duration_ms: 700 * 3_600_000,
    session_rx_bytes: 512 * 1024 * 1024,
    session_tx_bytes: 64 * 1024 * 1024,
    session_switches: 3,
    current_node_id: "n-fi",
    current_node_label: "Finland #1",
    total_connected_ms: 720 * 3_600_000,
    total_rx_bytes: 2 * 1024 * 1024 * 1024,
    total_tx_bytes: 256 * 1024 * 1024,
    total_sessions: 9,
    total_auto_switches: 4,
    last_session_duration_ms: 0,
    last_session_rx_bytes: 0,
    last_session_tx_bytes: 0,
    last_session_ended_at_ms: 0,
    recent_servers: [
      {
        node_id: "n-fi",
        node_label: "Finland #1",
        started_at_ms: now - 700 * 3_600_000,
        ended_at_ms: now,
        duration_ms: 700 * 3_600_000,
        rx_bytes: 512 * 1024 * 1024,
        tx_bytes: 64 * 1024 * 1024,
        reason: "connect",
        active: true,
      },
    ],
  };

  vi.mocked(api.appMeta).mockResolvedValue({
    is_dev: true,
    app_name: "umiray-dev",
    version: "2.0.0",
    service_socket: "android://umiray",
    service_connected: true,
  });
  vi.mocked(api.initialSnapshot).mockResolvedValue(connectedSnap);
  vi.mocked(api.refreshAllSubscriptions).mockResolvedValue({ snapshot: connectedSnap, failed: [], refreshed: 0, not_modified: 1 });
  vi.mocked(api.listNodes).mockResolvedValue([
    { id: "n-fi", name: "Finland #1", display_name: "Finland #1", protocol: "vless" },
    { id: "n-de", name: "Germany #2", display_name: "Germany #2", protocol: "trojan" },
  ]);
  vi.mocked(api.listSources).mockResolvedValue([
    { id: "s1", name: "Основная", kind: "subscription-url", has_url: true, nodes_count: 2, enabled: true },
  ]);
  vi.mocked(api.getMobileRouting).mockResolvedValue({
    adblock: false,
    ru_direct: true,
    lan_direct: true,
    default_direct: false,
    categories: {},
  });
  vi.mocked(api.getSettings).mockResolvedValue(null as unknown as api.SettingsBundle);
  vi.mocked(api.getExcludedApps).mockResolvedValue([]);
  vi.mocked(api.getSmartSettings).mockResolvedValue({ ...api.DEFAULT_MOBILE_SMART_SETTINGS, sub_auto_update_enabled: false });
  vi.mocked(api.getDnsState).mockResolvedValue({ ...api.EMPTY_MOBILE_DNS_STATE });
  vi.mocked(api.getDeviceIdentity).mockResolvedValue(null);
  vi.mocked(api.getSmartState).mockResolvedValue(smartState);
  vi.mocked(api.getSmartPoolCache).mockResolvedValue(cache);
  vi.mocked(api.getVpnStats).mockResolvedValue(stats);
  vi.mocked(api.getTrafficStats).mockResolvedValue({
    rx_bytes: 512 * 1024 * 1024,
    tx_bytes: 64 * 1024 * 1024,
    connected_since_ms: now - 700 * 3_600_000,
    is_running: true,
    session_rx_bytes: 512 * 1024 * 1024,
    session_tx_bytes: 64 * 1024 * 1024,
    session_duration_ms: 700 * 3_600_000,
    total_connected_ms: 720 * 3_600_000,
  });
  vi.mocked(api.runSmartSelection).mockResolvedValue({
    snapshot: connectedSnap,
    state: smartState,
  });
  vi.mocked(api.disconnectVpn).mockResolvedValue({
    ...connectedSnap,
    connection: { state: "disconnected" },
  });
  vi.mocked(api.flushStatsCheckpoint).mockResolvedValue(true);
  return { cache, connectedSnap, smartState };
}

describe("MobileAppV2 cache restore & inline stats", () => {
  it.each(["switched", "reload_required", "cancelled", "stale_session"] as const)(
    "обрабатывает %s при смене активного сервера",
    async (status) => {
      vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
      const { cache, connectedSnap } = setupConnectedMocks();
      cache.updated_at_ms = Date.now();
      vi.mocked(api.connectVpn).mockClear().mockResolvedValue(connectedSnap);
      vi.mocked(api.selectTarget).mockResolvedValue({
        ...connectedSnap, revision: 6, active_target: { kind: "node", node_id: "n-de" },
      });
      vi.mocked(api.switchActiveProxy).mockResolvedValue({ status });
      const el = document.createElement("div");
      const root = createRoot(el);
      try {
        await act(async () => { root.render(<ToastProvider><MobileAppV2 /></ToastProvider>); });
        vi.mocked(api.initialSnapshot).mockClear();
        const row = Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-anim-row"))
          .find((button) => button.textContent?.includes("Germany #2"))!;
        await act(async () => { row.click(); });
        expect(api.switchActiveProxy).toHaveBeenLastCalledWith("n-de", "Germany #2");
        expect(api.connectVpn).toHaveBeenCalledTimes(status === "reload_required" ? 1 : 0);
        expect(api.initialSnapshot).toHaveBeenCalledTimes(
          status === "cancelled" || status === "stale_session" ? 1 : 0,
        );
        if (status === "cancelled") {
          expect(el.textContent).toContain("Finland #1");
        }
      } finally {
        await act(async () => root.unmount());
        vi.unstubAllGlobals();
      }
    },
  );

  it("синхронизирует UI при is_running=false в ежесекундном опросе трафика", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap } = setupConnectedMocks();
    const recoveringSnap = {
      ...connectedSnap,
      connection: { state: "error" as const, message: "Ожидание физической сети" },
    };
    vi.mocked(api.getTrafficStats).mockResolvedValue({
      rx_bytes: 0,
      tx_bytes: 0,
      session_rx_bytes: 0,
      session_tx_bytes: 0,
      connected_since_ms: 0,
      session_duration_ms: 0,
      is_running: false,
    });
    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => { root.render(<ToastProvider><MobileAppV2 /></ToastProvider>); });
      expect(el.querySelector(".umm-shell")?.getAttribute("data-state")).toBe("connected");
      vi.mocked(api.initialSnapshot).mockResolvedValueOnce(recoveringSnap);
      await act(async () => { await vi.advanceTimersByTimeAsync(1100); });
      expect(el.querySelector(".umm-shell")?.getAttribute("data-state")).not.toBe("connected");
    } finally {
      await act(async () => root.unmount());
      vi.useRealTimers();
      vi.unstubAllGlobals();
    }
  });

  it("подключает VPN до фонового подбора и не ждёт устаревшие подписки", async () => {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap } = setupConnectedMocks();
    vi.mocked(api.getSmartSettings).mockResolvedValue({ ...api.DEFAULT_MOBILE_SMART_SETTINGS, sub_auto_update_enabled: true });
    vi.mocked(api.initialSnapshot).mockResolvedValueOnce({ ...connectedSnap, connection: { state: "disconnected" } });
    vi.mocked(api.connectVpn).mockResolvedValue(connectedSnap);
    vi.mocked(api.refreshAllSubscriptions).mockImplementation(() => new Promise(() => {}));
    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => { root.render(<ToastProvider><MobileAppV2 /></ToastProvider>); });
      await act(async () => { el.querySelector<HTMLButtonElement>(".umm-power-row")!.click(); });
      expect(api.connectVpn).toHaveBeenCalledBefore(vi.mocked(api.runSmartSelection));
      expect(api.runSmartSelection).toHaveBeenCalledWith("startup");
      expect(el.querySelector(".umm-shell")?.getAttribute("data-state")).toBe("connected");
      expect(el.querySelector(".umm-shell")?.getAttribute("data-view-mode")).toBe("expanded");
      expect(el.querySelector(".umm-hero-status .umm-srv-main")?.textContent).toBe("Finland #1");
      expect(el.querySelector(".umm-hero-status .umm-split-time")).not.toBeNull();
      expect(el.querySelector(".umm-hero-status .umm-srv-proto")?.textContent).toBe("vless");
      expect(el.querySelector(".umm-hero-status .umm-srv-ping")).toBeNull();
      expect(el.querySelector(".umm-smart-scroll .umm-traffic")).toBeNull();
      expect(el.querySelector(".umm-smart-page > .umm-traffic")).not.toBeNull();
    } finally {
      await act(async () => root.unmount());
      vi.unstubAllGlobals();
    }
  });

  it("учитывает масштаб WebView в списке и отключает наблюдатель при размонтировании", async () => {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    setupConnectedMocks();
    let resize: (() => void) | undefined;
    const disconnect = vi.fn();
    vi.stubGlobal("ResizeObserver", class {
      constructor(private readonly callback: () => void) {}
      observe(el: Element) {
        if (el.classList.contains("umm-scale-marker")) resize = this.callback;
      }
      disconnect = disconnect;
    });
    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => { root.render(<ToastProvider><MobileAppV2 /></ToastProvider>); });
      const marker = el.querySelector<HTMLElement>(".umm-scale-marker")!;
      const shell = el.querySelector<HTMLElement>(".umm-shell")!;
      expect(resize).toBeDefined();
      for (const height of [150, 100, 90]) {
        Object.defineProperty(marker, "offsetHeight", { configurable: true, value: height });
        resize!();
        expect(Number(shell.style.getPropertyValue("--umm-row-zoom"))).toBeCloseTo(Math.min(1, 100 / height));
      }
    } finally {
      await act(async () => root.unmount());
      vi.unstubAllGlobals();
    }
    expect(disconnect).toHaveBeenCalled();
  });

  it.each([true, false])("one-off comparison requires a live reserve (live=%s)", async live => {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { cache, smartState } = setupConnectedMocks();
    cache.updated_at_ms = Date.now();
    for (const row of cache.nodes) row.checked_at_ms = cache.updated_at_ms;
    if (live) smartState.ranked_nodes = cache.nodes.map(row => ({
      ...row, finalist: true, transfer_64k_ms: row.transfer_64k_ms ?? null,
      transfer_256k_ms: null, ready_count: 2, sample_count: 2,
      services_passed: 1, services_total: 2,
    }));
    const compare = vi.mocked(api.compareSmartService).mockClear();
    compare.mockResolvedValue({
      service: "telegram", active: { ok: false, ms: 500 }, reserve: { ok: true, ms: 97 },
    });
    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => { root.render(<ToastProvider><MobileAppV2 /></ToastProvider>); });
      const settings = Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-b-tab"))
        .find(button => button.textContent === t("Settings", undefined, "ru"))!;
      await act(async () => settings.click());
      const button = el.querySelector<HTMLButtonElement>(`[aria-label="${t("Compare {service}", { service: "Telegram" }, "ru")}"]`);
      expect(Boolean(button)).toBe(live);
      expect(compare).not.toHaveBeenCalled();
      if (button) {
        await act(async () => button.click());
        expect(compare).toHaveBeenCalledWith("telegram", "n-fi", "n-de");
        expect(el.textContent).toContain(t("{service} · Primary — {primary}. Reserve — {reserve}.", {
          service: "Telegram",
          primary: t("check failed", undefined, "ru"),
          reserve: t("response in {ms} ms", { ms: 97 }, "ru"),
        }, "ru"));
      }
    } finally {
      await act(async () => root.unmount());
      vi.unstubAllGlobals();
    }
  });

  it("скрывает все отключённые проверки даже при наличии кэша", async () => {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { cache } = setupConnectedMocks();
    cache.updated_at_ms = Date.now();
    for (const row of cache.nodes) row.checked_at_ms = cache.updated_at_ms;
    vi.mocked(api.getSmartSettings).mockResolvedValue({
      ...api.DEFAULT_MOBILE_SMART_SETTINGS, sub_auto_update_enabled: false,
      check_telegram: false, check_youtube: false, check_instagram: false,
      check_openai: false, check_cloudflare: false,
    });
    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => { root.render(<ToastProvider><MobileAppV2 /></ToastProvider>); });
      expect(el.querySelectorAll(".umm-anim-row")).toHaveLength(2);
      expect(el.querySelector(".umm-svc-icons")).toBeNull();
      for (const row of el.querySelectorAll(".umm-anim-row")) {
        expect(row.classList.contains("is-single-line")).toBe(true);
        expect(row.querySelector(".umm-sr-sub")).toBeNull();
        expect(row.querySelector(".umm-speed")).toBeNull();
        expect(row.textContent).not.toMatch(/vless|trojan|64 КиБ/i);
      }
    } finally {
      await act(async () => root.unmount());
      vi.unstubAllGlobals();
    }
  });

  it("оставляет в строке только свежие успешные значки под флагом и скорость активного без протокола и 64 КиБ", async () => {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { cache, connectedSnap, smartState } = setupConnectedMocks();
    cache.updated_at_ms = Date.now();
    for (const row of cache.nodes) row.checked_at_ms = cache.updated_at_ms;
    cache.nodes[0].winner_speed_kbps = 34_248;
    cache.nodes[0].ig_ok = true;
    cache.nodes[1].tg_ok = null;
    cache.nodes[1].yt_ok = false;
    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      const rows = el.querySelectorAll(".umm-anim-row");
      expect(rows).toHaveLength(2);
      expect(rows[0].textContent).toContain("42 мс");
      expect(rows[0].textContent).not.toContain("HTTPS");
      expect(rows[0].querySelector(".umm-ping-pill")?.getAttribute("aria-label")).toBe("HTTPS 42 мс");
      expect(rows[0].textContent).toContain("≈ 34,2 Мбит/с · 4 МиБ");
      expect(rows[0].textContent).not.toMatch(/vless|trojan|64 КиБ/i);
      expect(rows[1].textContent).toContain("58 мс");
      expect(rows[1].textContent).not.toContain("HTTPS");
      expect(rows[1].querySelector(".umm-ping-pill")?.getAttribute("aria-label")).toBe("HTTPS 58 мс");
      expect(rows[1].textContent).not.toMatch(/vless|trojan|64 КиБ/i);
      expect(rows[0].classList.contains("has-bottom")).toBe(true);
      expect(rows[0].querySelectorAll(".umm-svc-ic.is-ok")).toHaveLength(2);
      expect(rows[0].querySelector('[title^="Instagram"]')).toBeNull();
      // У Germany #2 нет ни успешных проб, ни скорости — нижний ряд полностью убран.
      expect(rows[1].classList.contains("is-single-line")).toBe(true);
      expect(rows[1].querySelector(".umm-sr-sub")).toBeNull();
      expect(rows[1].querySelector(".umm-svc-ic")).toBeNull();
      expect(el.querySelector(".is-unknown")).toBeNull();
      expect(el.querySelector(".is-fail")).toBeNull();
      expect(el.textContent).not.toContain("Проверено 2 из 2");
      expect(el.textContent).not.toContain("HTTPS — время ответа");
      // В ручном списке также нет протокола и 64 КиБ.
      const manualRows = el.querySelectorAll(".umm-srv-row");
      expect(manualRows).toHaveLength(2);
      for (const mr of manualRows) {
        expect(mr.textContent).not.toMatch(/vless|trojan|64 КиБ/i);
      }
      expect(manualRows[0].querySelectorAll(".umm-svc-ic.is-ok")).toHaveLength(2);
      expect(manualRows[1].classList.contains("is-single-line")).toBe(true);
      expect(manualRows[1].querySelector(".umm-sr-sub")).toBeNull();

      vi.mocked(api.selectTarget).mockResolvedValue({
        ...connectedSnap, revision: 6, active_target: { kind: "node", node_id: "n-de" },
      });
      vi.mocked(api.switchActiveProxy).mockResolvedValue(true);
      vi.mocked(api.getSmartState).mockResolvedValue({ ...smartState, active_node_id: "n-de" });
      await act(async () => (rows[1] as HTMLButtonElement).click());
      expect(api.selectTarget).toHaveBeenCalledWith(5, { kind: "node", node_id: "n-de" });
      expect(api.switchActiveProxy).toHaveBeenCalledWith("n-de", "Germany #2");
      expect(api.setSmartManualMode).not.toHaveBeenCalled();
      expect(el.querySelector(".umm-anim-row.is-winner")?.textContent).toContain("Germany #2");
    } finally {
      await act(async () => root.unmount());
      vi.unstubAllGlobals();
    }
  });

  it("восстанавливает список серверов из кэша при подключённом VPN и переключает блок статистики из шапки", async () => {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    setupConnectedMocks();
    const el = document.createElement("div");
    document.body.append(el);
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(
          <ToastProvider>
            <MobileAppV2 />
          </ToastProvider>,
        );
      });
      await act(async () => {
        await Promise.resolve();
      });

      // 0) В шапке один доступный знак Umiray (без отдельного слова "miray").
      const brand = el.querySelector<HTMLElement>(".umm-brand")!;
      const wordmark = brand.querySelector("svg.umm-brand-wordmark");
      expect(wordmark?.getAttribute("role")).toBe("img");
      expect(wordmark?.getAttribute("aria-label")).toBe("Umiray");
      expect(brand.querySelector(".umm-brand-title")).toBeNull();
      expect(wordmark?.querySelector("text")?.getAttribute("aria-hidden")).toBe("true");

      // 1) Никакого «Готов к подбору» при активном VPN — видны кэшированные серверы!
      expect(el.querySelector(".umm-shell")?.getAttribute("data-state")).toBe("connected");
      expect(el.textContent).not.toContain("Готов к подбору");
      expect(el.textContent).toContain("Finland #1");
      expect(el.textContent).toContain("Germany #2");
      expect(el.textContent).toContain("Проверено 3 ч назад");
      const refresh = el.querySelector(".umm-cache-action");
      expect(refresh?.getAttribute("aria-label")).toBe("Обновить подбор");
      expect(refresh?.querySelector("svg")).not.toBeNull();
      expect(refresh?.textContent).toBe("");
      expect(el.querySelectorAll(".umm-anim-row")).toHaveLength(1);
      expect(el.querySelector(".umm-anim-row .umm-svc-ic.is-ok")).toBeNull();

      // 2) Кнопка статистики находится в шапке ЛЕВЕЕ кнопки обновления.
      const actions = Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-header-actions button"));
      expect(actions.length).toBe(3);
      expect(actions[0].getAttribute("aria-label")).toBe("Статистика подключений");
      expect(actions[1].getAttribute("aria-label")).toBe("Обновить серверы");
      expect(actions[2].getAttribute("aria-label")).toBe("Добавить профиль");

      // 3) Клик по статистике открывает полноэкранную статистику (700 ч + полоса Rx/Tx + По серверам).
      await act(async () => {
        actions[0].click();
      });
      expect(el.querySelector(".umm-stats-view")).not.toBeNull();
      expect(el.textContent).toContain("Статистика");
      expect(el.textContent).toContain("700:00:00");
      expect(el.textContent).toContain("720 ч");
      expect(el.textContent).toContain("По серверам");
      expect(el.querySelector(".umm-stats-split-bar")).not.toBeNull();
      expect(el.querySelector(".umm-stats-bar-rx")).not.toBeNull();
      expect(el.querySelector(".umm-stats-bar-tx")).not.toBeNull();
      expect(el.querySelector(".umm-anim-list")).toBeNull();
      expect(el.querySelector(".umm-network-stage")).toBeNull();

      // Переключатель «Недавние» ↔ «По серверам».
      const toggleBtn = el.querySelector<HTMLButtonElement>(".umm-stats-toggle-btn")!;
      expect(toggleBtn.textContent).toBe("Недавние");
      await act(async () => { toggleBtn.click(); });
      expect(el.querySelector(".umm-stats-section-title")?.textContent).not.toBeNull();
      expect(toggleBtn.textContent).toBe("По серверам");

      // 4) Повторный клик по кнопке статистики возвращает экран серверов.
      await act(async () => {
        actions[0].click();
      });
      expect(el.querySelector(".umm-anim-list")).not.toBeNull();

      // 5) Открываем статистику снова и нажимаем Обновить — автовозврат к серверам!
      await act(async () => {
        actions[0].click();
      });
      expect(el.querySelector(".umm-anim-list")).toBeNull();
      await act(async () => {
        actions[1].click();
      });
      expect(el.querySelector(".umm-anim-list")).not.toBeNull();

      // 6) Открываем статистику и нажимаем кнопку «← К серверам», затем отключаем VPN — переход в hero-center!
      await act(async () => {
        actions[0].click();
      });
      expect(el.querySelector(".umm-anim-list")).toBeNull();
      await act(async () => {
        el.querySelector<HTMLButtonElement>(".umm-stats-back")!.click();
      });
      expect(el.querySelector(".umm-anim-list")).not.toBeNull();
      const powerBtn = el.querySelector<HTMLButtonElement>(".umm-power-row")!;
      await act(async () => {
        powerBtn.click();
      });
      expect(el.querySelector(".umm-shell")?.getAttribute("data-state")).toBe("disconnected");
      expect(el.querySelector(".umm-shell")?.getAttribute("data-view-mode")).toBe("hero-center");
      expect(el.querySelector(".umm-hero-title")?.textContent).toBe("Подключить");
      expect(el.textContent).not.toContain("По серверам");
    } finally {
      await act(async () => {
        root.unmount();
      });
      el.remove();
      vi.unstubAllGlobals();
    }
  });

  it("переводит фон сразу в disconnected при отключении без вспышки connecting и откатывает при ошибке", async () => {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap } = setupConnectedMocks();
    let resolveDisconnect!: (snap: api.ServiceSnapshot) => void;
    let rejectDisconnect!: (err: Error) => void;
    vi.mocked(api.disconnectVpn)
      .mockImplementationOnce(() => new Promise((res) => { resolveDisconnect = res; }))
      .mockImplementationOnce(() => new Promise((_, rej) => { rejectDisconnect = rej; }));
    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      const shell = el.querySelector<HTMLElement>(".umm-shell")!;
      const powerBtn = el.querySelector<HTMLButtonElement>(".umm-power-row")!;
      expect(shell.dataset.state).toBe("connected");

      await act(async () => { powerBtn.click(); });
      expect(shell.dataset.state).toBe("disconnected");
      expect(shell.dataset.viewMode).toBe("hero-center");
      expect(shell.dataset.disconnecting).toBe("1");
      expect(shell.querySelector(".umm-hero-title")?.textContent).toBe("Отключение…");
      expect(shell.querySelector(".umm-split-srv")).toBeNull();
      expect(shell.querySelector(".umm-split-time")).toBeNull();

      await act(async () => {
        resolveDisconnect({ ...connectedSnap, connection: { state: "disconnected" } });
      });
      expect(shell.dataset.state).toBe("disconnected");
      expect(shell.dataset.disconnecting).toBe("0");
      expect(shell.dataset.viewMode).toBe("hero-center");
      expect(shell.querySelector(".umm-hero-title")?.textContent).toBe("Подключить");

      // Ошибка disconnectVpn возвращает визуальное состояние connected.
      vi.mocked(api.connectVpn).mockResolvedValueOnce(connectedSnap);
      await act(async () => { powerBtn.click(); });
      expect(shell.dataset.state).toBe("connected");
      await act(async () => { powerBtn.click(); });
      expect(shell.dataset.state).toBe("disconnected");
      await act(async () => { rejectDisconnect(new Error("stop failed")); });
      expect(shell.dataset.state).toBe("connected");
    } finally {
      await act(async () => root.unmount());
      vi.unstubAllGlobals();
    }
  });

  it("упорядочивает вкладку маршрутизации в обоих режимах (Proxy и Direct) и открывает выбор приложений", async () => {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    setupConnectedMocks();
    vi.mocked(api.getExcludedApps).mockImplementation(async (m) =>
      m === "vpn" ? ["com.example.vpn"] : ["com.example.a", "com.example.b"],
    );
    vi.mocked(api.listInstalledApps).mockResolvedValue([]);

    for (const defaultDirect of [false, true]) {
      vi.mocked(api.getMobileRouting).mockResolvedValue({
        adblock: true,
        ru_direct: true,
        lan_direct: true,
        default_direct: defaultDirect,
        categories: {},
      });
      const el = document.createElement("div");
      const root = createRoot(el);
      try {
        await act(async () => {
          root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
        });
        const tabs = Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-b-tab"));
        await act(async () => { tabs[1].click(); });

        const order = Array.from(el.querySelectorAll<HTMLElement>("[data-route-section]")).map(
          (node) => node.dataset.routeSection,
        );
        expect(order).toEqual(["quick", "apps", "categories", "default-traffic"]);

        const appsBlock = el.querySelector<HTMLElement>('[data-route-section="apps"]')!;
        expect(appsBlock.textContent).toContain(
          defaultDirect ? "Через VPN приложений: 1" : "Исключено приложений: 2",
        );

        const defaultBlock = el.querySelector<HTMLElement>('[data-route-section="default-traffic"]')!;
        if (defaultDirect) {
          expect(defaultBlock.textContent).toContain("выбранные выше категории и приложения");
        }

        await act(async () => { appsBlock.querySelector<HTMLButtonElement>("button")!.click(); });
        expect(el.querySelector(".umm-sheet-apps")).not.toBeNull();
      } finally {
        await act(async () => root.unmount());
      }
    }
    vi.unstubAllGlobals();
  });

  it("ждёт ответа счётчиков трафика и приостанавливает опрос вне экрана сети", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    setupConnectedMocks();
    const traffic = vi.mocked(api.getTrafficStats).mockClear();
    traffic.mockImplementationOnce(() => new Promise(() => {}));
    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => { root.render(<ToastProvider><MobileAppV2 /></ToastProvider>); });
      await act(async () => { vi.advanceTimersByTime(2200); });
      expect(traffic).toHaveBeenCalledTimes(1);
      const tabs = el.querySelectorAll<HTMLButtonElement>(".umm-b-tab");
      await act(async () => { tabs[1].click(); });
      await act(async () => { vi.advanceTimersByTime(2200); });
      expect(traffic).toHaveBeenCalledTimes(1);
      await act(async () => { tabs[0].click(); });
      expect(traffic).toHaveBeenCalledTimes(2);
    } finally {
      await act(async () => root.unmount());
      vi.useRealTimers();
      vi.unstubAllGlobals();
    }
  });

  it("позволяет быстро переключать финалистов Smart (A -> B -> C) во время measuring_winner и останавливает опрос на idle", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap, smartState } = setupConnectedMocks();
    const nodes: api.RedactedNodeView[] = [
      { id: "n-a", source_id: "s1", name: "Node A", display_name: "Node A", protocol: "vless" },
      { id: "n-b", source_id: "s1", name: "Node B", display_name: "Node B", protocol: "vless" },
      { id: "n-c", source_id: "s1", name: "Node C", display_name: "Node C", protocol: "vless" },
    ];
    vi.mocked(api.listNodes).mockResolvedValue(nodes);
    const ranked = (id: string, winnerKbps: number | null) =>
      nodes.map((n) => ({
        node_id: n.id,
        ping_ms: 40,
        speed_kbps: 4500,
        winner_speed_kbps: n.id === id ? winnerKbps : null,
        transfer_64k_ms: 420,
        transfer_256k_ms: null,
        ready_count: 2,
        sample_count: 2,
        services_passed: 2,
        services_total: 2,
        last_outcome: "ready" as const,
        tg_ok: true,
        yt_ok: true,
        ig_ok: null,
        openai_ok: null,
        cf_ok: null,
        admitted: true,
        finalist: true,
      }));
    let currentSnap: api.ServiceSnapshot = { ...connectedSnap, active_target: { kind: "node", node_id: "n-a" }, revision: 5 };
    let currentState: api.SmartStateView = {
      ...smartState,
      active_node_id: "n-a",
      phase: "idle",
      phase_label: "",
      ranked_nodes: ranked("n-a", 40_000),
    };
    vi.mocked(api.initialSnapshot).mockImplementation(async () => currentSnap);
    vi.mocked(api.getSmartState).mockImplementation(async () => currentState);
    vi.mocked(api.selectTarget).mockImplementation(async (_rev, target) => {
      const nid = target && target.kind === "node" ? target.node_id : "n-a";
      currentSnap = { ...currentSnap, active_target: { kind: "node", node_id: nid }, revision: Number(currentSnap.revision) + 1 };
      return currentSnap;
    });
    vi.mocked(api.switchActiveProxy).mockImplementation(async (nodeId) => {
      currentState = {
        ...currentState,
        active_node_id: nodeId,
        phase: "measuring_winner",
        phase_label: "скорость выбранного сервера · 4 МиБ…",
        ranked_nodes: ranked(nodeId, null),
      };
      return true;
    });

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => { root.render(<ToastProvider><MobileAppV2 /></ToastProvider>); });
      await act(async () => { await Promise.resolve(); });

      const rows = () => Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-anim-row"));
      expect(rows().length).toBe(3);

      // Выбираем B -> сразу measuring_winner, но C НЕ заблокирован!
      await act(async () => { rows().find((r) => r.textContent?.includes("Node B"))!.click(); });
      expect(el.querySelector(".umm-phase-inline")?.textContent).toContain("4 МиБ");
      const btnC = rows().find((r) => r.textContent?.includes("Node C"))!;
      expect(btnC.disabled).toBe(false);

      // Быстро переключаем на C во время замера B
      await act(async () => { btnC.click(); });
      expect(api.switchActiveProxy).toHaveBeenLastCalledWith("n-c", "Node C");

      // Завершаем замер C: опрос 500мс обновляет скорость и останавливается на idle
      currentState = {
        ...currentState,
        active_node_id: "n-c",
        phase: "idle",
        phase_label: "",
        ranked_nodes: ranked("n-c", 52_000),
      };
      await act(async () => { vi.advanceTimersByTime(550); });
      await act(async () => { await Promise.resolve(); });
      expect(el.querySelector(".umm-phase-inline")).toBeNull();
      const callsAtIdle = vi.mocked(api.getSmartState).mock.calls.length;
      await act(async () => { vi.advanceTimersByTime(1500); });
      expect(vi.mocked(api.getSmartState).mock.calls.length).toBe(callsAtIdle);
    } finally {
      await act(async () => root.unmount());
      vi.useRealTimers();
      vi.unstubAllGlobals();
    }
  });

  it("показывает единый HTTPS-пинг без подмены на Повтор, группирует иконки сервисов и не прыгает по высоте и порядку", async () => {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { cache, connectedSnap, smartState } = setupConnectedMocks();
    const listNodes = [
      { id: "n-a", name: "Finland #1", display_name: "Finland #1", protocol: "vless" },
      { id: "n-b", name: "Germany #2", display_name: "Germany #2", protocol: "trojan" },
      { id: "n-c", name: "Sweden #3", display_name: "Sweden #3", protocol: "vless" },
    ];
    vi.mocked(api.initialSnapshot).mockResolvedValue({
      ...connectedSnap,
      active_target: { kind: "node", node_id: "n-a" },
      nodes_count: 3,
    });
    vi.mocked(api.listNodes).mockResolvedValue(listNodes);
    vi.mocked(api.getSmartPoolCache).mockResolvedValue({ ...cache, nodes: [] });
    vi.mocked(api.getSmartSettings).mockResolvedValue({
      ...api.DEFAULT_MOBILE_SMART_SETTINGS,
      sub_auto_update_enabled: false,
      check_telegram: true,
      check_youtube: true,
      check_instagram: false,
      check_openai: false,
      check_cloudflare: false,
    });

    const nodeView = (
      node_id: string,
      ping_ms: number,
      extra: Partial<api.SmartNodeView> = {},
    ): api.SmartNodeView => ({
      node_id,
      ping_ms,
      repeat_first_byte_ms: node_id === "n-a" ? 81 : null,
      transfer_64k_ms: 420,
      transfer_256k_ms: null,
      speed_kbps: null,
      winner_speed_kbps: null,
      last_outcome: "ready",
      ready_count: 2,
      sample_count: 2,
      services_passed: 0,
      services_total: 2,
      tg_ok: null,
      yt_ok: null,
      ig_ok: null,
      openai_ok: null,
      cf_ok: null,
      admitted: true,
      finalist: true,
      ...extra,
    });

    // 1) Проверяем отсутствие подмены HTTPS на Повтор, скрытие частичных иконок в enhanced_checks
    //    и постоянный шаг высоты строк (4.5em = 4.125em + 0.375em).
    vi.mocked(api.getSmartState).mockResolvedValue({
      ...smartState,
      phase: "enhanced_checks",
      phase_label: "проверка финалистов…",
      run_id: 2,
      active_node_id: "n-a",
      ranked_nodes: [
        nodeView("n-b", 120, { tg_ok: true, yt_ok: true }),
        nodeView("n-a", 233, { tg_ok: true, yt_ok: null }),
        nodeView("n-c", 180),
      ],
    });

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      await act(async () => { await Promise.resolve(); });

      const rows = Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-anim-row"));
      expect(rows).toHaveLength(3);
      // Активный узел n-a закреплён на 1-й позиции даже во время подбора.
      expect(rows.map((r) => r.textContent)).toEqual([
        expect.stringContaining("Finland #1"),
        expect.stringContaining("Germany #2"),
        expect.stringContaining("Sweden #3"),
      ]);
      // Никакой подмены на «Повтор 81 мс» — показывается первичный HTTPS-пинг (без капса HTTPS в тексте, но с aria-label).
      expect(rows[0].textContent).toContain("233 мс");
      expect(rows[0].textContent).not.toContain("HTTPS");
      expect(rows[0].querySelector(".umm-ping-pill")?.getAttribute("aria-label")).toBe("HTTPS 233 мс");
      expect(rows[0].textContent).not.toContain("Повтор");
      // У n-a во время enhanced_checks ответил только Telegram (yt_ok === null) — иконки не мигают по одной.
      expect(rows[0].querySelectorAll(".umm-svc-ic.is-ok")).toHaveLength(0);
      // У n-b все включённые проверки (tg + yt) завершены — группа иконок показана сразу.
      expect(rows[1].querySelectorAll(".umm-svc-ic.is-ok")).toHaveLength(2);
      // Постоянный шаг высоты между соседними строками (4.5em) + зазор под разделитель активного (0.625em).
      expect(rows.map((r) => r.style.transform)).toEqual([
        "translate3d(0, 0em, 0)",
        "translate3d(0, 5.125em, 0)",
        "translate3d(0, 9.625em, 0)",
      ]);
    } finally {
      await act(async () => root.unmount());
      vi.unstubAllGlobals();
    }
  });

  it("показывает Экран 1 (пустое состояние без кнопок справа) и открывает Экран 2 и помощь", async () => {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap } = setupConnectedMocks();
    vi.mocked(api.initialSnapshot).mockResolvedValueOnce({ ...connectedSnap, connection: { state: "disconnected" } });
    vi.mocked(api.listNodes).mockResolvedValueOnce([]);
    vi.mocked(api.listSources).mockResolvedValueOnce([]);
    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => { root.render(<ToastProvider><MobileAppV2 /></ToastProvider>); });
      expect(el.querySelector(".umm-shell")?.getAttribute("data-view-mode")).toBe("empty");
      expect(el.querySelector(".umm-header-actions")).toBeNull();
      expect(el.querySelector(".umm-empty-title")?.textContent).toBe("Добавить профиль");
      expect(el.querySelector(".umm-empty-orb")).not.toBeNull();
      expect(el.querySelector(".umm-empty-help-link")?.textContent).toBe("Где взять профиль?");

      await act(async () => { el.querySelector<HTMLButtonElement>(".umm-empty-help-link")!.click(); });
      expect(el.querySelector(".umm-sheet-title")?.textContent).toBe("Где взять профиль?");
      await act(async () => { el.querySelector<HTMLButtonElement>(".umm-cta-btn")!.click(); });
      expect(el.querySelector(".umm-sheet-title")?.textContent).toBe("Добавить профиль");
      expect(el.textContent).toContain("Из буфера");
      expect(el.textContent).toContain("QR-код");
      expect(el.textContent).toContain("Ссылка или ключ");
      expect(el.textContent).toContain("Название");
      expect(el.querySelector(".umm-cta-btn")?.textContent).toBe("Добавить");
    } finally {
      await act(async () => root.unmount());
      vi.unstubAllGlobals();
    }
  });

  it("показывает в отключённом состоянии центрированный орб с «Подключить» и плавно раскрывает статус при подключении", async () => {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap } = setupConnectedMocks();
    vi.mocked(api.initialSnapshot).mockResolvedValueOnce({ ...connectedSnap, connection: { state: "disconnected" } });
    vi.mocked(api.connectVpn).mockResolvedValue(connectedSnap);
    vi.mocked(api.refreshAllSubscriptions).mockImplementation(() => new Promise(() => {}));
    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => { root.render(<ToastProvider><MobileAppV2 /></ToastProvider>); });
      const shell = el.querySelector<HTMLElement>(".umm-shell")!;
      const powerBtn = el.querySelector<HTMLButtonElement>(".umm-power-row")!;
      expect(shell.dataset.viewMode).toBe("hero-center");
      expect(el.querySelector(".umm-hero-title")?.textContent).toBe("Подключить");
      expect(el.querySelectorAll(".umm-sat")).toHaveLength(2);
      expect(el.querySelectorAll(".umm-link-line")).toHaveLength(2);

      await act(async () => { powerBtn.click(); });
      expect(shell.dataset.viewMode).toBe("expanded");
      expect(el.querySelector(".umm-hero-status .umm-srv-main")?.textContent).toBe("Finland #1");
      expect(el.querySelector(".umm-hero-status .umm-srv-proto")?.textContent).toBe("vless");
      expect(el.querySelector(".umm-hero-status .umm-split-time")).not.toBeNull();
    } finally {
      await act(async () => root.unmount());
      vi.unstubAllGlobals();
    }
  });
});

describe("Clipboard autofill", () => {
  const url = "https://example.org/subscription";
  const uri = "vless://example.org#Clipboard";

  function enterText(field: HTMLTextAreaElement, value: string) {
    Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!.call(field, value);
    field.dispatchEvent(new Event("input", { bubbles: true }));
  }

  async function withAddSheet(
    run: (controls: {
      el: HTMLDivElement;
      open: () => Promise<void>;
      close: () => Promise<void>;
      input: () => HTMLTextAreaElement;
      name: () => HTMLInputElement;
    }) => Promise<void>,
    configure: (fixture: ReturnType<typeof setupConnectedMocks>) => void = () => {},
  ) {
    configure(setupConnectedMocks());
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const el = document.createElement("div");
    document.body.append(el);
    const root = createRoot(el);
    const open = async () => {
      await act(async () => {
        el.querySelector<HTMLButtonElement>(`[aria-label="${t("Add profile", undefined, "ru")}"]`)!.click();
      });
    };
    const close = async () => {
      await act(async () => {
        el.querySelector<HTMLButtonElement>(`.umm-sheet-add [aria-label="${t("Close", undefined, "ru")}"]`)!.click();
      });
    };
    try {
      await act(async () => {
        root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      await run({
        el, open, close,
        input: () => el.querySelector<HTMLTextAreaElement>(".umm-sheet-add textarea")!,
        name: () => el.querySelector<HTMLInputElement>(".umm-sheet-add input")!,
      });
    } finally {
      await act(async () => root.unmount());
      el.remove();
      vi.unstubAllGlobals();
    }
  }

  it("reads on explicit open and fills again after the clipboard changes", async () => {
    const read = vi.mocked(api.readClipboard).mockReset().mockResolvedValue(url);
    const preview = vi.mocked(api.previewClipboardImport).mockReset()
      .mockResolvedValue({ kind: "url", added: 1, existing: 0 });
    await withAddSheet(async ({ open, close, input, name }) => {
      expect(read).not.toHaveBeenCalled();
      await open();
      await act(async () => vi.waitFor(() => expect(preview).toHaveBeenCalledWith(url)));
      expect(read).toHaveBeenCalledExactlyOnceWith({ automatic: true });
      expect(input().value).toBe(url);
      expect(name().value).toBe("example.org");

      await close();
      await open();
      expect(input().value).toBe("");
      expect(name().value).toBe("");

      await close();
      read.mockResolvedValueOnce("plain text");
      await open();
      expect(input().value).toBe("");
      await close();

      preview.mockClear();
      await open();
      await act(async () => vi.waitFor(() => expect(preview).toHaveBeenCalledExactlyOnceWith(url)));
      expect(input().value).toBe(url);
    });
  });

  it("skips duplicates and leaves the manual paste action available", async () => {
    const read = vi.mocked(api.readClipboard).mockReset().mockResolvedValue(uri);
    const preview = vi.mocked(api.previewClipboardImport).mockReset()
      .mockResolvedValue({ kind: "nodes", added: 0, existing: 1 });
    await withAddSheet(async ({ el, open, input }) => {
      await open();
      await act(async () => vi.waitFor(() => expect(preview).toHaveBeenCalledExactlyOnceWith(uri)));
      expect(input().value).toBe("");
      await act(async () => el.querySelector<HTMLButtonElement>(".umm-add-tile")!.click());
      expect(read).toHaveBeenLastCalledWith();
      expect(input().value).toBe(uri);
    });
  });

  it("keeps edited input as a draft and clears the suggested name", async () => {
    const read = vi.mocked(api.readClipboard).mockReset().mockResolvedValue(uri);
    const preview = vi.mocked(api.previewClipboardImport).mockReset()
      .mockResolvedValue({ kind: "nodes", added: 1, existing: 0 });
    await withAddSheet(async ({ open, close, input, name }) => {
      await open();
      await act(async () => vi.waitFor(() => expect(preview).toHaveBeenCalledExactlyOnceWith(uri)));
      expect(name().value).toBe("Clipboard");
      await act(async () => enterText(input(), url));
      await close();
      await open();
      expect(input().value).toBe(url);
      expect(name().value).toBe("");
      expect(read).toHaveBeenCalledTimes(1);
    });
  });

  it("submits a mixed node list through the deduplicating import", async () => {
    const list = `${uri}\nss://example.net`;
    const preview = vi.mocked(api.previewClipboardImport).mockReset()
      .mockResolvedValue({ kind: "nodes", added: 1, existing: 1 });
    vi.mocked(api.readClipboard).mockReset().mockResolvedValue(list);
    const result = setupConnectedMocks().connectedSnap;
    const commit = vi.mocked(api.importClipboardNodes).mockReset()
      .mockResolvedValue({ snapshot: result, added: 1, existing: 1 });
    await withAddSheet(async ({ el, open }) => {
      await open();
      await act(async () => vi.waitFor(() => expect(preview).toHaveBeenCalledExactlyOnceWith(list)));
      await act(async () => el.querySelector<HTMLButtonElement>(".umm-sheet-add .umm-cta-btn")!.click());
      expect(commit).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
        expectedRevision: result.revision,
        sourceName: t("Imported links", undefined, "ru"),
        rawPayload: list,
      }));
      expect(el.querySelector(".umm-sheet-add")).toBeNull();
    });
  });

  it("fetches new subscription URLs through the regular subscription path", async () => {
    const preview = vi.mocked(api.previewClipboardImport).mockReset()
      .mockResolvedValue({ kind: "url", added: 1, existing: 0 });
    vi.mocked(api.readClipboard).mockReset().mockResolvedValue(url);
    const snapshot = setupConnectedMocks().connectedSnap;
    const fetch = vi.mocked(api.fetchSubscriptionUrl).mockReset()
      .mockResolvedValue({ snapshot, added: 2, updated: 0, removed: 0, not_modified: false, transport: "direct" });
    await withAddSheet(async ({ el, open }) => {
      await open();
      await act(async () => vi.waitFor(() => expect(preview).toHaveBeenCalledExactlyOnceWith(url)));
      await act(async () => el.querySelector<HTMLButtonElement>(".umm-sheet-add .umm-cta-btn")!.click());
      expect(fetch).toHaveBeenCalledExactlyOnceWith(snapshot.revision, expect.any(String), "", url);
      expect(el.querySelector(".umm-sheet-add")).toBeNull();
    });
  });

  it("previews a pending deep link on mount and the next one on the native signal", async () => {
    const take = vi.mocked(api.takePendingImport).mockReset()
      .mockResolvedValue(null)
      .mockResolvedValueOnce({ text: url, name: "Team VPN", error: null });
    const fetch = vi.mocked(api.fetchSubscriptionUrl).mockReset();
    await withAddSheet(async ({ close, input, name }) => {
      expect(input().value).toBe(url);
      expect(name().value).toBe("Team VPN");
      expect(fetch).not.toHaveBeenCalled();

      await close();
      take.mockResolvedValueOnce({ text: uri, name: null, error: null });
      await act(async () => window.dispatchEvent(new Event("umiray:pending-import")));
      expect(input().value).toBe(uri);
      expect(name().value).toBe("Clipboard");
      expect(fetch).not.toHaveBeenCalled();
    });
  });

  it("previews a selected local configuration and keeps the sheet open on a safe error", async () => {
    vi.mocked(api.readClipboard).mockReset().mockResolvedValue("");
    const config = '{"outbounds":[]}';
    const pick = vi.mocked(api.pickImportFile).mockReset()
      .mockResolvedValueOnce({ cancelled: false, text: config })
      .mockResolvedValueOnce({ cancelled: false, error: "payload_too_large" });
    await withAddSheet(async ({ el, open, input }) => {
      await open();
      const button = Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-add-tile"))
        .find((tile) => tile.textContent === t("From file", undefined, "ru"))!;
      await act(async () => button.click());
      expect(input().value).toBe(config);
      await act(async () => button.click());
      expect(pick).toHaveBeenCalledTimes(2);
      expect(input().value).toBe(config);
      expect(document.body.textContent).toContain(t("The imported data exceeds the size limit", undefined, "ru"));
    });
  });

  it("cancels a pending connection and ignores the stale connect reply", async () => {
    let finishConnect: (snapshot: api.ServiceSnapshot) => void = () => {};
    let connectedSnapshot: api.ServiceSnapshot;
    const connect = vi.mocked(api.connectVpn).mockReset()
      .mockImplementationOnce(() => new Promise((resolve) => { finishConnect = resolve; }));
    const cancel = vi.mocked(api.cancelConnectVpn).mockReset().mockResolvedValue(undefined);
    await withAddSheet(async ({ el }) => {
      const power = el.querySelector<HTMLButtonElement>(".umm-power-row")!;
      await act(async () => power.click());
      expect(connect).toHaveBeenCalledTimes(1);
      expect(power.getAttribute("aria-label")).toBe(t("Cancel VPN connection", undefined, "ru"));
      await act(async () => power.click());
      expect(cancel).toHaveBeenCalledTimes(1);
      await act(async () => finishConnect(connectedSnapshot));
      expect(power.getAttribute("aria-label")).toBe(t("Connect VPN", undefined, "ru"));
    }, ({ connectedSnap, smartState }) => {
      connectedSnapshot = connectedSnap;
      vi.mocked(api.initialSnapshot).mockResolvedValue({ ...connectedSnap, connection: { state: "disconnected" } });
      vi.mocked(api.getSmartState).mockResolvedValue({ ...smartState, connected: false });
    });
  });

  it("requires explicit confirmation before deleting a subscription", async () => {
    const remove = vi.mocked(api.deleteSource).mockReset();
    await withAddSheet(async ({ el }) => {
      const settings = Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-b-tab"))
        .find((button) => button.textContent === t("Settings", undefined, "ru"))!;
      await act(async () => settings.click());
      const trash = el.querySelector<HTMLButtonElement>(".umm-trash-btn")!;
      await act(async () => trash.click());
      expect(remove).not.toHaveBeenCalled();
      expect(el.textContent).toContain(t("Delete this subscription and its servers?", undefined, "ru"));
      const confirm = Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-link-btn"))
        .find((button) => button.textContent === t("Confirm", undefined, "ru"))!;
      await act(async () => confirm.click());
      expect(remove).toHaveBeenCalledExactlyOnceWith(5, "s1");
    }, ({ connectedSnap }) => {
      remove.mockResolvedValue(connectedSnap);
    });
  });

  it.each(["close", "qr", "paste", "type"])(
    "%s invalidates pending autofill",
    async (action) => {
      let resolvePreview: (value: api.ClipboardImportPreview) => void = () => {};
      const preview = vi.mocked(api.previewClipboardImport).mockReset().mockImplementation(
        () => new Promise((resolve) => { resolvePreview = resolve; }),
      );
      vi.mocked(api.readClipboard).mockReset().mockResolvedValueOnce(uri).mockResolvedValue(url);
      vi.mocked(api.scanQrCode).mockReset().mockResolvedValue({ cancelled: false, text: url });
      await withAddSheet(async ({ el, open, close, input }) => {
        await open();
        await act(async () => vi.waitFor(() => expect(preview).toHaveBeenCalledExactlyOnceWith(uri)));
        if (action === "close") {
          await close();
        } else if (action === "type") {
          await act(async () => {
            enterText(input(), url);
          });
        } else {
          const button = Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-add-tile"))
            .find((tile) => tile.textContent === (action === "qr" ? t("QR code", undefined, "ru") : t("Paste from clipboard", undefined, "ru")))!;
          await act(async () => button.click());
        }
        await act(async () => resolvePreview({ kind: "nodes", added: 1, existing: 0 }));
        if (action === "close") {
          expect(input()).toBeNull();
        } else {
          expect(input().value).toBe(url);
        }
      });
    },
  );
});
