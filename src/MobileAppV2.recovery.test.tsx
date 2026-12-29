// @vitest-environment happy-dom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { ToastProvider } from "rootik";
import { afterEach, describe, expect, it, vi } from "vitest";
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
    setMobileRouting: vi.fn(),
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

function setVisibility(state: "visible" | "hidden") {
  Object.defineProperty(document, "visibilityState", {
    configurable: true,
    get: () => state,
  });
  document.dispatchEvent(new Event("visibilitychange"));
}

function emitVpnState(state: api.VpnServiceState) {
  window.dispatchEvent(new CustomEvent("umiray:vpn-state", { detail: state }));
}

function makeSnapshots() {
  const base: api.ServiceSnapshot = {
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
  const errorSnap: api.ServiceSnapshot = {
    ...base,
    connection: { state: "error", message: "Ожидание физической сети" },
  };
  const disconnectedSnap: api.ServiceSnapshot = {
    ...base,
    connection: { state: "disconnected" },
  };
  return { connectedSnap: base, errorSnap, disconnectedSnap };
}

function makeFreshCache(): api.SmartPoolCache {
  const now = Date.now();
  return {
    version: 1,
    service_session: 1,
    service_network: 1,
    service_run: 1,
    updated_at_ms: now,
    network_key: "wifi:wlan0:home",
    network_kind: "wifi",
    active_node_id: "n-fi",
    nodes: [
      {
        node_id: "n-fi",
        ping_ms: 40,
        speed_kbps: 20_000,
        transfer_64k_ms: 400,
        last_outcome: "ready",
        tg_ok: true,
        yt_ok: true,
        ig_ok: null,
        openai_ok: null,
        cf_ok: null,
        admitted: true,
        finalist: true,
        checked_at_ms: now,
      },
      {
        node_id: "n-de",
        ping_ms: 55,
        speed_kbps: 18_000,
        transfer_64k_ms: 450,
        last_outcome: "ready",
        tg_ok: true,
        yt_ok: true,
        ig_ok: null,
        openai_ok: null,
        cf_ok: null,
        admitted: true,
        finalist: true,
        checked_at_ms: now,
      },
    ],
    manual_pings: {},
    manual_pings_updated_at_ms: now,
  };
}

function setupBaseMocks() {
  const now = Date.now();
  const snaps = makeSnapshots();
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
    ranked_nodes: [],
  };

  vi.mocked(api.appMeta).mockResolvedValue({
    is_dev: true,
    app_name: "umiray-dev",
    version: "2.0.0",
    service_socket: "android://umiray",
    service_connected: true,
  });
  vi.mocked(api.initialSnapshot).mockResolvedValue(snaps.connectedSnap);
  vi.mocked(api.refreshAllSubscriptions).mockResolvedValue({
    snapshot: snaps.connectedSnap,
    failed: [],
    refreshed: 0,
    not_modified: 1,
  });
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
  vi.mocked(api.setMobileRouting).mockResolvedValue({
    snapshot: snaps.connectedSnap,
    routing: { adblock: true, ru_direct: true, lan_direct: true, default_direct: false, categories: {} },
  });
  vi.mocked(api.getSettings).mockResolvedValue(null as unknown as api.SettingsBundle);
  vi.mocked(api.getExcludedApps).mockResolvedValue([]);
  vi.mocked(api.getSmartSettings).mockResolvedValue({
    ...api.DEFAULT_MOBILE_SMART_SETTINGS,
    sub_auto_update_enabled: false,
  });
  vi.mocked(api.getDnsState).mockResolvedValue({ ...api.EMPTY_MOBILE_DNS_STATE });
  vi.mocked(api.getDeviceIdentity).mockResolvedValue(null);
  vi.mocked(api.getSmartState).mockResolvedValue(smartState);
  vi.mocked(api.getSmartPoolCache).mockResolvedValue({ ...api.EMPTY_SMART_POOL_CACHE });
  vi.mocked(api.getVpnStats).mockResolvedValue({ ...api.EMPTY_VPN_STATS });
  vi.mocked(api.getTrafficStats).mockResolvedValue({
    rx_bytes: 1024,
    tx_bytes: 512,
    connected_since_ms: now - 5000,
    is_running: true,
    service_state: "connected",
    session_rx_bytes: 1024,
    session_tx_bytes: 512,
    session_duration_ms: 5000,
    total_connected_ms: 5000,
  });
  vi.mocked(api.disconnectVpn).mockResolvedValue(snaps.disconnectedSnap);
  vi.mocked(api.cancelConnectVpn).mockResolvedValue(undefined);
  vi.mocked(api.flushStatsCheckpoint).mockResolvedValue(true);

  return { ...snaps, smartState };
}

describe("MobileAppV2 background VPN recovery sync", () => {
  afterEach(() => {
    setVisibility("visible");
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.resetAllMocks();
  });

  it("переходит connected -> recovering (опрос раз в 2 с, «Восстановление…») -> connected", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap, errorSnap } = setupBaseMocks();
    let currentTraffic: api.TrafficStatsSnapshot = {
      rx_bytes: 1024,
      tx_bytes: 512,
      connected_since_ms: Date.now() - 5000,
      is_running: true,
      service_state: "connected",
      session_rx_bytes: 1024,
      session_tx_bytes: 512,
      session_duration_ms: 5000,
    };
    let currentSnap: api.ServiceSnapshot = connectedSnap;
    vi.mocked(api.getTrafficStats).mockImplementation(async () => currentTraffic);
    vi.mocked(api.initialSnapshot).mockImplementation(async () => currentSnap);

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      const shell = el.querySelector<HTMLElement>(".umm-shell")!;
      expect(shell.dataset.state).toBe("connected");
      expect(shell.dataset.recovering).toBe("0");

      currentTraffic = {
        rx_bytes: 0,
        tx_bytes: 0,
        connected_since_ms: 0,
        is_running: false,
        service_state: "recovering",
      };
      currentSnap = errorSnap;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1050);
      });

      expect(shell.dataset.state).toBe("connecting");
      expect(shell.dataset.recovering).toBe("1");
      expect(shell.querySelector(".umm-hero-title")?.textContent).toBe("Восстановление…");
      expect(shell.querySelector(".umm-error-line")).toBeNull();

      const tabs = el.querySelectorAll<HTMLButtonElement>(".umm-b-tab");
      await act(async () => {
        tabs[1].click();
      });

      const callsAtEnter = vi.mocked(api.getTrafficStats).mock.calls.length;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1100);
      });
      expect(vi.mocked(api.getTrafficStats).mock.calls.length).toBe(callsAtEnter);

      await act(async () => {
        await vi.advanceTimersByTimeAsync(1000);
      });
      expect(vi.mocked(api.getTrafficStats).mock.calls.length).toBe(callsAtEnter + 1);
      expect(shell.dataset.recovering).toBe("1");

      currentTraffic = {
        rx_bytes: 4096,
        tx_bytes: 2048,
        connected_since_ms: Date.now(),
        is_running: true,
        service_state: "connected",
        session_rx_bytes: 4096,
        session_tx_bytes: 2048,
        session_duration_ms: 1000,
      };
      currentSnap = { ...connectedSnap, revision: 6 };
      await act(async () => {
        await vi.advanceTimersByTimeAsync(2000);
      });

      expect(shell.dataset.state).toBe("connected");
      expect(shell.dataset.recovering).toBe("0");
      expect(shell.querySelector(".umm-error-line")).toBeNull();

      const callsBeforeNetworkTab = vi.mocked(api.getTrafficStats).mock.calls.length;
      await act(async () => {
        tabs[0].click();
      });
      expect(vi.mocked(api.getTrafficStats).mock.calls.length).toBe(callsBeforeNetworkTab + 1);
      expect(shell.querySelector(".umm-hero-status .umm-srv-main")?.textContent).toBe("Finland #1");
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("останавливает опрос при скрытии экрана и синхронизируется при возврате visible", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap, errorSnap } = setupBaseMocks();
    let currentTraffic: api.TrafficStatsSnapshot = {
      rx_bytes: 0,
      tx_bytes: 0,
      connected_since_ms: 0,
      is_running: false,
      service_state: "recovering",
    };
    let currentSnap: api.ServiceSnapshot = errorSnap;
    vi.mocked(api.getTrafficStats).mockImplementation(async () => currentTraffic);
    vi.mocked(api.initialSnapshot).mockImplementation(async () => currentSnap);

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      const shell = el.querySelector<HTMLElement>(".umm-shell")!;
      expect(shell.dataset.recovering).toBe("1");
      expect(shell.dataset.state).toBe("connecting");

      await act(async () => {
        setVisibility("hidden");
      });
      const callsWhenHidden = vi.mocked(api.getTrafficStats).mock.calls.length;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(10_000);
      });
      expect(vi.mocked(api.getTrafficStats).mock.calls.length).toBe(callsWhenHidden);

      await act(async () => {
        setVisibility("visible");
      });
      expect(vi.mocked(api.getTrafficStats).mock.calls.length).toBe(callsWhenHidden + 1);
      expect(shell.dataset.recovering).toBe("1");
      await act(async () => {
        await vi.advanceTimersByTimeAsync(2050);
      });
      expect(vi.mocked(api.getTrafficStats).mock.calls.length).toBe(callsWhenHidden + 2);

      await act(async () => {
        setVisibility("hidden");
      });
      currentTraffic = {
        rx_bytes: 2048,
        tx_bytes: 1024,
        connected_since_ms: Date.now(),
        is_running: true,
        service_state: "connected",
      };
      currentSnap = connectedSnap;
      const callsBeforeReturn = vi.mocked(api.getTrafficStats).mock.calls.length;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(6000);
      });
      expect(vi.mocked(api.getTrafficStats).mock.calls.length).toBe(callsBeforeReturn);

      await act(async () => {
        setVisibility("visible");
      });
      expect(shell.dataset.state).toBe("connected");
      expect(shell.dataset.recovering).toBe("0");
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("явный STOP во время recovering останавливает VPN и отбрасывает запоздалый getTrafficStats(connected)", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { errorSnap, disconnectedSnap } = setupBaseMocks();
    vi.mocked(api.initialSnapshot).mockResolvedValueOnce(errorSnap);
    vi.mocked(api.getTrafficStats).mockResolvedValueOnce({
      rx_bytes: 0,
      tx_bytes: 0,
      connected_since_ms: 0,
      is_running: false,
      service_state: "recovering",
    });

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      const shell = el.querySelector<HTMLElement>(".umm-shell")!;
      expect(shell.dataset.recovering).toBe("1");
      expect(shell.querySelector(".umm-hero-title")?.textContent).toBe("Восстановление…");

      let resolveLateTraffic!: (v: api.TrafficStatsSnapshot) => void;
      vi.mocked(api.getTrafficStats).mockImplementationOnce(
        () => new Promise((res) => { resolveLateTraffic = res; }),
      );
      await act(async () => {
        await vi.advanceTimersByTimeAsync(2050);
      });

      const initialCallsBeforeStop = vi.mocked(api.initialSnapshot).mock.calls.length;

      let resolveDisconnect!: (v: api.ServiceSnapshot) => void;
      vi.mocked(api.disconnectVpn).mockImplementationOnce(
        () => new Promise((res) => { resolveDisconnect = res; }),
      );
      await act(async () => {
        el.querySelector<HTMLButtonElement>(".umm-power-row")!.click();
      });
      expect(api.disconnectVpn).toHaveBeenCalledTimes(1);
      expect(shell.dataset.recovering).toBe("0");
      expect(shell.dataset.disconnecting).toBe("1");
      expect(shell.dataset.state).toBe("disconnected");

      await act(async () => {
        resolveDisconnect(disconnectedSnap);
      });
      expect(shell.dataset.state).toBe("disconnected");
      expect(shell.dataset.disconnecting).toBe("0");
      expect(shell.dataset.recovering).toBe("0");

      await act(async () => {
        resolveLateTraffic({
          rx_bytes: 9999,
          tx_bytes: 9999,
          connected_since_ms: Date.now(),
          is_running: true,
          service_state: "connected",
        });
      });

      expect(vi.mocked(api.initialSnapshot).mock.calls.length).toBe(initialCallsBeforeStop);
      expect(shell.dataset.state).toBe("disconnected");
      expect(shell.dataset.recovering).toBe("0");

      const callsAfterStop = vi.mocked(api.getTrafficStats).mock.calls.length;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(10_000);
      });
      expect(vi.mocked(api.getTrafficStats).mock.calls.length).toBe(callsAfterStop);
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("явный STOP во время recovering отбрасывает запоздалый initialSnapshot(connected)", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap, errorSnap, disconnectedSnap } = setupBaseMocks();
    vi.mocked(api.initialSnapshot).mockResolvedValueOnce(errorSnap);
    vi.mocked(api.getTrafficStats).mockResolvedValueOnce({
      rx_bytes: 0,
      tx_bytes: 0,
      connected_since_ms: 0,
      is_running: false,
      service_state: "recovering",
    });

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      const shell = el.querySelector<HTMLElement>(".umm-shell")!;
      expect(shell.dataset.recovering).toBe("1");

      let resolveLateSnap!: (v: api.ServiceSnapshot) => void;
      vi.mocked(api.getTrafficStats).mockResolvedValueOnce({
        rx_bytes: 100,
        tx_bytes: 50,
        connected_since_ms: Date.now(),
        is_running: true,
        service_state: "connected",
      });
      vi.mocked(api.initialSnapshot).mockImplementationOnce(
        () => new Promise((res) => { resolveLateSnap = res; }),
      );
      await act(async () => {
        await vi.advanceTimersByTimeAsync(2050);
      });

      vi.mocked(api.disconnectVpn).mockResolvedValueOnce(disconnectedSnap);
      await act(async () => {
        el.querySelector<HTMLButtonElement>(".umm-power-row")!.click();
      });
      expect(shell.dataset.state).toBe("disconnected");
      expect(shell.dataset.recovering).toBe("0");

      await act(async () => {
        resolveLateSnap(connectedSnap);
      });

      expect(shell.dataset.state).toBe("disconnected");
      expect(shell.dataset.recovering).toBe("0");
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("внешний STOP / onRevoke во время recovering (service_state=disconnected) переводит UI в disconnected и прекращает опрос", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { errorSnap, disconnectedSnap } = setupBaseMocks();
    let currentTraffic: api.TrafficStatsSnapshot = {
      rx_bytes: 0,
      tx_bytes: 0,
      connected_since_ms: 0,
      is_running: false,
      service_state: "recovering",
    };
    let currentSnap: api.ServiceSnapshot = errorSnap;
    vi.mocked(api.getTrafficStats).mockImplementation(async () => currentTraffic);
    vi.mocked(api.initialSnapshot).mockImplementation(async () => currentSnap);

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      const shell = el.querySelector<HTMLElement>(".umm-shell")!;
      expect(shell.dataset.recovering).toBe("1");
      expect(shell.dataset.state).toBe("connecting");

      currentTraffic = {
        rx_bytes: 0,
        tx_bytes: 0,
        connected_since_ms: 0,
        is_running: false,
        service_state: "disconnected",
      };
      currentSnap = disconnectedSnap;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(2050);
      });

      expect(shell.dataset.state).toBe("disconnected");
      expect(shell.dataset.recovering).toBe("0");
      expect(shell.querySelector(".umm-error-line")).toBeNull();

      const callsAfterRevoke = vi.mocked(api.getTrafficStats).mock.calls.length;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(10_000);
      });
      expect(vi.mocked(api.getTrafficStats).mock.calls.length).toBe(callsAfterRevoke);
    } finally {
      await act(async () => root.unmount());
    }
  });

  // --- Регрессионные тесты по аудиту Astra (раунд 1) ---

  it("Astra #1: внешний CONNECTING через push umiray:vpn-state (плитка) при постоянно видимом UI -> CONNECTED и отмена по Power", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap, disconnectedSnap } = setupBaseMocks();
    let currentTraffic: api.TrafficStatsSnapshot = {
      rx_bytes: 0,
      tx_bytes: 0,
      connected_since_ms: 0,
      is_running: false,
      service_state: "disconnected",
    };
    let currentSnap: api.ServiceSnapshot = disconnectedSnap;
    vi.mocked(api.getTrafficStats).mockImplementation(async () => currentTraffic);
    vi.mocked(api.initialSnapshot).mockImplementation(async () => currentSnap);

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      const shell = el.querySelector<HTMLElement>(".umm-shell")!;
      expect(shell.dataset.state).toBe("disconnected");

      currentTraffic = {
        rx_bytes: 0,
        tx_bytes: 0,
        connected_since_ms: 0,
        is_running: false,
        service_state: "connecting",
      };
      currentSnap = disconnectedSnap;
      await act(async () => {
        emitVpnState("connecting");
      });
      expect(shell.dataset.state).toBe("connecting");
      expect(shell.dataset.recovering).toBe("0");
      expect(shell.querySelector(".umm-hero-title")?.textContent).toBe("Подключение…");
      expect(el.querySelector(".umm-power-row")?.getAttribute("aria-label")).toBe("Отменить подключение VPN");

      currentTraffic = {
        rx_bytes: 512,
        tx_bytes: 256,
        connected_since_ms: Date.now(),
        is_running: true,
        service_state: "connected",
      };
      currentSnap = connectedSnap;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(2050);
      });
      expect(shell.dataset.state).toBe("connected");
      expect(shell.dataset.recovering).toBe("0");

      currentTraffic = {
        rx_bytes: 0,
        tx_bytes: 0,
        connected_since_ms: 0,
        is_running: false,
        service_state: "connecting",
      };
      currentSnap = disconnectedSnap;
      await act(async () => {
        setVisibility("hidden");
      });
      await act(async () => {
        setVisibility("visible");
      });
      expect(shell.dataset.state).toBe("connecting");
      expect(shell.querySelector(".umm-hero-title")?.textContent).toBe("Подключение…");

      currentSnap = disconnectedSnap;
      currentTraffic = {
        rx_bytes: 0,
        tx_bytes: 0,
        connected_since_ms: 0,
        is_running: false,
        service_state: "disconnected",
      };
      await act(async () => {
        el.querySelector<HTMLButtonElement>(".umm-power-row")!.click();
      });
      expect(api.cancelConnectVpn).toHaveBeenCalledTimes(1);
      expect(shell.dataset.state).toBe("disconnected");
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("Astra #2: кнопка обновления ↻ во время RECOVERING заблокирована и не прерывает наблюдение", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { errorSnap } = setupBaseMocks();
    vi.mocked(api.initialSnapshot).mockResolvedValue(errorSnap);
    vi.mocked(api.getTrafficStats).mockResolvedValue({
      rx_bytes: 0,
      tx_bytes: 0,
      connected_since_ms: 0,
      is_running: false,
      service_state: "recovering",
    });

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      const shell = el.querySelector<HTMLElement>(".umm-shell")!;
      expect(shell.dataset.recovering).toBe("1");

      const refreshBtn = el.querySelector<HTMLButtonElement>(".umm-icon-btn.is-refresh")!;
      expect(refreshBtn.disabled).toBe(true);
      await act(async () => {
        refreshBtn.click();
      });
      expect(api.runSmartSelection).not.toHaveBeenCalled();
      expect(shell.dataset.recovering).toBe("1");
      expect(shell.dataset.state).toBe("connecting");
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("Astra #3: смена узла при гонке с переходом в RECOVERING не теряет наблюдение, а во время RECOVERING заблокирована", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap, errorSnap, smartState } = setupBaseMocks();
    vi.mocked(api.getSmartPoolCache).mockResolvedValue(makeFreshCache());
    vi.mocked(api.getSmartState).mockResolvedValue(smartState);
    vi.mocked(api.selectTarget).mockResolvedValueOnce(errorSnap);
    vi.mocked(api.getTrafficStats)
      .mockResolvedValueOnce({
        rx_bytes: 100,
        tx_bytes: 50,
        connected_since_ms: Date.now(),
        is_running: true,
        service_state: "connected",
      })
      .mockResolvedValue({
        rx_bytes: 0,
        tx_bytes: 0,
        connected_since_ms: 0,
        is_running: false,
        service_state: "recovering",
      });

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      const shell = el.querySelector<HTMLElement>(".umm-shell")!;
      expect(shell.dataset.state).toBe("connected");

      const rowDe = Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-anim-row"))
        .find((b) => b.textContent?.includes("Germany #2"))!;
      await act(async () => {
        rowDe.click();
      });

      expect(api.selectTarget).toHaveBeenCalledTimes(1);
      expect(shell.dataset.recovering).toBe("1");
      expect(shell.dataset.state).toBe("connecting");
      expect(shell.querySelector(".umm-hero-title")?.textContent).toBe("Восстановление…");

      const smartRows = Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-anim-row"));
      for (const btn of smartRows) expect(btn.disabled).toBe(true);
      const manualRows = Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-srv-row"));
      for (const btn of manualRows) expect(btn.disabled).toBe(true);

      vi.mocked(api.getTrafficStats).mockResolvedValue({
        rx_bytes: 1024,
        tx_bytes: 512,
        connected_since_ms: Date.now(),
        is_running: true,
        service_state: "connected",
      });
      vi.mocked(api.initialSnapshot).mockResolvedValue(connectedSnap);
      await act(async () => {
        await vi.advanceTimersByTimeAsync(2050);
      });
      expect(shell.dataset.state).toBe("connected");
      expect(shell.dataset.recovering).toBe("0");
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("Astra #4: упорядочивает фоновые ответы visible(old disconnected vs new recovering) и отбрасывает visible, начатый во время STOP", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap, errorSnap, disconnectedSnap } = setupBaseMocks();
    vi.mocked(api.initialSnapshot).mockResolvedValueOnce(errorSnap);
    vi.mocked(api.getTrafficStats).mockResolvedValueOnce({
      rx_bytes: 0,
      tx_bytes: 0,
      connected_since_ms: 0,
      is_running: false,
      service_state: "recovering",
    });

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      const shell = el.querySelector<HTMLElement>(".umm-shell")!;
      expect(shell.dataset.recovering).toBe("1");

      let resolveOldTraffic!: (v: api.TrafficStatsSnapshot) => void;
      vi.mocked(api.initialSnapshot).mockResolvedValueOnce(disconnectedSnap);
      vi.mocked(api.getTrafficStats).mockImplementationOnce(
        () => new Promise((res) => { resolveOldTraffic = res; }),
      );
      await act(async () => {
        setVisibility("hidden");
      });
      await act(async () => {
        setVisibility("visible");
      });

      vi.mocked(api.initialSnapshot).mockResolvedValueOnce(errorSnap);
      vi.mocked(api.getTrafficStats).mockResolvedValueOnce({
        rx_bytes: 0,
        tx_bytes: 0,
        connected_since_ms: 0,
        is_running: false,
        service_state: "recovering",
      });
      await act(async () => {
        setVisibility("hidden");
      });
      await act(async () => {
        setVisibility("visible");
      });
      expect(shell.dataset.recovering).toBe("1");

      await act(async () => {
        resolveOldTraffic({
          rx_bytes: 0,
          tx_bytes: 0,
          connected_since_ms: 0,
          is_running: false,
          service_state: "disconnected",
        });
      });
      expect(shell.dataset.recovering).toBe("1");
      expect(shell.dataset.state).toBe("connecting");

      let resolveStaleVisSnap!: (v: api.ServiceSnapshot) => void;
      let resolveStaleVisTraffic!: (v: api.TrafficStatsSnapshot) => void;
      vi.mocked(api.initialSnapshot).mockImplementationOnce(
        () => new Promise((res) => { resolveStaleVisSnap = res; }),
      );
      vi.mocked(api.getTrafficStats).mockImplementationOnce(
        () => new Promise((res) => { resolveStaleVisTraffic = res; }),
      );
      await act(async () => {
        setVisibility("visible");
      });

      vi.mocked(api.disconnectVpn).mockResolvedValueOnce(disconnectedSnap);
      await act(async () => {
        el.querySelector<HTMLButtonElement>(".umm-power-row")!.click();
      });
      expect(shell.dataset.state).toBe("disconnected");
      expect(shell.dataset.recovering).toBe("0");

      await act(async () => {
        resolveStaleVisSnap(connectedSnap);
        resolveStaleVisTraffic({
          rx_bytes: 1024,
          tx_bytes: 512,
          connected_since_ms: Date.now(),
          is_running: true,
          service_state: "connected",
        });
      });
      expect(shell.dataset.state).toBe("disconnected");
      expect(shell.dataset.recovering).toBe("0");
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("Astra #5: при visible со старым error-snapshot, traffic=connected и отклонённом повторном initialSnapshot наблюдение не завершается преждевременно", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap, errorSnap } = setupBaseMocks();
    vi.mocked(api.initialSnapshot).mockResolvedValueOnce(errorSnap);
    vi.mocked(api.getTrafficStats).mockResolvedValueOnce({
      rx_bytes: 0,
      tx_bytes: 0,
      connected_since_ms: 0,
      is_running: false,
      service_state: "recovering",
    });

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      const shell = el.querySelector<HTMLElement>(".umm-shell")!;
      expect(shell.dataset.recovering).toBe("1");

      vi.mocked(api.initialSnapshot)
        .mockResolvedValueOnce(errorSnap)
        .mockRejectedValueOnce(new Error("transient sqlite busy"));
      vi.mocked(api.getTrafficStats).mockResolvedValueOnce({
        rx_bytes: 2048,
        tx_bytes: 1024,
        connected_since_ms: Date.now(),
        is_running: true,
        service_state: "connected",
      });
      await act(async () => {
        setVisibility("visible");
      });

      expect(shell.dataset.recovering).toBe("1");
      expect(shell.dataset.state).toBe("connecting");
      expect(shell.querySelector(".umm-error-line")).toBeNull();

      vi.mocked(api.getTrafficStats).mockResolvedValueOnce({
        rx_bytes: 4096,
        tx_bytes: 2048,
        connected_since_ms: Date.now(),
        is_running: true,
        service_state: "connected",
      });
      vi.mocked(api.initialSnapshot).mockResolvedValueOnce(connectedSnap);
      await act(async () => {
        await vi.advanceTimersByTimeAsync(2050);
      });
      expect(shell.dataset.state).toBe("connected");
      expect(shell.dataset.recovering).toBe("0");
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("Astra #6: при RECOVERING и прежнем connected-snapshot работает ровно один таймер (2 с, без двойного 1 с опроса)", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap } = setupBaseMocks();
    vi.mocked(api.initialSnapshot).mockResolvedValue(connectedSnap);
    vi.mocked(api.getTrafficStats).mockResolvedValue({
      rx_bytes: 100,
      tx_bytes: 50,
      connected_since_ms: Date.now(),
      is_running: true,
      service_state: "connected",
    });

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      const shell = el.querySelector<HTMLElement>(".umm-shell")!;
      expect(shell.dataset.state).toBe("connected");

      vi.mocked(api.getTrafficStats).mockResolvedValue({
        rx_bytes: 0,
        tx_bytes: 0,
        connected_since_ms: 0,
        is_running: false,
        service_state: "recovering",
      });
      await act(async () => {
        emitVpnState("recovering");
      });
      expect(shell.dataset.recovering).toBe("1");
      expect(shell.dataset.state).toBe("connecting");

      const callsAfterPush = vi.mocked(api.getTrafficStats).mock.calls.length;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1100);
      });
      expect(vi.mocked(api.getTrafficStats).mock.calls.length).toBe(callsAfterPush);

      await act(async () => {
        await vi.advanceTimersByTimeAsync(1000);
      });
      expect(vi.mocked(api.getTrafficStats).mock.calls.length).toBe(callsAfterPush + 1);
    } finally {
      await act(async () => root.unmount());
    }
  });

  // --- Регрессионные тесты по повторному аудиту Astra (раунд 2) ---

  it("Astra Major B: запоздалое applyRoutingPatch после STOP не вызывает connectVpn и не перетирает disconnected", async () => {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap, disconnectedSnap } = setupBaseMocks();
    let resolveRouting!: (v: { snapshot: api.ServiceSnapshot; routing: api.MobileRoutingState }) => void;
    vi.mocked(api.setMobileRouting).mockImplementationOnce(
      () => new Promise((res) => { resolveRouting = res; }),
    );

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      const shell = el.querySelector<HTMLElement>(".umm-shell")!;
      expect(shell.dataset.state).toBe("connected");

      // Нажимаем сателлит AdBlock (запускает setMobileRouting)
      await act(async () => {
        el.querySelector<HTMLButtonElement>(".umm-sat.is-left")!.click();
      });
      expect(api.setMobileRouting).toHaveBeenCalledTimes(1);

      // До ответа setMobileRouting пользователь нажимает STOP
      vi.mocked(api.disconnectVpn).mockResolvedValueOnce(disconnectedSnap);
      await act(async () => {
        el.querySelector<HTMLButtonElement>(".umm-power-row")!.click();
      });
      expect(shell.dataset.state).toBe("disconnected");

      // Теперь приходит запоздалый ответ setMobileRouting с connectedSnap
      await act(async () => {
        resolveRouting({
          snapshot: connectedSnap,
          routing: { adblock: true, ru_direct: true, lan_direct: true, default_direct: false, categories: {} },
        });
      });

      expect(api.connectVpn).not.toHaveBeenCalled();
      expect(shell.dataset.state).toBe("disconnected");
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("Astra Major C: автообновление подписок в loadAll не перетирает connection после RECOVERING -> CONNECTED", async () => {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap, disconnectedSnap } = setupBaseMocks();
    vi.mocked(api.getSmartSettings).mockResolvedValue({
      ...api.DEFAULT_MOBILE_SMART_SETTINGS,
      sub_auto_update_enabled: true,
      sub_auto_update_hours: 1,
    });
    vi.mocked(api.listSources).mockResolvedValue([
      {
        id: "s1",
        name: "Основная",
        kind: "subscription-url",
        has_url: true,
        nodes_count: 2,
        enabled: true,
        updated_at: 1,
      },
    ]);
    vi.mocked(api.initialSnapshot).mockResolvedValueOnce(disconnectedSnap);
    vi.mocked(api.getTrafficStats).mockResolvedValueOnce({
      rx_bytes: 0,
      tx_bytes: 0,
      connected_since_ms: 0,
      is_running: false,
      service_state: "disconnected",
    });

    let resolveSubs!: (v: api.RefreshAllResult) => void;
    vi.mocked(api.refreshAllSubscriptions).mockImplementationOnce(
      () => new Promise((res) => { resolveSubs = res; }),
    );

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      const shell = el.querySelector<HTMLElement>(".umm-shell")!;
      expect(shell.dataset.state).toBe("disconnected");
      expect(api.refreshAllSubscriptions).toHaveBeenCalledTimes(1);

      // Пока подписки грузились, VPN перешёл в CONNECTED
      vi.mocked(api.initialSnapshot).mockResolvedValue(connectedSnap);
      vi.mocked(api.getTrafficStats).mockResolvedValue({
        rx_bytes: 100,
        tx_bytes: 50,
        connected_since_ms: Date.now(),
        is_running: true,
        service_state: "connected",
      });
      await act(async () => {
        emitVpnState("connected");
      });
      expect(shell.dataset.state).toBe("connected");

      // Теперь завершается фоновое автообновление подписок со старым disconnectedSnap
      await act(async () => {
        resolveSubs({
          snapshot: { ...disconnectedSnap, revision: 9 },
          failed: [],
          refreshed: 1,
          not_modified: 0,
        });
      });

      // connection: connected должен сохраниться!
      expect(shell.dataset.state).toBe("connected");
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("Astra Major D: handleSelectNode восстанавливает UI в connected, если RECOVERING -> CONNECTED завершился во время selectTarget", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap, errorSnap, smartState } = setupBaseMocks();
    vi.mocked(api.getSmartPoolCache).mockResolvedValue(makeFreshCache());
    vi.mocked(api.getSmartState).mockResolvedValue(smartState);
    // selectTarget вернул старый errorSnap, но сервис уже в connected
    vi.mocked(api.selectTarget).mockResolvedValueOnce(errorSnap);
    vi.mocked(api.initialSnapshot)
      .mockResolvedValueOnce(connectedSnap) // loadAll
      .mockResolvedValueOnce(connectedSnap); // reconcileServiceSnapshot refresh
    vi.mocked(api.getTrafficStats).mockResolvedValue({
      rx_bytes: 512,
      tx_bytes: 256,
      connected_since_ms: Date.now(),
      is_running: true,
      service_state: "connected",
    });

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      const shell = el.querySelector<HTMLElement>(".umm-shell")!;
      expect(shell.dataset.state).toBe("connected");

      const rowDe = Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-anim-row"))
        .find((b) => b.textContent?.includes("Germany #2"))!;
      await act(async () => {
        rowDe.click();
      });

      expect(shell.dataset.state).toBe("connected");
      expect(shell.dataset.recovering).toBe("0");
      expect(shell.querySelector(".umm-error-line")).toBeNull();
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("Astra Major E: внешний STOP с противоречащим connected-snapshot на вкладке routes тихо дожидается disconnected", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap, disconnectedSnap } = setupBaseMocks();
    vi.mocked(api.initialSnapshot).mockResolvedValue(connectedSnap);
    vi.mocked(api.getTrafficStats).mockResolvedValue({
      rx_bytes: 500,
      tx_bytes: 250,
      connected_since_ms: Date.now(),
      is_running: true,
      service_state: "connected",
    });

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      const shell = el.querySelector<HTMLElement>(".umm-shell")!;
      expect(shell.dataset.state).toBe("connected");

      // Переключаемся на вкладку "routes"
      const tabs = el.querySelectorAll<HTMLButtonElement>(".umm-b-tab");
      await act(async () => {
        tabs[1].click();
      });

      // Push disconnected, но Rust-снимок ещё временно connectedSnap
      vi.mocked(api.getTrafficStats).mockResolvedValue({
        rx_bytes: 0,
        tx_bytes: 0,
        connected_since_ms: 0,
        is_running: false,
        service_state: "disconnected",
      });
      await act(async () => {
        emitVpnState("disconnected");
      });

      // Тихий syncing: не показывает "connecting" / "recovering", но не принимает ложный connected как финал
      expect(shell.dataset.recovering).toBe("0");
      expect(shell.dataset.state).toBe("connected");

      // Через 2 с Rust уже записал disconnectedSnap — UI переходит в disconnected и останавливает опрос
      vi.mocked(api.initialSnapshot).mockResolvedValue(disconnectedSnap);
      await act(async () => {
        await vi.advanceTimersByTimeAsync(2050);
      });
      expect(shell.dataset.state).toBe("disconnected");
      expect(shell.dataset.recovering).toBe("0");

      const callsAfterSync = vi.mocked(api.getTrafficStats).mock.calls.length;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(10_000);
      });
      expect(vi.mocked(api.getTrafficStats).mock.calls.length).toBe(callsAfterSync);
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("Astra Major F: ошибка первого initialSnapshot в loadAll досинхронизируется, и push во время STOP не теряется", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap, disconnectedSnap } = setupBaseMocks();
    // 1) Сбой первого initialSnapshot на старте
    vi.mocked(api.initialSnapshot).mockRejectedValueOnce(new Error("ipc temporarily unavailable"));
    vi.mocked(api.getTrafficStats).mockResolvedValue({
      rx_bytes: 200,
      tx_bytes: 100,
      connected_since_ms: Date.now(),
      is_running: true,
      service_state: "connected",
    });

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      const shell = el.querySelector<HTMLElement>(".umm-shell")!;
      expect(shell.dataset.state).toBe("disconnected");

      // На следующем 2-секундном тике syncing подхватывает connectedSnap
      vi.mocked(api.initialSnapshot).mockResolvedValue(connectedSnap);
      await act(async () => {
        await vi.advanceTimersByTimeAsync(2050);
      });
      expect(shell.dataset.state).toBe("connected");

      // 2) Оба запроса падают на visibilitychange -> visible, потом syncing досинхронизирует
      vi.mocked(api.initialSnapshot).mockRejectedValueOnce(new Error("busy"));
      vi.mocked(api.getTrafficStats).mockRejectedValueOnce(new Error("busy"));
      await act(async () => {
        setVisibility("hidden");
      });
      await act(async () => {
        setVisibility("visible");
      });
      vi.mocked(api.initialSnapshot).mockResolvedValue(connectedSnap);
      vi.mocked(api.getTrafficStats).mockResolvedValue({
        rx_bytes: 300,
        tx_bytes: 150,
        connected_since_ms: Date.now(),
        is_running: true,
        service_state: "connected",
      });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(2050);
      });
      expect(shell.dataset.state).toBe("connected");

      // 3) Во время STOP приходит push umiray:vpn-state("connecting") — не должен потеряться
      let resolveStop!: (v: api.ServiceSnapshot) => void;
      vi.mocked(api.disconnectVpn).mockImplementationOnce(
        () => new Promise((res) => { resolveStop = res; }),
      );
      await act(async () => {
        el.querySelector<HTMLButtonElement>(".umm-power-row")!.click();
      });
      expect(shell.dataset.disconnecting).toBe("1");

      await act(async () => {
        emitVpnState("connecting");
      });

      vi.mocked(api.initialSnapshot).mockResolvedValue(disconnectedSnap);
      vi.mocked(api.getTrafficStats).mockResolvedValue({
        rx_bytes: 0,
        tx_bytes: 0,
        connected_since_ms: 0,
        is_running: false,
        service_state: "connecting",
      });
      await act(async () => {
        resolveStop(disconnectedSnap);
      });
      await act(async () => {
        await Promise.resolve();
      });
      expect(shell.dataset.state).toBe("connecting");
      expect(shell.querySelector(".umm-hero-title")?.textContent).toBe("Подключение…");
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("Astra Smart & Minor: runSmartSelection прерывается при RECOVERING; loadAll в hidden не зовёт getTrafficStats; 5с Smart-опрос молчит при RECOVERING", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap, errorSnap, disconnectedSnap } = setupBaseMocks();

    // (1) loadAll при hidden не вызывает getTrafficStats
    setVisibility("hidden");
    vi.mocked(api.initialSnapshot).mockResolvedValueOnce(disconnectedSnap);
    const elHidden = document.createElement("div");
    const rootHidden = createRoot(elHidden);
    try {
      await act(async () => {
        rootHidden.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      expect(api.getTrafficStats).not.toHaveBeenCalled();
    } finally {
      await act(async () => rootHidden.unmount());
    }

    // (2) runSmartSelection прерывается после refreshSubsAndReloadNodes, если пришёл RECOVERING
    setVisibility("visible");
    vi.mocked(api.initialSnapshot).mockResolvedValue(connectedSnap);
    vi.mocked(api.getTrafficStats).mockResolvedValue({
      rx_bytes: 100,
      tx_bytes: 50,
      connected_since_ms: Date.now(),
      is_running: true,
      service_state: "connected",
    });
    let resolveRefresh!: (v: api.RefreshAllResult) => void;
    vi.mocked(api.refreshAllSubscriptions).mockImplementationOnce(
      () => new Promise((res) => { resolveRefresh = res; }),
    );
    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      await act(async () => {
        el.querySelector<HTMLButtonElement>(".umm-icon-btn.is-refresh")!.click();
      });
      expect(api.refreshAllSubscriptions).toHaveBeenCalledTimes(1);

      // Пока подписки обновляются, приходит RECOVERING
      vi.mocked(api.initialSnapshot).mockResolvedValue(errorSnap);
      vi.mocked(api.getTrafficStats).mockResolvedValue({
        rx_bytes: 0,
        tx_bytes: 0,
        connected_since_ms: 0,
        is_running: false,
        service_state: "recovering",
      });
      await act(async () => {
        emitVpnState("recovering");
      });
      await act(async () => {
        resolveRefresh({ snapshot: connectedSnap, failed: [], refreshed: 1, not_modified: 0 });
      });
      expect(api.runSmartSelection).not.toHaveBeenCalled();
      expect(el.querySelector<HTMLElement>(".umm-shell")!.dataset.recovering).toBe("1");

      // (3) 5-секундный Smart-опрос getSmartState молчит во время RECOVERING
      const smartCallsBeforeWait = vi.mocked(api.getSmartState).mock.calls.length;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(12_000);
      });
      expect(vi.mocked(api.getSmartState).mock.calls.length).toBe(smartCallsBeforeWait);
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("Astra Final B/Smart: внешний STOP инвалидирует отложенные applyRoutingPatch и runSmartSelection", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap, disconnectedSnap } = setupBaseMocks();
    vi.mocked(api.initialSnapshot).mockResolvedValue(connectedSnap);
    vi.mocked(api.getTrafficStats).mockResolvedValue({
      rx_bytes: 512,
      tx_bytes: 256,
      connected_since_ms: Date.now(),
      is_running: true,
      service_state: "connected",
    });

    let resolveRouting!: (v: { snapshot: api.ServiceSnapshot; routing: api.MobileRoutingState }) => void;
    vi.mocked(api.setMobileRouting).mockImplementationOnce(
      () => new Promise((res) => { resolveRouting = res; }),
    );
    let resolveSubRefresh!: (v: api.RefreshAllResult) => void;
    vi.mocked(api.refreshAllSubscriptions).mockImplementationOnce(
      () => new Promise((res) => { resolveSubRefresh = res; }),
    );

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      const shell = el.querySelector<HTMLElement>(".umm-shell")!;
      expect(shell.dataset.state).toBe("connected");

      // Запускаем смену AdBlock и обновление Smart до внешнего STOP
      await act(async () => {
        el.querySelector<HTMLButtonElement>(".umm-sat.is-left")!.click();
        el.querySelector<HTMLButtonElement>(".umm-icon-btn.is-refresh")!.click();
      });

      // Внешний STOP (плитка / onRevoke)
      vi.mocked(api.initialSnapshot).mockResolvedValue(disconnectedSnap);
      vi.mocked(api.getTrafficStats).mockResolvedValue({
        rx_bytes: 0,
        tx_bytes: 0,
        connected_since_ms: 0,
        is_running: false,
        service_state: "disconnected",
      });
      await act(async () => {
        emitVpnState("disconnected");
      });
      expect(shell.dataset.state).toBe("disconnected");

      // Возвращаются запоздалые ответы маршрутизации и обновления подписок
      await act(async () => {
        resolveRouting({
          snapshot: connectedSnap,
          routing: { adblock: true, ru_direct: true, lan_direct: true, default_direct: false, categories: {} },
        });
        resolveSubRefresh({ snapshot: connectedSnap, failed: [], refreshed: 1, not_modified: 0 });
      });

      expect(api.connectVpn).not.toHaveBeenCalled();
      expect(api.runSmartSelection).not.toHaveBeenCalled();
      expect(shell.dataset.state).toBe("disconnected");
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("Astra Final E: service_state=disconnected при зависшем connected-snapshot выходит из recovering и останавливает опрос после лимита", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap } = setupBaseMocks();
    vi.mocked(api.initialSnapshot).mockResolvedValue(connectedSnap);
    vi.mocked(api.getTrafficStats).mockResolvedValue({
      rx_bytes: 0,
      tx_bytes: 0,
      connected_since_ms: 0,
      is_running: false,
      service_state: "recovering",
    });

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      const shell = el.querySelector<HTMLElement>(".umm-shell")!;
      await act(async () => {
        emitVpnState("recovering");
      });
      expect(shell.dataset.recovering).toBe("1");

      // Сервис переходит в disconnected, но Rust-снимок застревает в connected на > 12 с
      vi.mocked(api.getTrafficStats).mockResolvedValue({
        rx_bytes: 0,
        tx_bytes: 0,
        connected_since_ms: 0,
        is_running: false,
        service_state: "disconnected",
      });
      await act(async () => {
        emitVpnState("disconnected");
      });
      // "Восстановление…" немедленно снимается
      expect(shell.dataset.recovering).toBe("0");

      // После исчерпания 5 попыток (10 с) UI переходит в disconnected и прекращает опрос
      await act(async () => {
        await vi.advanceTimersByTimeAsync(12_000);
      });
      expect(shell.dataset.state).toBe("disconnected");
      expect(shell.dataset.recovering).toBe("0");

      const callsAfterLimit = vi.mocked(api.getTrafficStats).mock.calls.length;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(10_000);
      });
      expect(vi.mocked(api.getTrafficStats).mock.calls.length).toBe(callsAfterLimit);
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("Astra Final D: единичный сбой getTrafficStats в handleSelectNode не перетирает уже наступивший connected", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap, errorSnap, smartState } = setupBaseMocks();
    vi.mocked(api.getSmartPoolCache).mockResolvedValue(makeFreshCache());
    vi.mocked(api.getSmartState).mockResolvedValue(smartState);
    vi.mocked(api.initialSnapshot).mockResolvedValue(connectedSnap);
    vi.mocked(api.getTrafficStats).mockResolvedValue({
      rx_bytes: 512,
      tx_bytes: 256,
      connected_since_ms: Date.now(),
      is_running: true,
      service_state: "connected",
    });

    let resolveSelect!: (v: api.ServiceSnapshot) => void;
    vi.mocked(api.selectTarget).mockImplementationOnce(
      () => new Promise((res) => { resolveSelect = res; }),
    );

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      const shell = el.querySelector<HTMLElement>(".umm-shell")!;
      const rowDe = Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-anim-row"))
        .find((b) => b.textContent?.includes("Germany #2"))!;
      await act(async () => {
        rowDe.click();
      });

      // Во время selectTarget приходит push connected, а затем контрольный getTrafficStats разово падает
      await act(async () => {
        emitVpnState("connected");
      });
      vi.mocked(api.getTrafficStats).mockRejectedValueOnce(new Error("transient bridge error"));
      await act(async () => {
        resolveSelect(errorSnap);
      });

      expect(shell.dataset.state).toBe("connected");
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("Astra Final F: сбой первого initialSnapshot в loadAll сохраняет список узлов, а сбой первого getTrafficStats перепроверяется", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap, errorSnap } = setupBaseMocks();
    // 1) Первый initialSnapshot падает, но listNodes/listSources загружаются
    vi.mocked(api.initialSnapshot)
      .mockRejectedValueOnce(new Error("initial ipc error"))
      .mockResolvedValue(connectedSnap);
    vi.mocked(api.getTrafficStats).mockResolvedValue({
      rx_bytes: 256,
      tx_bytes: 128,
      connected_since_ms: Date.now(),
      is_running: true,
      service_state: "connected",
    });

    const el1 = document.createElement("div");
    const root1 = createRoot(el1);
    try {
      await act(async () => {
        root1.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(2050);
      });
      expect(el1.querySelector<HTMLElement>(".umm-shell")!.dataset.state).toBe("connected");
      expect(el1.textContent).toContain("Finland #1");
    } finally {
      await act(async () => root1.unmount());
    }

    // 2) Первый getTrafficStats на errorSnap падает, но syncing подхватывает recovering через 2 с
    vi.mocked(api.initialSnapshot).mockResolvedValue(errorSnap);
    vi.mocked(api.getTrafficStats)
      .mockRejectedValueOnce(new Error("transient stats error"))
      .mockResolvedValue({
        rx_bytes: 0,
        tx_bytes: 0,
        connected_since_ms: 0,
        is_running: false,
        service_state: "recovering",
      });

    const el2 = document.createElement("div");
    const root2 = createRoot(el2);
    try {
      await act(async () => {
        root2.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(2050);
      });
      expect(el2.querySelector<HTMLElement>(".umm-shell")!.dataset.recovering).toBe("1");
    } finally {
      await act(async () => root2.unmount());
    }
  });

  it("Astra Sign-off 1/2: pollOnce при is_running=false блокирует connectVpn и сбрасывает smartPhase; ошибка 5-й попытки syncing переводит в disconnected", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    const { connectedSnap, disconnectedSnap } = setupBaseMocks();
    vi.mocked(api.initialSnapshot).mockResolvedValue(connectedSnap);
    vi.mocked(api.getTrafficStats).mockResolvedValue({
      rx_bytes: 512,
      tx_bytes: 256,
      connected_since_ms: Date.now(),
      is_running: true,
      service_state: "connected",
    });

    let resolveRouting!: (v: { snapshot: api.ServiceSnapshot; routing: api.MobileRoutingState }) => void;
    vi.mocked(api.setMobileRouting).mockImplementationOnce(
      () => new Promise((res) => { resolveRouting = res; }),
    );
    let resolveSubRefresh!: (v: api.RefreshAllResult) => void;
    vi.mocked(api.refreshAllSubscriptions).mockImplementationOnce(
      () => new Promise((res) => { resolveSubRefresh = res; }),
    );

    const el1 = document.createElement("div");
    const root1 = createRoot(el1);
    try {
      await act(async () => {
        root1.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      await act(async () => {
        el1.querySelector<HTMLButtonElement>(".umm-sat.is-left")!.click();
        el1.querySelector<HTMLButtonElement>(".umm-icon-btn.is-refresh")!.click();
      });

      // Секундный pollOnce опережает push и видит is_running: false
      vi.mocked(api.initialSnapshot).mockResolvedValue(disconnectedSnap);
      vi.mocked(api.getTrafficStats).mockResolvedValue({
        rx_bytes: 0,
        tx_bytes: 0,
        connected_since_ms: 0,
        is_running: false,
      });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1050);
      });

      // Поздний ответ маршрутизации и обновления подписок не должны запускать connectVpn/Smart
      await act(async () => {
        resolveRouting({
          snapshot: connectedSnap,
          routing: { adblock: true, ru_direct: true, lan_direct: true, default_direct: false, categories: {} },
        });
        resolveSubRefresh({ snapshot: connectedSnap, failed: [], refreshed: 1, not_modified: 0 });
      });
      expect(api.connectVpn).not.toHaveBeenCalled();
      expect(api.runSmartSelection).not.toHaveBeenCalled();
      // smartPhase сброшен — кнопка подключения не заблокирована
      expect(el1.querySelector<HTMLButtonElement>(".umm-icon-btn.is-refresh")?.disabled).toBe(false);
    } finally {
      await act(async () => root1.unmount());
    }

    // (2) Ошибка getTrafficStats на 5-й попытке syncing всё равно переводит в disconnected и гасит опрос
    vi.mocked(api.initialSnapshot).mockResolvedValue(connectedSnap);
    vi.mocked(api.getTrafficStats).mockResolvedValue({
      rx_bytes: 512,
      tx_bytes: 256,
      connected_since_ms: Date.now(),
      is_running: true,
      service_state: "connected",
    });
    const el2 = document.createElement("div");
    const root2 = createRoot(el2);
    try {
      await act(async () => {
        root2.render(<ToastProvider><MobileAppV2 /></ToastProvider>);
      });
      const shell2 = el2.querySelector<HTMLElement>(".umm-shell")!;
      // Переходим на вкладку routes и получаем внешний disconnected с зависшим connectedSnap
      const tabs = el2.querySelectorAll<HTMLButtonElement>(".umm-b-tab");
      await act(async () => {
        tabs[1].click();
      });
      vi.mocked(api.getTrafficStats).mockResolvedValue({
        rx_bytes: 0,
        tx_bytes: 0,
        connected_since_ms: 0,
        is_running: false,
        service_state: "disconnected",
      });
      await act(async () => {
        emitVpnState("disconnected");
      });
      // 4 попытки с противоречащим connectedSnap, 5-я падает с ошибкой getTrafficStats
      await act(async () => {
        await vi.advanceTimersByTimeAsync(8_000);
      });
      vi.mocked(api.getTrafficStats).mockRejectedValueOnce(new Error("5th tick bridge failure"));
      await act(async () => {
        await vi.advanceTimersByTimeAsync(2_050);
      });
      expect(shell2.dataset.state).toBe("disconnected");
      const callsAfter = vi.mocked(api.getTrafficStats).mock.calls.length;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(10_000);
      });
      expect(vi.mocked(api.getTrafficStats).mock.calls.length).toBe(callsAfter);
    } finally {
      await act(async () => root2.unmount());
    }
  });
});
