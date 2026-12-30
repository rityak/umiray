// @vitest-environment happy-dom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { ToastProvider } from "rootik";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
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
    setSmartSettings: vi.fn(),
    mobileSetNodeLteOverride: vi.fn(),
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

function baseSnapshot(overrides?: Partial<api.ServiceSnapshot>): api.ServiceSnapshot {
  return {
    revision: 5,
    active_connection_id: "default",
    active_engine: "xray",
    active_route_profile_id: "preset-smart-ru",
    active_target: { kind: "node", node_id: "n-fi" },
    sources_count: 2,
    nodes_count: 3,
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
    ...overrides,
  };
}

function baseSmartState(overrides?: Partial<api.SmartStateView>): api.SmartStateView {
  return {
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
    no_eligible_nodes: false,
    excluded_lte_count: 0,
    lte_policy: "off",
    last_decision: { kind: "idle" },
    ranked_nodes: [],
    ...overrides,
  };
}

function setupMocks(opts?: {
  smartSettings?: Partial<api.MobileSmartSettings>;
  smartState?: Partial<api.SmartStateView>;
  nodes?: api.RedactedNodeView[];
}) {
  const snap = baseSnapshot();
  let currentSettings: api.MobileSmartSettings = {
    ...api.DEFAULT_MOBILE_SMART_SETTINGS,
    sub_auto_update_enabled: false,
    lte_filter: {
      policy: "off",
      keywords: [...api.DEFAULT_MOBILE_LTE_KEYWORDS],
      match_source_name: false,
    },
    ...opts?.smartSettings,
  };
  const nodes: api.RedactedNodeView[] = opts?.nodes ?? [
    {
      id: "n-fi",
      source_id: "s1",
      name: "Finland #1",
      display_name: "Finland #1",
      protocol: "vless",
      is_lte: false,
      lte_override: null,
      lte_source: "none",
    },
    {
      id: "n-lte",
      source_id: "s1",
      name: "Moscow LTE",
      display_name: "Moscow LTE",
      protocol: "vless",
      is_lte: true,
      lte_override: null,
      lte_source: "keyword",
      lte_matched_keyword: "lte",
    },
    {
      id: "n-relay",
      source_id: "s2",
      name: "Germany Relay",
      display_name: "Germany Relay",
      protocol: "trojan",
      is_lte: true,
      lte_override: "regular",
      lte_source: "dialer",
      lte_via_node_name: "Moscow LTE",
    },
  ];
  const smartState = baseSmartState(opts?.smartState);

  vi.mocked(api.appMeta).mockResolvedValue({
    is_dev: true,
    app_name: "umiray-dev",
    version: "2.0.0",
    service_socket: "android://umiray",
    service_connected: true,
  });
  vi.mocked(api.initialSnapshot).mockResolvedValue(snap);
  vi.mocked(api.refreshAllSubscriptions).mockResolvedValue({
    snapshot: snap,
    failed: [],
    refreshed: 0,
    not_modified: 1,
  });
  vi.mocked(api.listNodes).mockResolvedValue(nodes);
  vi.mocked(api.listSources).mockResolvedValue([
    { id: "s1", name: "Main Sub", kind: "subscription-url", has_url: true, nodes_count: 2, enabled: true },
    { id: "s2", name: "Backup Sub", kind: "subscription-url", has_url: true, nodes_count: 1, enabled: true },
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
  vi.mocked(api.getSmartSettings).mockImplementation(async () => structuredClone(currentSettings));
  vi.mocked(api.setSmartSettings).mockImplementation(async (next) => {
    currentSettings = structuredClone(next);
    return structuredClone(next);
  });
  vi.mocked(api.mobileSetNodeLteOverride).mockResolvedValue({ ...snap, revision: 6 });
  vi.mocked(api.getDnsState).mockResolvedValue({ ...api.EMPTY_MOBILE_DNS_STATE });
  vi.mocked(api.getDeviceIdentity).mockResolvedValue(null);
  vi.mocked(api.getSmartState).mockResolvedValue(smartState);
  vi.mocked(api.getSmartPoolCache).mockResolvedValue({ ...api.EMPTY_SMART_POOL_CACHE });
  vi.mocked(api.getVpnStats).mockResolvedValue({ ...api.EMPTY_VPN_STATS, is_connected: true });
  vi.mocked(api.getTrafficStats).mockResolvedValue({
    rx_bytes: 100,
    tx_bytes: 50,
    connected_since_ms: Date.now() - 1000,
    is_running: true,
  });
  vi.mocked(api.selectTarget).mockResolvedValue({
    ...snap,
    revision: 6,
    active_target: { kind: "node", node_id: "n-lte" },
  });
  vi.mocked(api.switchActiveProxy).mockResolvedValue({ status: "switched" });
  vi.mocked(api.setSmartManualMode).mockImplementation(async (manualMode) =>
    baseSmartState({ ...opts?.smartState, manual_mode: manualMode }),
  );
  return { snap, nodes, smartState };
}

async function renderApp() {
  const el = document.createElement("div");
  document.body.appendChild(el);
  const root = createRoot(el);
  await act(async () => {
    root.render(
      <ToastProvider>
        <MobileAppV2 />
      </ToastProvider>,
    );
  });
  return { el, root };
}

async function openSettingsTab(el: HTMLElement) {
  const settingsBtn = Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-b-tab")).find(
    (b) => b.textContent === t("Settings", undefined, "ru"),
  )!;
  await act(async () => settingsBtn.click());
}

describe("MobileAppV2 LTE filter (T-029 S-2)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    Element.prototype.scrollIntoView = vi.fn();
  });

  afterEach(() => {
    document.body.innerHTML = "";
    vi.unstubAllGlobals();
  });

  it("switches LTE policy, manages keywords, toggles match_source_name, and preserves lte_filter", async () => {
    setupMocks();
    const { el, root } = await renderApp();
    try {
      await openSettingsTab(el);
      const block = el.querySelector<HTMLElement>("[data-lte-filter-block='true']")!;
      expect(block).not.toBeNull();
      // Policy starts off -> keyword editor hidden.
      expect(block.querySelector("input[type='text']")).toBeNull();

      // Switch to cellular_only.
      const cellularBtn = Array.from(block.querySelectorAll<HTMLButtonElement>("[role='radio']")).find(
        (b) => b.textContent === t("Cellular only", undefined, "ru"),
      )!;
      await act(async () => cellularBtn.click());
      expect(api.setSmartSettings).toHaveBeenLastCalledWith(
        expect.objectContaining({
          lte_filter: {
            policy: "cellular_only",
            keywords: api.DEFAULT_MOBILE_LTE_KEYWORDS,
            match_source_name: false,
          },
        }),
      );

      // Add a new keyword (trimmed + lowercased).
      const input = block.querySelector<HTMLInputElement>("input[type='text']")!;
      await act(async () => {
        const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
        setter.call(input, "  MyTag  ");
        input.dispatchEvent(new Event("input", { bubbles: true }));
      });
      const form = block.querySelector<HTMLFormElement>("form")!;
      await act(async () => {
        form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
      });
      expect(api.setSmartSettings).toHaveBeenLastCalledWith(
        expect.objectContaining({
          lte_filter: expect.objectContaining({
            keywords: [...api.DEFAULT_MOBILE_LTE_KEYWORDS, "mytag"],
          }),
        }),
      );

      // Remove the added keyword.
      const removeBtn = block.querySelector<HTMLButtonElement>(
        `button[aria-label="${t("Remove keyword {keyword}", { keyword: "mytag" }, "ru")}"]`,
      )!;
      await act(async () => removeBtn.click());
      expect(api.setSmartSettings).toHaveBeenLastCalledWith(
        expect.objectContaining({
          lte_filter: expect.objectContaining({
            keywords: api.DEFAULT_MOBILE_LTE_KEYWORDS,
          }),
        }),
      );

      // Remove "lte" then reset keywords.
      const removeLteBtn = block.querySelector<HTMLButtonElement>(
        `button[aria-label="${t("Remove keyword {keyword}", { keyword: "lte" }, "ru")}"]`,
      )!;
      await act(async () => removeLteBtn.click());
      expect(api.setSmartSettings).toHaveBeenLastCalledWith(
        expect.objectContaining({
          lte_filter: expect.objectContaining({
            keywords: api.DEFAULT_MOBILE_LTE_KEYWORDS.filter((k) => k !== "lte"),
          }),
        }),
      );
      const resetBtn = block.querySelector<HTMLButtonElement>(".umm-lte-reset-btn")!;
      await act(async () => resetBtn.click());
      expect(api.setSmartSettings).toHaveBeenLastCalledWith(
        expect.objectContaining({
          lte_filter: expect.objectContaining({
            keywords: api.DEFAULT_MOBILE_LTE_KEYWORDS,
          }),
        }),
      );

      // Toggle match_source_name.
      const matchSourceBtn = Array.from(block.querySelectorAll<HTMLButtonElement>(".umm-setting-row")).find(
        (b) => b.textContent?.includes(t("Match subscription name", undefined, "ru")),
      )!;
      await act(async () => matchSourceBtn.click());
      expect(api.setSmartSettings).toHaveBeenLastCalledWith(
        expect.objectContaining({
          lte_filter: expect.objectContaining({
            match_source_name: true,
          }),
        }),
      );

      // Changing another Smart setting must NOT wipe lte_filter.
      const keepHighPingBtn = Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-setting-row")).find(
        (b) => b.textContent?.includes(t("Keep high-ping servers", undefined, "ru")),
      )!;
      await act(async () => keepHighPingBtn.click());
      expect(api.setSmartSettings).toHaveBeenLastCalledWith(
        expect.objectContaining({
          keep_high_ping: false,
          lte_filter: {
            policy: "cellular_only",
            keywords: api.DEFAULT_MOBILE_LTE_KEYWORDS,
            match_source_name: true,
          },
        }),
      );
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("opens subscription override sheet, searches, shows reasons, and calls mobileSetNodeLteOverride", async () => {
    setupMocks({
      smartSettings: {
        lte_filter: {
          policy: "always_exclude",
          keywords: [...api.DEFAULT_MOBILE_LTE_KEYWORDS],
          match_source_name: false,
        },
      },
      smartState: { lte_policy: "always_exclude" },
    });
    const { el, root } = await renderApp();
    try {
      await openSettingsTab(el);
      const openSheetBtn = Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-setting-row")).find(
        (b) => b.textContent?.includes(t("Select servers from subscriptions", undefined, "ru")),
      )!;
      expect(openSheetBtn.textContent).toContain(t("LTE servers: {count}", { count: 2 }, "ru"));
      await act(async () => openSheetBtn.click());

      const sheet = el.querySelector<HTMLElement>(".umm-sheet.umm-sheet-tall")!;
      expect(sheet).not.toBeNull();
      expect(sheet.textContent).toContain("Main Sub");
      expect(sheet.textContent).toContain("Backup Sub");
      expect(sheet.textContent).toContain(t('by keyword "{keyword}"', { keyword: "lte" }, "ru"));
      expect(sheet.textContent).toContain(t('via "{name}"', { name: "Moscow LTE" }, "ru"));

      // Filter by subscription name.
      const search = sheet.querySelector<HTMLInputElement>("input[type='search']")!;
      await act(async () => {
        const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
        setter.call(search, "Backup");
        search.dispatchEvent(new Event("input", { bubbles: true }));
      });
      expect(sheet.textContent).toContain("Germany Relay");
      expect(sheet.textContent).not.toContain("Finland #1");

      // Clear search and click LTE override on Finland #1.
      const clearBtn = sheet.querySelector<HTMLButtonElement>(".umm-search-clear")!;
      await act(async () => clearBtn.click());
      const group = sheet.querySelector<HTMLElement>(
        `[aria-label="${t("Override for {name}", { name: "Finland #1" }, "ru")}"]`,
      )!;
      const lteBtn = Array.from(group.querySelectorAll<HTMLButtonElement>("button")).find(
        (b) => b.textContent === "LTE",
      )!;
      await act(async () => lteBtn.click());
      expect(api.mobileSetNodeLteOverride).toHaveBeenCalledWith("n-fi", "lte");
      expect(api.listNodes).toHaveBeenCalledTimes(2);
      expect(api.getSmartState).toHaveBeenCalledTimes(2);

      // Click Auto on Germany Relay -> sends null.
      const relayGroup = sheet.querySelector<HTMLElement>(
        `[aria-label="${t("Override for {name}", { name: "Germany Relay" }, "ru")}"]`,
      )!;
      const autoBtn = Array.from(relayGroup.querySelectorAll<HTMLButtonElement>("button")).find(
        (b) => b.textContent === t("Auto", undefined, "ru"),
      )!;
      await act(async () => autoBtn.click());
      expect(api.mobileSetNodeLteOverride).toHaveBeenLastCalledWith("n-relay", null);
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("shows LTE badges when filter is active, hides when off, and allows manual LTE selection on Wi-Fi", async () => {
    const ranked: api.SmartNodeView[] = [
      {
        node_id: "n-fi",
        ping_ms: 40,
        transfer_64k_ms: 200,
        transfer_256k_ms: null,
        speed_kbps: null,
        last_outcome: "ready",
        ready_count: 1,
        sample_count: 1,
        services_passed: 0,
        services_total: 0,
        tg_ok: null,
        yt_ok: null,
        ig_ok: null,
        openai_ok: null,
        cf_ok: null,
        admitted: true,
        finalist: true,
      },
      {
        node_id: "n-lte",
        ping_ms: 55,
        transfer_64k_ms: 250,
        transfer_256k_ms: null,
        speed_kbps: null,
        last_outcome: "ready",
        ready_count: 1,
        sample_count: 1,
        services_passed: 0,
        services_total: 0,
        tg_ok: null,
        yt_ok: null,
        ig_ok: null,
        openai_ok: null,
        cf_ok: null,
        admitted: true,
        finalist: true,
      },
    ];

    setupMocks({
      smartSettings: {
        lte_filter: {
          policy: "cellular_only",
          keywords: [...api.DEFAULT_MOBILE_LTE_KEYWORDS],
          match_source_name: false,
        },
      },
      smartState: {
        network_kind: "cellular",
        lte_policy: "cellular_only",
        ranked_nodes: ranked,
      },
    });
    const { el, root } = await renderApp();
    try {
      // Smart list shows LTE badge only on n-lte.
      const smartLteRow = Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-anim-row")).find(
        (r) => r.textContent?.includes("Moscow LTE"),
      )!;
      const smartFiRow = Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-anim-row")).find(
        (r) => r.textContent?.includes("Finland #1"),
      )!;
      expect(smartLteRow.querySelector(".umm-lte-badge")?.textContent).toBe("LTE");
      expect(smartFiRow.querySelector(".umm-lte-badge")).toBeNull();

      // Switch to manual mode and verify badge + unblocked selection on Wi-Fi.
      const modeFlip = el.querySelector<HTMLButtonElement>(".umm-mode-flip")!;
      await act(async () => modeFlip.click());
      const manualLteRow = Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-srv-row")).find(
        (r) => r.textContent?.includes("Moscow LTE"),
      )!;
      expect(manualLteRow.querySelector(".umm-lte-badge")?.textContent).toBe("LTE");
      expect(manualLteRow.disabled).toBe(false);
      await act(async () => manualLteRow.click());
      expect(api.selectTarget).toHaveBeenCalledWith(5, { kind: "node", node_id: "n-lte" });
      expect(api.switchActiveProxy).toHaveBeenCalledWith("n-lte", "Moscow LTE");
    } finally {
      await act(async () => root.unmount());
    }

    // When policy is off, no LTE badges appear.
    setupMocks({
      smartSettings: {
        lte_filter: {
          policy: "off",
          keywords: [...api.DEFAULT_MOBILE_LTE_KEYWORDS],
          match_source_name: false,
        },
      },
      smartState: { lte_policy: "off", ranked_nodes: ranked },
    });
    const offRender = await renderApp();
    try {
      expect(offRender.el.querySelectorAll(".umm-lte-badge").length).toBe(0);
    } finally {
      await act(async () => offRender.root.unmount());
    }
  });

  it("renders no_eligible_nodes placeholder with manual and filter-settings actions", async () => {
    setupMocks({
      smartSettings: {
        lte_filter: {
          policy: "cellular_only",
          keywords: [...api.DEFAULT_MOBILE_LTE_KEYWORDS],
          match_source_name: false,
        },
      },
      smartState: {
        connected: false,
        active_node_id: null,
        network_kind: "wifi",
        lte_policy: "cellular_only",
        no_eligible_nodes: true,
        excluded_lte_count: 2,
        ranked_nodes: [],
      },
      nodes: [
        {
          id: "n-lte",
          source_id: "s1",
          name: "Moscow LTE",
          display_name: "Moscow LTE",
          protocol: "vless",
          is_lte: true,
          lte_source: "keyword",
          lte_matched_keyword: "lte",
        },
      ],
    });
    vi.mocked(api.initialSnapshot).mockResolvedValue(
      baseSnapshot({ active_target: null, connection: { state: "disconnected" } }),
    );
    const { el, root } = await renderApp();
    try {
      const placeholder = el.querySelector<HTMLElement>(".umm-placeholder")!;
      expect(placeholder.textContent).toContain(t("No servers for this network", undefined, "ru"));
      expect(placeholder.textContent).toContain(
        t("All available servers are marked as LTE", undefined, "ru"),
      );

      // Action 1: open filter settings.
      const filterBtn = Array.from(placeholder.querySelectorAll<HTMLButtonElement>("button")).find(
        (b) => b.textContent === t("Filter settings", undefined, "ru"),
      )!;
      await act(async () => filterBtn.click());
      expect(el.querySelector("[data-lte-filter-block='true']")).not.toBeNull();

      // Return to network tab and trigger Action 2: select manually.
      const networkBtn = el.querySelector<HTMLButtonElement>(".umm-b-tab")!;
      await act(async () => networkBtn.click());
      const manualBtn = Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-placeholder button")).find(
        (b) => b.textContent === t("Select manually", undefined, "ru"),
      )!;
      await act(async () => manualBtn.click());
      expect(api.setSmartManualMode).toHaveBeenCalledWith(true);
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("does not hide no_eligible_nodes behind stale poolCache and refreshes smartState on disconnect event", async () => {
    const now = Date.now();
    setupMocks({
      smartSettings: {
        lte_filter: {
          policy: "cellular_only",
          keywords: [...api.DEFAULT_MOBILE_LTE_KEYWORDS],
          match_source_name: false,
        },
      },
      smartState: {
        connected: true,
        network_kind: "cellular",
        lte_policy: "cellular_only",
        no_eligible_nodes: false,
        ranked_nodes: [],
      },
    });
    vi.mocked(api.getSmartPoolCache).mockResolvedValue({
      version: 1,
      updated_at_ms: now,
      network_key: "cell:rmnet0:lte",
      network_kind: "cellular",
      active_node_id: "n-lte",
      nodes: [
        {
          node_id: "n-lte",
          ping_ms: 40,
          speed_kbps: null,
          transfer_64k_ms: 220,
          last_outcome: "ready",
          tg_ok: null,
          yt_ok: null,
          ig_ok: null,
          openai_ok: null,
          cf_ok: null,
          admitted: true,
          finalist: true,
          checked_at_ms: now,
        },
      ],
      manual_pings: {},
      manual_pings_updated_at_ms: 0,
    });
    const { el, root } = await renderApp();
    try {
      // Simulate Cellular -> Wi-Fi disconnect event with updated smartState.
      vi.mocked(api.initialSnapshot).mockResolvedValue(
        baseSnapshot({ active_target: null, connection: { state: "disconnected" } }),
      );
      vi.mocked(api.getTrafficStats).mockResolvedValue({
        rx_bytes: 0,
        tx_bytes: 0,
        connected_since_ms: 0,
        is_running: false,
        service_state: "disconnected",
      });
      vi.mocked(api.getSmartState).mockResolvedValue(
        baseSmartState({
          connected: false,
          active_node_id: null,
          network_kind: "wifi",
          lte_policy: "cellular_only",
          no_eligible_nodes: true,
          excluded_lte_count: 2,
          ranked_nodes: [],
        }),
      );
      const callsBefore = vi.mocked(api.getSmartState).mock.calls.length;
      await act(async () => {
        window.dispatchEvent(new CustomEvent("umiray:vpn-state", { detail: "disconnected" }));
      });
      expect(vi.mocked(api.getSmartState).mock.calls.length).toBeGreaterThan(callsBefore);
      const placeholder = el.querySelector<HTMLElement>(".umm-placeholder");
      expect(placeholder?.textContent).toContain(t("No servers for this network", undefined, "ru"));
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("serializes concurrent setSmartSettings saves so lte_filter is not overwritten", async () => {
    setupMocks();
    const resolvers: Array<(value: api.MobileSmartSettings) => void> = [];
    const sent: api.MobileSmartSettings[] = [];
    vi.mocked(api.setSmartSettings).mockImplementation(
      (next) =>
        new Promise<api.MobileSmartSettings>((resolve) => {
          sent.push(structuredClone(next));
          resolvers.push(resolve);
        }),
    );

    const { el, root } = await renderApp();
    try {
      await openSettingsTab(el);
      const block = el.querySelector<HTMLElement>("[data-lte-filter-block='true']")!;
      const cellularBtn = Array.from(block.querySelectorAll<HTMLButtonElement>("[role='radio']")).find(
        (b) => b.textContent === t("Cellular only", undefined, "ru"),
      )!;
      const keepHighPingBtn = Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-setting-row")).find(
        (b) => b.textContent?.includes(t("Keep high-ping servers", undefined, "ru")),
      )!;

      // Fire two updates back-to-back before the first IPC save finishes.
      await act(async () => {
        cellularBtn.click();
        keepHighPingBtn.click();
      });
      expect(sent).toHaveLength(1);
      expect(sent[0].lte_filter?.policy).toBe("cellular_only");

      // Resolve first save -> second save runs on top of the saved result.
      await act(async () => {
        resolvers[0](sent[0]);
      });
      expect(sent).toHaveLength(2);
      expect(sent[1]).toMatchObject({
        keep_high_ping: false,
        lte_filter: expect.objectContaining({ policy: "cellular_only" }),
      });
      await act(async () => {
        resolvers[1](sent[1]);
      });
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("refuses to overwrite Smart settings with defaults when initial getSmartSettings fails", async () => {
    setupMocks();
    vi.mocked(api.getSmartSettings).mockRejectedValue(new Error("read failed"));
    const { el, root } = await renderApp();
    try {
      await openSettingsTab(el);
      const keepHighPingBtn = Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-setting-row")).find(
        (b) => b.textContent?.includes(t("Keep high-ping servers", undefined, "ru")),
      )!;
      await act(async () => keepHighPingBtn.click());
      expect(api.setSmartSettings).not.toHaveBeenCalled();
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("triggers manual-refresh from the repeat selection button in the cache bar", async () => {
    setupMocks({
      smartState: {
        connected: true,
        active_node_id: "n-fi",
        ranked_nodes: [],
      },
    });
    vi.mocked(api.runSmartSelection).mockResolvedValue({
      snapshot: baseSnapshot(),
      state: baseSmartState(),
    });
    const { el, root } = await renderApp();
    try {
      const retryBtn = el.querySelector<HTMLButtonElement>(".umm-cache-action")!;
      expect(retryBtn).not.toBeNull();
      await act(async () => retryBtn.click());
      expect(api.runSmartSelection).toHaveBeenCalledWith("manual-refresh");
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("keeps fast polling and defers stale subscription refresh when VpnService already started Smart", async () => {
    vi.useFakeTimers();
    try {
      setupMocks({
        smartSettings: {
          sub_auto_update_enabled: true,
          sub_auto_update_hours: 1,
        },
        smartState: {
          connected: false,
          active_node_id: null,
          phase: "idle",
        },
      });
      vi.mocked(api.initialSnapshot).mockResolvedValue(
        baseSnapshot({ active_target: null, connection: { state: "disconnected" } }),
      );
      vi.mocked(api.listSources).mockResolvedValue([
        {
          id: "s1",
          name: "Main Sub",
          kind: "subscription-url",
          has_url: true,
          nodes_count: 2,
          enabled: true,
          last_updated_at: 1,
        } as api.RedactedSourceView,
      ]);
      const connectedSnap = baseSnapshot();
      vi.mocked(api.connectVpn).mockResolvedValue(connectedSnap);
      vi.mocked(api.runSmartSelection).mockResolvedValue({
        snapshot: connectedSnap,
        state: baseSmartState({ phase: "probing_transfer", phase_label: "checking servers…" }),
      });
      vi.mocked(api.getSmartState).mockResolvedValue(
        baseSmartState({ phase: "probing_transfer", phase_label: "checking servers…" }),
      );

      const { el, root } = await renderApp();
      try {
        // Connect while VpnService already started selection -> no subscription refresh yet!
        await act(async () => {
          el.querySelector<HTMLButtonElement>(".umm-power-row")!.click();
        });
        expect(api.runSmartSelection).toHaveBeenCalledWith("startup");
        expect(api.refreshAllSubscriptions).not.toHaveBeenCalled();

        // Fast poll runs while phase != idle.
        const callsAfterConnect = vi.mocked(api.getSmartState).mock.calls.length;
        await act(async () => {
          await vi.advanceTimersByTimeAsync(500);
        });
        expect(vi.mocked(api.getSmartState).mock.calls.length).toBeGreaterThan(callsAfterConnect);
        expect(api.refreshAllSubscriptions).not.toHaveBeenCalled();

        // Once selection reaches idle, deferred stale subscription refresh runs.
        vi.mocked(api.getSmartState).mockResolvedValue(baseSmartState({ phase: "idle" }));
        await act(async () => {
          await vi.advanceTimersByTimeAsync(500);
        });
        expect(api.refreshAllSubscriptions).toHaveBeenCalledTimes(1);
      } finally {
        await act(async () => root.unmount());
      }
    } finally {
      vi.useRealTimers();
    }
  });

  it("shows a non-blocking warning toast when manually selecting an LTE server on Wi-Fi", async () => {
    setupMocks({
      smartSettings: {
        lte_filter: {
          policy: "cellular_only",
          keywords: [...api.DEFAULT_MOBILE_LTE_KEYWORDS],
          match_source_name: false,
        },
      },
      smartState: {
        network_kind: "wifi",
        lte_policy: "cellular_only",
      },
    });
    const { el, root } = await renderApp();
    try {
      const modeFlip = el.querySelector<HTMLButtonElement>(".umm-mode-flip")!;
      await act(async () => modeFlip.click());
      const manualLteRow = Array.from(el.querySelectorAll<HTMLButtonElement>(".umm-srv-row")).find(
        (r) => r.textContent?.includes("Moscow LTE"),
      )!;
      await act(async () => manualLteRow.click());
      expect(api.selectTarget).toHaveBeenCalledWith(5, { kind: "node", node_id: "n-lte" });
      expect(api.switchActiveProxy).toHaveBeenCalledWith("n-lte", "Moscow LTE");
      expect(document.body.textContent).toContain(
        t("LTE server selected on a wired or Wi-Fi network", undefined, "ru"),
      );
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("does not lose deferred refreshAllSubscriptions when getSmartPoolCache resolves late on idle transition", async () => {
    vi.useFakeTimers();
    try {
      setupMocks({
        smartSettings: {
          sub_auto_update_enabled: true,
          sub_auto_update_hours: 1,
        },
        smartState: {
          connected: false,
          active_node_id: null,
          phase: "idle",
        },
      });
      vi.mocked(api.initialSnapshot).mockResolvedValue(
        baseSnapshot({ active_target: null, connection: { state: "disconnected" } }),
      );
      vi.mocked(api.listSources).mockResolvedValue([
        {
          id: "s1",
          name: "Main Sub",
          kind: "subscription-url",
          has_url: true,
          nodes_count: 2,
          enabled: true,
          last_updated_at: 1,
        } as api.RedactedSourceView,
      ]);
      const connectedSnap = baseSnapshot();
      vi.mocked(api.connectVpn).mockResolvedValue(connectedSnap);
      vi.mocked(api.runSmartSelection).mockResolvedValue({
        snapshot: connectedSnap,
        state: baseSmartState({ phase: "probing_transfer", phase_label: "checking servers…" }),
      });
      vi.mocked(api.getSmartState).mockResolvedValue(
        baseSmartState({ phase: "probing_transfer", phase_label: "checking servers…" }),
      );

      let resolvePoolCache!: (cache: api.SmartPoolCache) => void;
      const delayedPoolCache = new Promise<api.SmartPoolCache>((resolve) => {
        resolvePoolCache = resolve;
      });
      vi.mocked(api.getSmartPoolCache).mockResolvedValue({ ...api.EMPTY_SMART_POOL_CACHE });

      const { el, root } = await renderApp();
      try {
        await act(async () => {
          el.querySelector<HTMLButtonElement>(".umm-power-row")!.click();
        });
        expect(api.runSmartSelection).toHaveBeenCalledWith("startup");
        expect(api.refreshAllSubscriptions).not.toHaveBeenCalled();

        // Transition to idle while getSmartPoolCache is delayed so effect cleanup runs first.
        vi.mocked(api.getSmartState).mockResolvedValue(baseSmartState({ phase: "idle" }));
        vi.mocked(api.getSmartPoolCache).mockReturnValueOnce(delayedPoolCache);

        await act(async () => {
          await vi.advanceTimersByTimeAsync(500);
        });
        // Flush React state update / effect cleanup before pool cache resolves.
        expect(api.refreshAllSubscriptions).not.toHaveBeenCalled();

        await act(async () => {
          resolvePoolCache({ ...api.EMPTY_SMART_POOL_CACHE });
          await Promise.resolve();
        });
        expect(api.refreshAllSubscriptions).toHaveBeenCalledTimes(1);
      } finally {
        await act(async () => root.unmount());
      }
    } finally {
      vi.useRealTimers();
    }
  });

  it("triggers manual-refresh from the empty Smart list button when VPN is connected", async () => {
    setupMocks({
      smartState: {
        connected: true,
        active_node_id: null,
        no_eligible_nodes: false,
        ranked_nodes: [],
      },
    });
    const connectedWithoutTarget = baseSnapshot({ active_target: null });
    vi.mocked(api.initialSnapshot).mockResolvedValue(connectedWithoutTarget);
    vi.mocked(api.runSmartSelection).mockResolvedValue({
      snapshot: baseSnapshot(),
      state: baseSmartState(),
    });
    const { el, root } = await renderApp();
    try {
      const placeholderBtn = el.querySelector<HTMLButtonElement>("button.umm-placeholder")!;
      expect(placeholderBtn).not.toBeNull();
      expect(placeholderBtn.textContent).toContain(t("Tunnel active", undefined, "ru"));
      await act(async () => placeholderBtn.click());
      expect(api.runSmartSelection).toHaveBeenCalledWith("manual-refresh");
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("refreshes smartState and displays no_eligible_nodes when disconnected event arrives during disconnectVpn", async () => {
    setupMocks({
      smartSettings: {
        lte_filter: {
          policy: "cellular_only",
          keywords: [...api.DEFAULT_MOBILE_LTE_KEYWORDS],
          match_source_name: false,
        },
      },
      smartState: {
        connected: true,
        active_node_id: "n-lte",
        network_kind: "cellular",
        lte_policy: "cellular_only",
        no_eligible_nodes: false,
        ranked_nodes: [],
      },
    });

    let resolveDisconnect!: (snap: api.ServiceSnapshot) => void;
    const disconnectPromise = new Promise<api.ServiceSnapshot>((resolve) => {
      resolveDisconnect = resolve;
    });
    vi.mocked(api.disconnectVpn).mockReturnValueOnce(disconnectPromise);

    const { el, root } = await renderApp();
    try {
      const powerBtn = el.querySelector<HTMLButtonElement>(".umm-power-row")!;
      const callsBeforeDisconnect = vi.mocked(api.getSmartState).mock.calls.length;

      // Start manual disconnect (disconnectVpn is still pending).
      await act(async () => {
        powerBtn.click();
      });

      // Prepare updated smartState and dispatch "disconnected" event while disconnectingRef is true.
      vi.mocked(api.getSmartState).mockResolvedValue(
        baseSmartState({
          connected: false,
          active_node_id: null,
          network_kind: "wifi",
          lte_policy: "cellular_only",
          no_eligible_nodes: true,
          excluded_lte_count: 2,
          ranked_nodes: [],
        }),
      );
      await act(async () => {
        window.dispatchEvent(new CustomEvent("umiray:vpn-state", { detail: "disconnected" }));
      });
      // Buffered while disconnectVpn is still in flight.
      expect(vi.mocked(api.getSmartState).mock.calls.length).toBe(callsBeforeDisconnect);

      // Resolve disconnectVpn -> finally refreshes getSmartState and displays no_eligible_nodes.
      await act(async () => {
        resolveDisconnect(
          baseSnapshot({ active_target: null, connection: { state: "disconnected" } }),
        );
        await Promise.resolve();
      });

      expect(vi.mocked(api.getSmartState).mock.calls.length).toBeGreaterThan(callsBeforeDisconnect);
      const placeholder = el.querySelector<HTMLElement>(".umm-placeholder");
      expect(placeholder?.textContent).toContain(t("No servers for this network", undefined, "ru"));
    } finally {
      await act(async () => root.unmount());
    }
  });

  it("runs Smart selection on Connect when active xray-profile is excluded by always_exclude", async () => {
    const lteFullProfile: api.RedactedNodeView = {
      id: "n-lte-profile",
      source_id: "sub-1",
      display_name: "LTE \u0431\u0435\u043b\u044b\u0435 \u0441\u043f\u0438\u0441\u043a\u0438",
      protocol: "xray-profile",
      is_lte: true,
      lte_source: "keyword",
      lte_matched_keyword: "lte",
      lte_override: null,
    };
    const regularNode: api.RedactedNodeView = {
      id: "n-reg",
      source_id: "sub-1",
      display_name: "Sweden 2",
      protocol: "vless",
      is_lte: false,
      lte_source: "none",
      lte_override: null,
    };
    setupMocks({
      nodes: [lteFullProfile, regularNode],
      smartSettings: {
        lte_filter: {
          policy: "always_exclude",
          keywords: [...api.DEFAULT_MOBILE_LTE_KEYWORDS],
          match_source_name: false,
        },
      },
      smartState: {
        connected: false,
        manual_mode: false,
        active_node_id: "n-lte-profile",
        network_kind: "wifi",
        lte_policy: "always_exclude",
        excluded_lte_count: 1,
        ranked_nodes: [],
      },
    });
    vi.mocked(api.initialSnapshot).mockResolvedValue(
      baseSnapshot({
        active_target: { kind: "node", node_id: "n-lte-profile" },
        connection: { state: "disconnected" },
      }),
    );
    vi.mocked(api.connectVpn).mockResolvedValue(
      baseSnapshot({
        active_target: { kind: "node", node_id: "n-reg" },
        connection: {
          state: "connected",
          engine: "xray",
          pid: 1,
          mixed_port: 2080,
          config_sha256: "abc",
          rulesets_materialized: true,
        },
      }),
    );

    const { el, root } = await renderApp();
    try {
      const powerBtn = el.querySelector<HTMLButtonElement>(".umm-power-row")!;
      await act(async () => {
        powerBtn.click();
        await Promise.resolve();
      });
      await act(async () => {
        await Promise.resolve();
      });
      expect(api.connectVpn).toHaveBeenCalledWith(true, false);
      expect(api.runSmartSelection).toHaveBeenCalledWith("startup");
    } finally {
      await act(async () => root.unmount());
    }
  });
});
