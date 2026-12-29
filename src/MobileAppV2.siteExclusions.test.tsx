// @vitest-environment happy-dom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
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
    editXrayRoutes: vi.fn(async () => []),
  };
});

function makeSnapshot(revision = 5, connected = false): api.ServiceSnapshot {
  return {
    revision,
    active_connection_id: "default",
    active_engine: "xray",
    active_route_profile_id: "preset-smart-ru",
    active_target: { kind: "node", node_id: "n-fi" },
    sources_count: 1,
    nodes_count: 1,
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
    connection: connected
      ? {
          state: "connected",
          engine: "xray",
          pid: 1234,
          mixed_port: 2080,
          config_sha256: "abc",
          rulesets_materialized: true,
        }
      : { state: "disconnected" },
  };
}

function setupMocks(initialRouting: api.MobileRoutingState) {
  let routingState: api.MobileRoutingState = structuredClone(initialRouting);
  let rev = 5;

  vi.mocked(api.appMeta).mockResolvedValue({
    is_dev: true,
    app_name: "umiray-dev",
    version: "2.0.0",
    service_socket: "android://umiray",
    service_connected: true,
  });
  vi.mocked(api.initialSnapshot).mockImplementation(async () => makeSnapshot(rev, false));
  vi.mocked(api.listNodes).mockResolvedValue([
    { id: "n-fi", name: "Finland #1", display_name: "Finland #1", protocol: "vless" },
  ]);
  vi.mocked(api.listSources).mockResolvedValue([
    { id: "s1", name: "Main", kind: "subscription-url", has_url: true, nodes_count: 1, enabled: true },
  ]);
  vi.mocked(api.getMobileRouting).mockImplementation(async () => structuredClone(routingState));
  vi.mocked(api.setMobileRouting).mockImplementation(async (_expectedRev, next) => {
    rev += 1;
    routingState = structuredClone({
      ...next,
      site_rules: Array.isArray(next.site_rules) ? next.site_rules : [],
    });
    return {
      snapshot: makeSnapshot(rev, false),
      routing: structuredClone(routingState),
    };
  });
  vi.mocked(api.getSettings).mockResolvedValue(null as unknown as api.SettingsBundle);
  vi.mocked(api.getExcludedApps).mockResolvedValue([]);
  vi.mocked(api.getSmartSettings).mockResolvedValue({
    ...api.DEFAULT_MOBILE_SMART_SETTINGS,
    sub_auto_update_enabled: false,
  });
  vi.mocked(api.getDnsState).mockResolvedValue({ ...api.EMPTY_MOBILE_DNS_STATE });
  vi.mocked(api.getDeviceIdentity).mockResolvedValue(null);
  vi.mocked(api.getSmartState).mockResolvedValue({
    phase: "idle",
    phase_label: "",
    check_depth_setting: "auto",
    effective_depth: "basic",
    network_kind: "wifi",
    network_key: "wifi:wlan0:home",
    network_generation: 1,
    session_generation: 1,
    run_id: 1,
    connected: false,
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
  });
  vi.mocked(api.getSmartPoolCache).mockResolvedValue({ ...api.EMPTY_SMART_POOL_CACHE });
  vi.mocked(api.getVpnStats).mockResolvedValue({ ...api.EMPTY_VPN_STATS });
  vi.mocked(api.getTrafficStats).mockResolvedValue({
    rx_bytes: 0,
    tx_bytes: 0,
    connected_since_ms: 0,
    is_running: false,
    service_state: "disconnected",
  });
  vi.mocked(api.refreshAllSubscriptions).mockResolvedValue({
    snapshot: makeSnapshot(rev, false),
    failed: [],
    refreshed: 0,
    not_modified: 1,
  });
  vi.mocked(api.editXrayRoutes).mockResolvedValue([]);
  vi.mocked(api.flushStatsCheckpoint).mockResolvedValue(true);

  return { getRouting: () => routingState };
}

function setInputValue(input: HTMLInputElement, value: string) {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  setter?.call(input, value);
  input.dispatchEvent(new Event("input", { bubbles: true }));
}

async function mountOnRoutesTab(): Promise<{ el: HTMLDivElement; root: Root; section: HTMLElement }> {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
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
  const tabs = el.querySelectorAll<HTMLButtonElement>(".umm-b-tab");
  await act(async () => {
    tabs[1].click();
  });
  const section = el.querySelector<HTMLElement>('[data-site-exclusions="true"]')!;
  return { el, root, section };
}

function findButton(root: ParentNode, text: string): HTMLButtonElement {
  const btn = Array.from(root.querySelectorAll<HTMLButtonElement>("button")).find(
    (b) => b.textContent?.trim() === text,
  );
  if (!btn) throw new Error(`Button not found: ${text}`);
  return btn;
}

describe("MobileAppV2 site exclusions", () => {
  afterEach(() => {
    document.body.innerHTML = "";
    vi.unstubAllGlobals();
    vi.clearAllMocks();
  });

  it("добавляет domain_suffix (direct), domain_exact (proxy), cidr (block) и удаляет правило", async () => {
    setupMocks({
      adblock: false,
      ru_direct: true,
      lan_direct: true,
      default_direct: false,
      categories: {},
      site_rules: [],
    });

    const { el, root, section } = await mountOnRoutesTab();
    try {
      const input = section.querySelector<HTMLInputElement>('input[type="text"]')!;
      const addBtn = findButton(section, "Добавить");
      expect(addBtn.disabled).toBe(true);
      expect(section.textContent).toContain("Исключений сайтов пока нет.");

      // 1. domain_suffix + direct (default)
      await act(async () => {
        setInputValue(input, "  Example.COM  ");
      });
      expect(addBtn.disabled).toBe(false);
      await act(async () => {
        addBtn.click();
      });

      expect(api.setMobileRouting).toHaveBeenLastCalledWith(
        5,
        expect.objectContaining({
          site_rules: [
            { pattern: "example.com", match_type: "domain_suffix", action: "direct" },
          ],
        }),
      );
      expect(input.value).toBe("");
      expect(section.textContent).toContain("example.com");
      expect(section.textContent).toContain("Напрямую");
      expect(section.textContent).toContain("суффикс");

      // 2. domain_exact + proxy
      await act(async () => {
        findButton(section, "Точный домен").click();
        findButton(section, "Через VPN").click();
        setInputValue(input, "api.openai.com");
      });
      await act(async () => {
        addBtn.click();
      });

      expect(api.setMobileRouting).toHaveBeenLastCalledWith(
        6,
        expect.objectContaining({
          site_rules: [
            { pattern: "example.com", match_type: "domain_suffix", action: "direct" },
            { pattern: "api.openai.com", match_type: "domain_exact", action: "proxy" },
          ],
        }),
      );
      expect(section.textContent).toContain("api.openai.com");
      expect(section.textContent).toContain("VPN");
      expect(section.textContent).toContain("точный");

      // 3. CIDR auto-detection + block (after submit above, match type resets to default untouched)
      await act(async () => {
        findButton(section, "Блокировать").click();
        setInputValue(input, "1.2.3.0/24");
      });
      expect(section.textContent).toContain("Распознан IP/CIDR");
      await act(async () => {
        addBtn.click();
      });

      expect(api.setMobileRouting).toHaveBeenLastCalledWith(
        7,
        expect.objectContaining({
          site_rules: [
            { pattern: "example.com", match_type: "domain_suffix", action: "direct" },
            { pattern: "api.openai.com", match_type: "domain_exact", action: "proxy" },
            { pattern: "1.2.3.0/24", match_type: "cidr", action: "block" },
          ],
        }),
      );
      expect(section.textContent).toContain("1.2.3.0/24");
      expect(section.textContent).toContain("Блок");
      expect(section.textContent).toContain("CIDR");

      // 4. Delete middle rule
      const delBtn = section.querySelector<HTMLButtonElement>(
        'button[aria-label="Удалить правило для api.openai.com"]',
      )!;
      await act(async () => {
        delBtn.click();
      });

      expect(api.setMobileRouting).toHaveBeenLastCalledWith(
        8,
        expect.objectContaining({
          site_rules: [
            { pattern: "example.com", match_type: "domain_suffix", action: "direct" },
            { pattern: "1.2.3.0/24", match_type: "cidr", action: "block" },
          ],
        }),
      );
      expect(section.querySelector('button[aria-label="Удалить правило для api.openai.com"]')).toBeNull();
      expect(section.textContent).toContain("example.com");
      expect(section.textContent).toContain("1.2.3.0/24");
    } finally {
      await act(async () => root.unmount());
      el.remove();
    }
  });

  it("валидирует ввод, запрещает дубли и показывает ошибку от setMobileRouting", async () => {
    setupMocks({
      adblock: false,
      ru_direct: true,
      lan_direct: true,
      default_direct: false,
      categories: {},
      site_rules: [{ pattern: "example.com", match_type: "domain_suffix", action: "direct" }],
    });

    const { el, root, section } = await mountOnRoutesTab();
    try {
      const input = section.querySelector<HTMLInputElement>('input[type="text"]')!;
      const addBtn = findButton(section, "Добавить");

      // Invalid URL with scheme/path
      await act(async () => {
        setInputValue(input, "https://bad.example/path");
      });
      await act(async () => {
        addBtn.click();
      });
      expect(api.setMobileRouting).not.toHaveBeenCalled();
      expect(section.querySelector('[role="alert"]')?.textContent).toContain("корректный домен");

      // Duplicate rule
      await act(async () => {
        setInputValue(input, "example.com");
      });
      await act(async () => {
        addBtn.click();
      });
      expect(api.setMobileRouting).not.toHaveBeenCalled();
      expect(section.querySelector('[role="alert"]')?.textContent).toContain("уже добавлено");

      // Backend rejection displays server error and rolls back rule list
      vi.mocked(api.setMobileRouting).mockRejectedValueOnce(new Error("Invalid pattern on server"));
      await act(async () => {
        setInputValue(input, "fail.example");
      });
      await act(async () => {
        addBtn.click();
      });
      expect(api.setMobileRouting).toHaveBeenCalledTimes(1);
      expect(section.querySelector('[role="alert"]')?.textContent).toContain("Invalid pattern on server");
      expect(input.value).toBe("fail.example");
      expect(section.querySelector('button[aria-label="Удалить правило для fail.example"]')).toBeNull();
      expect(section.querySelector('button[aria-label="Удалить правило для example.com"]')).not.toBeNull();
    } finally {
      await act(async () => root.unmount());
      el.remove();
    }
  });

  it("сохраняет site_rules при переключении AdBlock и RU напрямую", async () => {
    const initialRules: api.SiteExclusionRule[] = [
      { pattern: "corp.example", match_type: "domain_suffix", action: "direct" },
      { pattern: "10.20.0.0/16", match_type: "cidr", action: "direct" },
    ];
    setupMocks({
      adblock: false,
      ru_direct: true,
      lan_direct: true,
      default_direct: false,
      categories: {},
      site_rules: initialRules,
    });

    const { el, root } = await mountOnRoutesTab();
    try {
      const quickSection = el.querySelector<HTMLElement>('[data-route-section="quick"]')!;
      const quickBtns = quickSection.querySelectorAll<HTMLButtonElement>("button.umm-hl-cell");

      await act(async () => {
        quickBtns[0].click(); // AdBlock on
      });
      expect(api.setMobileRouting).toHaveBeenLastCalledWith(
        5,
        expect.objectContaining({
          adblock: true,
          ru_direct: true,
          site_rules: initialRules,
        }),
      );

      await act(async () => {
        quickBtns[1].click(); // RU direct off
      });
      expect(api.setMobileRouting).toHaveBeenLastCalledWith(
        6,
        expect.objectContaining({
          adblock: true,
          ru_direct: false,
          site_rules: initialRules,
        }),
      );
    } finally {
      await act(async () => root.unmount());
      el.remove();
    }
  });

  it("getMobileRouting нормализует отсутствующий site_rules в [] в preview-режиме", async () => {
    const actual = await vi.importActual<typeof import("./v2Api")>("./v2Api");
    const state = await actual.getMobileRouting();
    expect(state.site_rules).toEqual([]);
  });

  it("P1 #1: ошибка getMobileRouting блокирует перезапись AdBlock/RU Direct и не теряет ранее загруженные site_rules", async () => {
    setupMocks({
      adblock: false,
      ru_direct: true,
      lan_direct: true,
      default_direct: false,
      categories: {},
      site_rules: [],
    });
    vi.mocked(api.getMobileRouting).mockRejectedValueOnce(new Error("sqlite busy"));

    const { el, root, section } = await mountOnRoutesTab();
    try {
      const quickSection = el.querySelector<HTMLElement>('[data-route-section="quick"]')!;
      const quickBtns = quickSection.querySelectorAll<HTMLButtonElement>("button.umm-hl-cell");
      const input = section.querySelector<HTMLInputElement>('input[type="text"]')!;
      const addBtn = findButton(section, "Добавить");
      const form = section.querySelector<HTMLFormElement>("form")!;

      expect(quickBtns[0].disabled).toBe(true);
      expect(quickBtns[1].disabled).toBe(true);
      expect(input.disabled).toBe(true);
      expect(addBtn.disabled).toBe(true);
      expect(section.querySelector('[role="alert"]')?.textContent).toContain(
        "Не удалось загрузить настройки маршрутизации. Повторите попытку.",
      );

      await act(async () => {
        quickBtns[0].click();
        quickBtns[1].click();
        form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
      });
      expect(api.setMobileRouting).not.toHaveBeenCalled();

      // Network tab satellites are also disabled before routing loads
      const tabs = el.querySelectorAll<HTMLButtonElement>(".umm-b-tab");
      await act(async () => {
        tabs[0].click();
      });
      expect(el.querySelector<HTMLButtonElement>(".umm-sat.is-left")?.disabled).toBe(true);
      expect(el.querySelector<HTMLButtonElement>(".umm-sat.is-right")?.disabled).toBe(true);
    } finally {
      await act(async () => root.unmount());
      el.remove();
    }

    // Subsequent failed reload preserves already loaded site_rules instead of resetting to []
    const savedRules: api.SiteExclusionRule[] = [
      { pattern: "keep.example", match_type: "domain_suffix", action: "direct" },
    ];
    setupMocks({
      adblock: false,
      ru_direct: true,
      lan_direct: true,
      default_direct: false,
      categories: {},
      site_rules: savedRules,
    });
    const mounted2 = await mountOnRoutesTab();
    try {
      expect(mounted2.section.textContent).toContain("keep.example");
      vi.mocked(api.getMobileRouting).mockRejectedValueOnce(new Error("transient error"));
      await act(async () => {
        vi.mocked(api.setMobileRouting).mockRejectedValueOnce(new Error("write failed"));
        const quickBtns = mounted2.el.querySelectorAll<HTMLButtonElement>(
          '[data-route-section="quick"] button.umm-hl-cell',
        );
        quickBtns[0].click();
      });
      expect(mounted2.section.textContent).toContain("keep.example");
    } finally {
      await act(async () => mounted2.root.unmount());
      mounted2.el.remove();
    }
  });

  it("P2 #3: поддерживает IDN, ведущие *. и ., хвостовую точку, а также нормализацию IPv4/IPv6 CIDR", async () => {
    setupMocks({
      adblock: false,
      ru_direct: true,
      lan_direct: true,
      default_direct: false,
      categories: {},
      site_rules: [],
    });

    const { el, root, section } = await mountOnRoutesTab();
    try {
      const input = section.querySelector<HTMLInputElement>('input[type="text"]')!;
      const addBtn = findButton(section, "Добавить");

      // IDN domain (пример.рф -> punycode)
      await act(async () => {
        setInputValue(input, "пример.рф");
      });
      await act(async () => {
        addBtn.click();
      });
      expect(api.setMobileRouting).toHaveBeenLastCalledWith(
        5,
        expect.objectContaining({
          site_rules: [
            { pattern: "xn--e1afmkfd.xn--p1ai", match_type: "domain_suffix", action: "direct" },
          ],
        }),
      );

      // *.example.com (domain_suffix)
      await act(async () => {
        setInputValue(input, "*.example.com");
      });
      await act(async () => {
        addBtn.click();
      });
      expect(api.setMobileRouting).toHaveBeenLastCalledWith(
        6,
        expect.objectContaining({
          site_rules: expect.arrayContaining([
            { pattern: "example.com", match_type: "domain_suffix", action: "direct" },
          ]),
        }),
      );

      // .example.net (domain_suffix)
      await act(async () => {
        setInputValue(input, ".example.net");
      });
      await act(async () => {
        addBtn.click();
      });
      expect(api.setMobileRouting).toHaveBeenLastCalledWith(
        7,
        expect.objectContaining({
          site_rules: expect.arrayContaining([
            { pattern: "example.net", match_type: "domain_suffix", action: "direct" },
          ]),
        }),
      );

      // example.org. (domain_exact)
      await act(async () => {
        findButton(section, "Точный домен").click();
        setInputValue(input, "example.org.");
      });
      await act(async () => {
        addBtn.click();
      });
      expect(api.setMobileRouting).toHaveBeenLastCalledWith(
        8,
        expect.objectContaining({
          site_rules: expect.arrayContaining([
            { pattern: "example.org", match_type: "domain_exact", action: "direct" },
          ]),
        }),
      );

      // *.example.com is rejected for domain_exact
      const callsBeforeExactWildcard = vi.mocked(api.setMobileRouting).mock.calls.length;
      await act(async () => {
        findButton(section, "Точный домен").click();
        setInputValue(input, "*.example.com");
      });
      await act(async () => {
        addBtn.click();
      });
      expect(api.setMobileRouting).toHaveBeenCalledTimes(callsBeforeExactWildcard);
      expect(section.querySelector('[role="alert"]')?.textContent).toContain("корректный домен");

      // CIDR: single IPv4 normalized to /32 and duplicate check catches 1.2.3.4/32
      await act(async () => {
        findButton(section, "IP / CIDR").click();
        setInputValue(input, "1.2.3.4");
      });
      await act(async () => {
        addBtn.click();
      });
      expect(api.setMobileRouting).toHaveBeenLastCalledWith(
        9,
        expect.objectContaining({
          site_rules: expect.arrayContaining([
            { pattern: "1.2.3.4/32", match_type: "cidr", action: "direct" },
          ]),
        }),
      );

      const callsBeforeDupCidr = vi.mocked(api.setMobileRouting).mock.calls.length;
      await act(async () => {
        findButton(section, "IP / CIDR").click();
        setInputValue(input, "1.2.3.4/32");
      });
      await act(async () => {
        addBtn.click();
      });
      expect(api.setMobileRouting).toHaveBeenCalledTimes(callsBeforeDupCidr);
      expect(section.querySelector('[role="alert"]')?.textContent).toContain("уже добавлено");

      // Valid CIDR with host bits is NOT blocked and normalizes to network prefix
      await act(async () => {
        findButton(section, "IP / CIDR").click();
        setInputValue(input, "203.0.113.129/24");
      });
      await act(async () => {
        addBtn.click();
      });
      expect(api.setMobileRouting).toHaveBeenLastCalledWith(
        10,
        expect.objectContaining({
          site_rules: expect.arrayContaining([
            { pattern: "203.0.113.0/24", match_type: "cidr", action: "direct" },
          ]),
        }),
      );

      // IPv6 canonical normalization & duplicate detection
      await act(async () => {
        findButton(section, "IP / CIDR").click();
        setInputValue(input, "2001:0DB8:0:0:0:0:0:AB");
      });
      await act(async () => {
        addBtn.click();
      });
      expect(api.setMobileRouting).toHaveBeenLastCalledWith(
        11,
        expect.objectContaining({
          site_rules: expect.arrayContaining([
            { pattern: "2001:db8::ab/128", match_type: "cidr", action: "direct" },
          ]),
        }),
      );

      const callsBeforeDupV6 = vi.mocked(api.setMobileRouting).mock.calls.length;
      await act(async () => {
        findButton(section, "IP / CIDR").click();
        setInputValue(input, "2001:db8::ab/128");
      });
      await act(async () => {
        addBtn.click();
      });
      expect(api.setMobileRouting).toHaveBeenCalledTimes(callsBeforeDupV6);
      expect(section.querySelector('[role="alert"]')?.textContent).toContain("уже добавлено");
    } finally {
      await act(async () => root.unmount());
      el.remove();
    }
  });

  it("P2 #4: внешний STOP во время упавшего setMobileRouting откатывает оптимистическое состояние через getMobileRouting без connectVpn", async () => {
    const savedRules: api.SiteExclusionRule[] = [
      { pattern: "saved.example", match_type: "domain_suffix", action: "direct" },
    ];
    setupMocks({
      adblock: false,
      ru_direct: true,
      lan_direct: true,
      default_direct: false,
      categories: {},
      site_rules: savedRules,
    });
    vi.mocked(api.initialSnapshot).mockResolvedValue(makeSnapshot(5, true));
    vi.mocked(api.getTrafficStats).mockResolvedValue({
      rx_bytes: 128,
      tx_bytes: 64,
      connected_since_ms: Date.now(),
      is_running: true,
      service_state: "connected",
    });

    let rejectRouting!: (err: Error) => void;
    vi.mocked(api.setMobileRouting).mockImplementationOnce(
      () => new Promise((_res, rej) => { rejectRouting = rej; }),
    );

    const { el, root, section } = await mountOnRoutesTab();
    try {
      const shell = el.querySelector<HTMLElement>(".umm-shell")!;
      expect(shell.dataset.state).toBe("connected");
      expect(section.textContent).toContain("saved.example");

      const input = section.querySelector<HTMLInputElement>('input[type="text"]')!;
      const addBtn = findButton(section, "Добавить");
      await act(async () => {
        setInputValue(input, "optimistic.example");
      });
      await act(async () => {
        addBtn.click();
      });
      // Optimistically rendered while setMobileRouting is pending
      expect(section.textContent).toContain("optimistic.example");
      const getRoutingCallsBeforeReject = vi.mocked(api.getMobileRouting).mock.calls.length;

      // External STOP bumps actionEpochRef
      vi.mocked(api.initialSnapshot).mockResolvedValue(makeSnapshot(5, false));
      vi.mocked(api.getTrafficStats).mockResolvedValue({
        rx_bytes: 0,
        tx_bytes: 0,
        connected_since_ms: 0,
        is_running: false,
        service_state: "disconnected",
      });
      await act(async () => {
        window.dispatchEvent(new CustomEvent("umiray:vpn-state", { detail: "disconnected" }));
      });
      expect(shell.dataset.state).toBe("disconnected");

      // Now pending setMobileRouting rejects after epoch change
      await act(async () => {
        rejectRouting(new Error("save failed after stop"));
      });

      expect(vi.mocked(api.getMobileRouting).mock.calls.length).toBeGreaterThan(
        getRoutingCallsBeforeReject,
      );
      expect(api.connectVpn).not.toHaveBeenCalled();
      expect(shell.dataset.state).toBe("disconnected");
      expect(section.textContent).not.toContain("optimistic.example");
      expect(section.textContent).toContain("saved.example");
    } finally {
      await act(async () => root.unmount());
      el.remove();
    }
  });

  it("P2 #4: успешный setMobileRouting после внешнего STOP обновляет routing, но не вызывает connectVpn", async () => {
    setupMocks({
      adblock: false,
      ru_direct: true,
      lan_direct: true,
      default_direct: false,
      categories: {},
      site_rules: [],
    });
    vi.mocked(api.initialSnapshot).mockResolvedValue(makeSnapshot(5, true));
    vi.mocked(api.getTrafficStats).mockResolvedValue({
      rx_bytes: 128,
      tx_bytes: 64,
      connected_since_ms: Date.now(),
      is_running: true,
      service_state: "connected",
    });

    let resolveRouting!: (res: { snapshot: api.ServiceSnapshot; routing: api.MobileRoutingState }) => void;
    vi.mocked(api.setMobileRouting).mockImplementationOnce(
      () => new Promise((res) => { resolveRouting = res; }),
    );

    const { el, root, section } = await mountOnRoutesTab();
    try {
      const shell = el.querySelector<HTMLElement>(".umm-shell")!;
      const input = section.querySelector<HTMLInputElement>('input[type="text"]')!;
      const addBtn = findButton(section, "Добавить");
      await act(async () => {
        setInputValue(input, "confirmed.example");
      });
      await act(async () => {
        addBtn.click();
      });

      vi.mocked(api.initialSnapshot).mockResolvedValue(makeSnapshot(5, false));
      vi.mocked(api.getTrafficStats).mockResolvedValue({
        rx_bytes: 0,
        tx_bytes: 0,
        connected_since_ms: 0,
        is_running: false,
        service_state: "disconnected",
      });
      await act(async () => {
        window.dispatchEvent(new CustomEvent("umiray:vpn-state", { detail: "disconnected" }));
      });
      expect(shell.dataset.state).toBe("disconnected");

      await act(async () => {
        resolveRouting({
          snapshot: makeSnapshot(6, true),
          routing: {
            adblock: false,
            ru_direct: true,
            lan_direct: true,
            default_direct: false,
            categories: {},
            site_rules: [{ pattern: "canonical.example", match_type: "domain_suffix", action: "direct" }],
          },
        });
      });

      expect(api.connectVpn).not.toHaveBeenCalled();
      expect(shell.dataset.state).toBe("disconnected");
      expect(section.textContent).toContain("canonical.example");
    } finally {
      await act(async () => root.unmount());
      el.remove();
    }
  });

  it("P1: сохраняет подтверждённые site_rules при ошибке переподключения connectVpn и сбое повторного getMobileRouting", async () => {
    setupMocks({
      adblock: false,
      ru_direct: true,
      lan_direct: true,
      default_direct: false,
      categories: {},
      site_rules: [],
    });
    vi.mocked(api.initialSnapshot).mockResolvedValue(makeSnapshot(5, true));
    vi.mocked(api.getTrafficStats).mockResolvedValue({
      rx_bytes: 128,
      tx_bytes: 64,
      connected_since_ms: Date.now(),
      is_running: true,
      service_state: "connected",
    });

    const { el, root, section } = await mountOnRoutesTab();
    try {
      const input = section.querySelector<HTMLInputElement>('input[type="text"]')!;
      const addBtn = findButton(section, "Добавить");

      vi.mocked(api.connectVpn).mockRejectedValueOnce(new Error("reload failed"));
      vi.mocked(api.getMobileRouting).mockRejectedValueOnce(new Error("reload routing failed"));

      await act(async () => {
        setInputValue(input, "saved-despite-reconnect-err.example");
      });
      await act(async () => {
        addBtn.click();
      });

      // Подтверждённое правило остаётся в UI и не откатывается к prevRouting
      expect(section.textContent).toContain("saved-despite-reconnect-err.example");

      // Последующее переключение AdBlock сохраняет подтверждённое исключение
      const quickBtns = el.querySelectorAll<HTMLButtonElement>(
        '[data-route-section="quick"] button.umm-hl-cell',
      );
      await act(async () => {
        quickBtns[0].click();
      });
      expect(api.setMobileRouting).toHaveBeenLastCalledWith(
        6,
        expect.objectContaining({
          adblock: true,
          site_rules: [
            {
              pattern: "saved-despite-reconnect-err.example",
              match_type: "domain_suffix",
              action: "direct",
            },
          ],
        }),
      );
    } finally {
      await act(async () => root.unmount());
      el.remove();
    }
  });
});
