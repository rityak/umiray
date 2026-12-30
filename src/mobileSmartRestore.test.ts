import { describe, expect, it } from "vitest";
import {
  aggregateServerStats,
  formatBytes,
  formatBytesRu,
  formatDurationCompact,
  formatDurationStats,
  formatRelativeAge,
  formatSessionClock,
  restoreSmartPoolView,
  stabilizeReserveOrder,
  type SmartPoolItem,
} from "./mobileSmartRestore";
import type { RedactedNodeView, SmartPoolCache, SmartStateView } from "./v2Api";

const helpers = {
  stripFlag: (t: string) => t.replace(/^[\s\u{1F1E6}-\u{1F1FF}]+/u, "").trim() || t,
  extractFlag: (name: string) => (name.includes("Finland") ? "FI" : name.includes("Germany") ? "DE" : null),
  getProto: (n: RedactedNodeView) => String(n.protocol ?? "vless"),
};

const nodes: RedactedNodeView[] = [
  { id: "n-fi", name: "Finland #1", display_name: "Finland #1", protocol: "vless" },
  { id: "n-de", name: "Germany #2", display_name: "Germany #2", protocol: "trojan" },
  { id: "n-nl", name: "Netherlands #3", display_name: "Netherlands #3", protocol: "vless" },
];

function makeSmartState(overrides: Partial<SmartStateView> = {}): SmartStateView {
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
    last_decision: { kind: "idle" },
    ranked_nodes: [],
    ...overrides,
  };
}

describe("restoreSmartPoolView", () => {
  it("оставляет активный выход и четыре актуальных резерва в снимке и кэше", () => {
    const compatNodes = Array.from({ length: 10 }, (_, i) => ({ ...nodes[0], id: String(i) }));
    const ranked_nodes = compatNodes.map(({ id }) => ({
      node_id: id, ping_ms: 50, speed_kbps: null, transfer_64k_ms: 480,
      transfer_256k_ms: null, ready_count: 2, sample_count: 2, services_passed: 0, services_total: 0,
      last_outcome: "ready" as const, tg_ok: null, yt_ok: null, ig_ok: null, openai_ok: null,
      cf_ok: null, admitted: true, finalist: Number(id) >= 5,
    }));
    const nowMs = 10_000;
    const cache: SmartPoolCache = {
      version: 1, updated_at_ms: nowMs, network_key: "wifi:wlan0:home", network_kind: "wifi",
      active_node_id: "9", nodes: ranked_nodes.map(n => ({ ...n, checked_at_ms: nowMs })),
      manual_pings: {}, manual_pings_updated_at_ms: 0,
    };
    const restore = (live: boolean) => restoreSmartPoolView({
      smartState: makeSmartState({ active_node_id: "9", ranked_nodes: live ? ranked_nodes : [] }),
      cache, compatNodes, activeNodeId: "9", connected: true, nowMs, helpers,
    });
    for (const live of [true, false]) {
      const pool = restore(live);
      expect(pool.rows.map(n => n.id)).toEqual(["9", "5", "6", "7", "8"]);
      expect(pool.summary).toEqual({ checked: 10, total: 10, admitted: 10 });
    }
    // У старой версии кэша ещё нет отметки финалистов.
    cache.nodes.forEach(n => { delete n.finalist; });
    expect(restore(false).rows.map(n => n.id)).toEqual(["9", "0", "1", "2", "3"]);
  });

  it("привязывает повтор к строке финалиста независимо от скорости", () => {
    const ranked_nodes = nodes.map(({ id }) => ({
      node_id: id, ping_ms: 420, speed_kbps: null, transfer_64k_ms: 480,
      transfer_256k_ms: null, ready_count: 2, sample_count: 2, services_passed: 0, services_total: 0,
      last_outcome: "ready" as const, tg_ok: null, yt_ok: null, ig_ok: null, openai_ok: null,
      cf_ok: null, admitted: true, finalist: true,
      repeat_first_byte_ms: id === "n-fi" ? 37 : null,
    }));
    const restore = (activeNodeId: string, connected = true) => restoreSmartPoolView({
      smartState: makeSmartState({ ranked_nodes, active_node_id: activeNodeId }), cache: null,
      compatNodes: nodes, activeNodeId, connected, helpers,
    }).rows;
    expect(restore("n-fi")[0]).toMatchObject({ id: "n-fi", repeatFirstByteMs: 37, kbps: null });
    expect(restore("n-de")[0]).toMatchObject({ id: "n-de", repeatFirstByteMs: null, ping: 420, kbps: null });
    expect(restore("n-de").find(row => row.id === "n-fi")?.repeatFirstByteMs).toBe(37);
    expect(restore("n-fi", false).every(row => row.repeatFirstByteMs == null)).toBe(true);
  });

  it("показывает загрузку Cloudflare только у её узла в живой сессии", () => {
    const ranked_nodes = nodes.map(({ id }) => ({
      node_id: id, ping_ms: 50, speed_kbps: null, transfer_64k_ms: 480,
      transfer_256k_ms: null, ready_count: 2, sample_count: 2, services_passed: 0, services_total: 0,
      last_outcome: "ready" as const, tg_ok: null, yt_ok: null, ig_ok: null, openai_ok: null,
      cf_ok: null, cf_download_ok: id === "n-fi", admitted: true, finalist: true,
    }));
    const restore = (connected: boolean) => restoreSmartPoolView({
      smartState: makeSmartState({ ranked_nodes }), cache: null,
      compatNodes: nodes, activeNodeId: "n-fi", connected, helpers,
    });
    const live = restore(true).serviceChecks;
    expect(live["n-fi"]).toMatchObject({ cfOk: null, cfDownloadOk: true, ytOk: null });
    expect(live["n-de"].cfDownloadOk).toBe(false);
    expect(restore(false).serviceChecks["n-fi"]?.cfDownloadOk).not.toBe(true);
  });

  it("показывает скорость только у активного проверенного выхода Wi-Fi", () => {
    const smartState = makeSmartState({
      ranked_nodes: nodes.map(({ id }) => ({
        node_id: id, ping_ms: 300, speed_kbps: 700, transfer_64k_ms: 750,
        winner_speed_kbps: id === "n-nl" ? null : 34_120,
        transfer_256k_ms: null, ready_count: 1, sample_count: 1, services_passed: 0, services_total: 0,
        last_outcome: "ready", tg_ok: null, yt_ok: null, ig_ok: null, openai_ok: null,
        cf_ok: null, admitted: true,
      })),
    });
    const restore = () => restoreSmartPoolView({
      smartState, cache: null, compatNodes: nodes, activeNodeId: "n-fi", connected: true, helpers,
    });
    expect(restore().speeds).toEqual({ "n-fi": 34_120 });
    expect(restore().rows.map((n) => n.kbps)).toEqual([34_120, null, null]);
    smartState.network_kind = "cellular";
    expect(restore().speeds).toEqual({});
    smartState.network_kind = "wifi";
    smartState.ranked_nodes[0].winner_speed_kbps = null;
    expect(restore().speeds).toEqual({});
    expect(restore().rows[0].transferMs).toBe(750);
  });

  it("после истечения TTL показывает только активный узел и скрывает старую скорость", () => {
    const now = 1_700_007_200_000; // +2 часа после замера
    const cache: SmartPoolCache = {
      version: 1,
      updated_at_ms: now - 2 * 3_600_000,
      network_key: "wifi:wlan0:home",
      network_kind: "wifi",
      active_node_id: "n-de",
      nodes: [
        {
          node_id: "n-fi",
          ping_ms: 35,
          speed_kbps: 22_000,
          transfer_64k_ms: 420,
          last_outcome: "ready",
          tg_ok: true,
          yt_ok: true,
          ig_ok: null,
          openai_ok: null,
          cf_ok: null,
          admitted: true,
          checked_at_ms: now - 2 * 3_600_000,
        },
        {
          node_id: "n-de",
          ping_ms: 48,
          speed_kbps: 19_500,
          winner_speed_kbps: 64_000,
          transfer_64k_ms: 510,
          last_outcome: "ready",
          tg_ok: true,
          yt_ok: false,
          ig_ok: null,
          openai_ok: null,
          cf_ok: null,
          admitted: true,
          checked_at_ms: now - 2 * 3_600_000,
        },
      ],
      manual_pings: { "n-nl": 72 },
      manual_pings_updated_at_ms: now - 2 * 3_600_000,
    };

    const res = restoreSmartPoolView({
      smartState: makeSmartState({ active_node_id: "n-de", ranked_nodes: [] }),
      cache,
      compatNodes: nodes,
      activeNodeId: "n-de",
      connected: true,
      nowMs: now,
      helpers,
    });

    expect(res.meta.source).toBe("cache");
    expect(res.summary).toEqual({ checked: 2, total: nodes.length, admitted: 2 });
    expect(res.meta.stale).toBe(true);
    expect(res.meta.networkChanged).toBe(false);
    expect(res.rows.map((r) => r.id)).toEqual(["n-de"]);
    expect(res.latencies["n-nl"]).toBe(72);
    expect(res.latencies["n-de"]).toBe(48);
    expect(res.speeds).toEqual({});
    expect(res.rows[0].kbps).toBeNull();
    cache.updated_at_ms = now;
    const restoreRate = (network_key: string, activeNodeId: string) => restoreSmartPoolView({
      smartState: makeSmartState({ network_key, active_node_id: activeNodeId }),
      cache, compatNodes: nodes, activeNodeId, connected: true, nowMs: now, helpers,
    });
    const current = restoreRate(cache.network_key, "n-de");
    expect(current.rows[0].kbps).toBe(64_000);
    expect(current.speeds).toEqual({ "n-de": 64_000 });
    expect(restoreRate("wifi:other", "n-de").speeds).toEqual({});
    expect(restoreRate(cache.network_key, "n-fi").speeds).toEqual({});
    expect(res.rows[0].transferMs).toBeNull();
    expect(current.rows[0].transferMs).toBe(510);
    expect(res.serviceChecks["n-de"]?.tgOk).toBeNull();
    expect(current.serviceChecks["n-de"]?.tgOk).toBeNull();
    Object.assign(cache, { service_session: 1, service_network: 1, service_run: 1 });
    cache.nodes.forEach(row => row.checked_at_ms = now);
    expect(restoreRate(cache.network_key, "n-de").serviceChecks["n-de"].tgOk).toBe(true);
    expect(restoreRate("wifi:other", "n-de").serviceChecks["n-de"].tgOk).toBeNull();
    cache.service_session = 2;
    expect(restoreRate(cache.network_key, "n-de").serviceChecks["n-de"].tgOk).toBeNull();
  });

  it("никогда не возвращает пустой список при активном VPN даже без кэша (fallback на активный сервер)", () => {
    const res = restoreSmartPoolView({
      smartState: makeSmartState({ ranked_nodes: [] }),
      cache: null,
      compatNodes: nodes,
      activeNodeId: "n-fi",
      connected: true,
      helpers,
    });

    expect(res.meta.source).toBe("active-only");
    expect(res.summary).toEqual({ checked: 0, total: nodes.length, admitted: 0 });
    expect(res.rows).toHaveLength(1);
    expect(res.rows[0].id).toBe("n-fi");
    expect(res.rows[0].activeFallback).toBe(true);
  });

  it("отмечает networkChanged, если кэш собран на другой физической сети", () => {
    const now = 1_700_000_600_000;
    const cache: SmartPoolCache = {
      version: 1,
      updated_at_ms: now - 120_000,
      network_key: "wifi:wlan0:home",
      network_kind: "wifi",
      active_node_id: "n-fi",
      nodes: [
        {
          node_id: "n-fi",
          ping_ms: 40,
          speed_kbps: 15_000,
          last_outcome: "ready",
          tg_ok: true,
          yt_ok: true,
          ig_ok: null,
          openai_ok: null,
          cf_ok: null,
          admitted: true,
          checked_at_ms: now - 120_000,
        },
      ],
      manual_pings: {},
      manual_pings_updated_at_ms: 0,
    };

    const res = restoreSmartPoolView({
      smartState: makeSmartState({ network_kind: "cellular", network_key: "cell:rmnet0:lte" }),
      cache,
      compatNodes: nodes,
      activeNodeId: "n-fi",
      connected: true,
      nowMs: now,
      helpers,
    });

    expect(res.meta.source).toBe("cache");
    expect(res.meta.networkChanged).toBe(true);
    expect(res.meta.stale).toBe(false);
  });

  it("не подменяет свежий idle-отказ старым успешным кэшем", () => {
    const cache: SmartPoolCache = {
      version: 1, updated_at_ms: 1000, network_key: "wifi:wlan0:home", network_kind: "wifi",
      active_node_id: "n-fi", nodes: [{ node_id: "n-fi", ping_ms: 30, speed_kbps: 1000,
        last_outcome: "ready", tg_ok: null, yt_ok: null, ig_ok: null, openai_ok: null,
        cf_ok: null, admitted: true, checked_at_ms: 1000 }], manual_pings: {}, manual_pings_updated_at_ms: 0,
    };
    cache.manual_pings = { "n-fi": 30 };
    const smartState = makeSmartState({
      ranked_nodes: [{
        node_id: "n-fi", ping_ms: 80, speed_kbps: null, transfer_64k_ms: null,
        transfer_256k_ms: null, ready_count: 0, sample_count: 1, services_passed: 0, services_total: 0,
        last_outcome: "stalled", tg_ok: null, yt_ok: null, ig_ok: null, openai_ok: null,
        cf_ok: null, admitted: false,
      }],
    });
    const restore = (connected: boolean) => restoreSmartPoolView({
      smartState, cache, compatNodes: nodes, activeNodeId: "n-fi", connected, helpers,
    });
    const res = restore(false);
    expect(res.meta.source).toBe("live");
    expect(res.rows).toHaveLength(0);
    expect(res.summary).toEqual({ checked: 1, total: nodes.length, admitted: 0 });
    expect(restore(true).rows[0]).toMatchObject({ activeFallback: true, ping: 80, kbps: null });
    smartState.ranked_nodes[0].ping_ms = null;
    expect(restore(true).rows[0].ping).toBeNull();
    expect(restore(true).latencies["n-fi"]).toBeNull();
    smartState.ranked_nodes = [];
    cache.nodes[0] = { ...cache.nodes[0], admitted: false, last_outcome: null, speed_kbps: null };
    expect(restore(false).rows).toHaveLength(0);
  });

  it("возвращает empty только при отключённом VPN без кэша", () => {
    const res = restoreSmartPoolView({
      smartState: makeSmartState({ connected: false, ranked_nodes: [] }),
      cache: null,
      compatNodes: nodes,
      activeNodeId: "n-fi",
      connected: false,
      helpers,
    });

    expect(res.meta.source).toBe("empty");
    expect(res.rows).toHaveLength(0);
  });

  it("не скрывает no_eligible_nodes=true старым poolCache (включая connected=true)", () => {
    const now = 1_700_000_000_000;
    const cache: SmartPoolCache = {
      version: 1,
      updated_at_ms: now,
      network_key: "wifi:wlan0:home",
      network_kind: "wifi",
      active_node_id: "n-fi",
      nodes: [
        {
          node_id: "n-fi",
          ping_ms: 35,
          speed_kbps: 20_000,
          winner_speed_kbps: 20_000,
          transfer_64k_ms: 300,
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
      manual_pings: { "n-de": 64 },
      manual_pings_updated_at_ms: now,
    };

    for (const connected of [false, true]) {
      const res = restoreSmartPoolView({
        smartState: makeSmartState({
          connected,
          no_eligible_nodes: true,
          excluded_lte_count: 3,
          lte_policy: "cellular_only",
          ranked_nodes: [],
        }),
        cache,
        compatNodes: nodes,
        activeNodeId: "n-fi",
        connected,
        nowMs: now,
        helpers,
      });
      expect(res.meta.source).toBe("live");
      expect(res.rows).toEqual([]);
      expect(res.speeds).toEqual({});
      expect(res.serviceChecks).toEqual({});
      expect(res.latencies).toEqual({ "n-de": 64 });
    }
  });

  it("не закрепляет исключённый LTE-узел первым при рассинхронизации active_target и smartState", () => {
    const lteNodes: RedactedNodeView[] = [
      { id: "n-lte", display_name: "LTE Белые списки", protocol: "xray-profile", is_lte: true },
      { id: "n-de", display_name: "🇩🇪 Germany", protocol: "vless", is_lte: false },
    ];
    const res = restoreSmartPoolView({
      smartState: makeSmartState({
        connected: true,
        active_node_id: "n-de",
        lte_policy: "always_exclude",
        excluded_lte_count: 1,
        ranked_nodes: [
          {
            node_id: "n-de", ping_ms: 35, speed_kbps: null, transfer_64k_ms: 190,
            transfer_256k_ms: null, ready_count: 2, sample_count: 2, services_passed: 0, services_total: 0,
            last_outcome: "ready", tg_ok: null, yt_ok: null, ig_ok: null, openai_ok: null,
            cf_ok: null, admitted: true, finalist: true,
          },
        ],
      }),
      cache: null,
      compatNodes: lteNodes,
      activeNodeId: "n-lte",
      connected: true,
      nowMs: 1_700_000_000_000,
      helpers,
    });
    expect(res.rows.map((r) => r.id)).toEqual(["n-de"]);

    // Устаревший кэш с исключённым LTE-узлом не должен выводить его в список и подставлять его ping.
    const cachedRes = restoreSmartPoolView({
      smartState: makeSmartState({
        connected: true,
        active_node_id: "n-de",
        lte_policy: "always_exclude",
        excluded_lte_count: 1,
        ranked_nodes: [],
      }),
      cache: {
        version: 1,
        updated_at_ms: 1_700_000_000_000 - 30_000,
        network_key: "wifi:wlan0",
        network_kind: "wifi",
        active_node_id: "n-lte",
        nodes: [
          {
            node_id: "n-lte", ping_ms: 15, speed_kbps: null, tg_ok: null, yt_ok: null,
            ig_ok: null, openai_ok: null, cf_ok: null, admitted: true, finalist: true,
            last_outcome: "ready", checked_at_ms: 1_700_000_000_000 - 30_000,
          },
          {
            node_id: "n-de", ping_ms: 48, speed_kbps: null, tg_ok: null, yt_ok: null,
            ig_ok: null, openai_ok: null, cf_ok: null, admitted: true, finalist: true,
            last_outcome: "ready", checked_at_ms: 1_700_000_000_000 - 30_000,
          },
        ],
        manual_pings: { "n-lte": 15, "n-de": 48 },
        manual_pings_updated_at_ms: 1_700_000_000_000 - 30_000,
      },
      compatNodes: lteNodes,
      activeNodeId: "n-lte",
      connected: true,
      nowMs: 1_700_000_000_000,
      helpers,
    });
    expect(cachedRes.rows.map((r) => r.id)).toEqual(["n-de"]);
    expect(cachedRes.rows[0].ping).toBe(48);
  });

  it("закрепляет активный узел на 1-й позиции во время подбора, measuring_winner и после завершения", () => {
    const ranked_nodes = [
      {
        node_id: "n-de", ping_ms: 30, speed_kbps: null, transfer_64k_ms: 200,
        transfer_256k_ms: null, ready_count: 2, sample_count: 2, services_passed: 0, services_total: 0,
        last_outcome: "ready" as const, tg_ok: null, yt_ok: null, ig_ok: null, openai_ok: null,
        cf_ok: null, admitted: true, finalist: true,
      },
      {
        node_id: "n-nl", ping_ms: 45, speed_kbps: null, transfer_64k_ms: 250,
        transfer_256k_ms: null, ready_count: 2, sample_count: 2, services_passed: 0, services_total: 0,
        last_outcome: "ready" as const, tg_ok: null, yt_ok: null, ig_ok: null, openai_ok: null,
        cf_ok: null, admitted: true, finalist: true,
      },
      {
        node_id: "n-fi", ping_ms: 120, speed_kbps: null, transfer_64k_ms: 400,
        transfer_256k_ms: null, ready_count: 2, sample_count: 2, services_passed: 0, services_total: 0,
        last_outcome: "ready" as const, tg_ok: null, yt_ok: null, ig_ok: null, openai_ok: null,
        cf_ok: null, admitted: true, finalist: true,
      },
    ];

    for (const [phase, isRunningNow] of [
      ["probing_transfer", true],
      ["enhanced_checks", false],
      ["measuring_winner", false],
      ["idle", false],
    ] as const) {
      const pool = restoreSmartPoolView({
        smartState: makeSmartState({ phase, active_node_id: "n-fi", ranked_nodes }),
        cache: null,
        compatNodes: nodes,
        activeNodeId: "n-fi",
        connected: true,
        isRunningNow,
        helpers,
      });
      expect(pool.rows.map((r) => r.id)).toEqual(["n-fi", "n-de", "n-nl"]);
    }

    // Если активный узел ещё не подтверждён в ranked_nodes, он всё равно остаётся 1-м.
    const pendingActive = restoreSmartPoolView({
      smartState: makeSmartState({
        phase: "probing_transfer",
        active_node_id: "n-fi",
        ranked_nodes: ranked_nodes.slice(0, 2),
      }),
      cache: null,
      compatNodes: nodes,
      activeNodeId: "n-fi",
      connected: true,
      isRunningNow: true,
      helpers,
    });
    expect(pendingActive.rows.map((r) => r.id)).toEqual(["n-fi", "n-de", "n-nl"]);
    expect(pendingActive.rows[0].activeFallback).toBe(true);
  });
});

describe("stabilizeReserveOrder", () => {
  const row = (id: string): SmartPoolItem => ({
    id,
    name: id,
    flag: null,
    proto: "vless",
    ping: 50,
    tgOk: null,
    ytOk: null,
    igOk: null,
    openaiOk: null,
    cfOk: null,
    kbps: null,
    transferMs: null,
    outcome: "ready",
    stage: "done",
    dead: false,
  });

  it("сохраняет порядок резервов во время подбора, добавляет новые снизу, удаляет выпавшие и применяет рейтинг один раз по завершении", () => {
    const empty = { runKey: null, order: [] };
    const t1 = stabilizeReserveOrder(
      [row("active"), row("b"), row("c")],
      empty,
      { isRunningNow: true, runKey: "1:1:1", activeNodeId: "active", connected: true },
    );
    expect(t1.rows.map((r) => r.id)).toEqual(["active", "b", "c"]);

    // Rust поменял местами c и b, и добавил d — b и c остаются на месте, d добавляется снизу.
    const t2 = stabilizeReserveOrder(
      [row("active"), row("c"), row("d"), row("b")],
      t1.next,
      { isRunningNow: true, runKey: "1:1:1", activeNodeId: "active", connected: true },
    );
    expect(t2.rows.map((r) => r.id)).toEqual(["active", "b", "c", "d"]);

    // Идемпотентность при повторном вызове с теми же входами (StrictMode).
    const t2Repeat = stabilizeReserveOrder(
      [row("active"), row("c"), row("d"), row("b")],
      t2.next,
      { isRunningNow: true, runKey: "1:1:1", activeNodeId: "active", connected: true },
    );
    expect(t2Repeat.rows.map((r) => r.id)).toEqual(["active", "b", "c", "d"]);

    // Узел c потерял допуск — удаляется немедленно, b и d сохраняют порядок.
    const t3 = stabilizeReserveOrder(
      [row("active"), row("d"), row("b")],
      t2.next,
      { isRunningNow: true, runKey: "1:1:1", activeNodeId: "active", connected: true },
    );
    expect(t3.rows.map((r) => r.id)).toEqual(["active", "b", "d"]);

    // Подбор завершился — применяется итоговый рейтинг Rust один раз и state сбрасывается.
    const done = stabilizeReserveOrder(
      [row("active"), row("d"), row("b")],
      t3.next,
      { isRunningNow: false, runKey: "1:1:1", activeNodeId: "active", connected: true },
    );
    expect(done.rows.map((r) => r.id)).toEqual(["active", "d", "b"]);
    expect(done.next).toEqual({ runKey: null, order: [] });

    // Новый run_id сбрасывает прежнюю фиксацию порядка.
    const nextRun = stabilizeReserveOrder(
      [row("active"), row("d"), row("b")],
      t3.next,
      { isRunningNow: true, runKey: "1:1:2", activeNodeId: "active", connected: true },
    );
    expect(nextRun.rows.map((r) => r.id)).toEqual(["active", "d", "b"]);
  });

  it("корректно пересобирает список при смене активного узла во время подбора", () => {
    const t1 = stabilizeReserveOrder(
      [row("a"), row("b"), row("c")],
      { runKey: null, order: [] },
      { isRunningNow: true, runKey: "1:1:5", activeNodeId: "a", connected: true },
    );
    const t2 = stabilizeReserveOrder(
      [row("b"), row("c"), row("a")],
      t1.next,
      { isRunningNow: true, runKey: "1:1:5", activeNodeId: "b", connected: true },
    );
    expect(t2.rows.map((r) => r.id)).toEqual(["b", "c", "a"]);
  });
});

describe("format helpers", () => {
  it("форматирует длительные сессии (700 часов), байты и относительную давность", () => {
    expect(formatDurationCompact(45_000)).toBe("45 с");
    expect(formatDurationCompact(700 * 3_600_000 + 12 * 60_000)).toBe("700 ч 12 мин");
    expect(formatBytes(0)).toBe("0 Б");
    expect(formatBytes(1_536)).toBe("1.5 КБ");
    expect(formatBytes(42 * 1024 * 1024)).toBe("42.0 МБ");
    expect(formatBytes(2.5 * 1024 * 1024 * 1024)).toBe("2.50 ГБ");
    expect(formatRelativeAge(1_000_000, 1_000_000 + 3 * 3_600_000)).toBe("3 ч назад");
  });

  it("форматирует часы сессии, русскую запятую, статистику длительности и агрегацию серверов", () => {
    expect(formatSessionClock(0)).toBe("00:00:00");
    expect(formatSessionClock(59 * 60_000 + 52_000)).toBe("00:59:52");
    expect(formatSessionClock(700 * 3_600_000 + 5_000)).toBe("700:00:05");
    expect(formatBytesRu(0)).toBe("0 Б");
    expect(formatBytesRu(356.6 * 1024 * 1024)).toBe("356,6 МБ");
    expect(formatBytesRu(735 * 1024 * 1024)).toBe("735 МБ");
    expect(formatBytesRu(2.5 * 1024 * 1024 * 1024)).toBe("2,5 ГБ");
    expect(formatDurationStats(45_000)).toBe("45 с");
    expect(formatDurationStats(48 * 60_000)).toBe("48 мин");
    expect(formatDurationStats(63 * 60_000)).toBe("1 ч 03 мин");
    expect(formatDurationStats(11 * 3_600_000 + 31 * 60_000)).toBe("11 ч 31 мин");
    expect(formatDurationStats(700 * 3_600_000)).toBe("700 ч");

    const agg = aggregateServerStats([
      { node_id: "de", node_label: "Germany", started_at_ms: 1, ended_at_ms: 20, duration_ms: 10_000, rx_bytes: 100, tx_bytes: 20, reason: "manual", active: false },
      { node_id: "se", node_label: "Sweden", started_at_ms: 2, ended_at_ms: 30, duration_ms: 30_000, rx_bytes: 200, tx_bytes: 40, reason: "connect", active: true },
      { node_id: "se", node_label: "Sweden", started_at_ms: 0, ended_at_ms: 10, duration_ms: 20_000, rx_bytes: 50, tx_bytes: 10, reason: "auto", active: false },
      { node_id: "de", node_label: "Germany", started_at_ms: 5, ended_at_ms: 25, duration_ms: 15_000, rx_bytes: 40, tx_bytes: 10, reason: "auto", active: false },
    ]);
    expect(agg.map((x) => x.node_id)).toEqual(["se", "de"]);
    expect(agg[0]).toMatchObject({ active: true, duration_ms: 50_000, rx_bytes: 250, tx_bytes: 50, sessions: 2 });
    expect(agg[1]).toMatchObject({ active: false, duration_ms: 25_000, rx_bytes: 140, tx_bytes: 30, sessions: 2 });
  });
});
