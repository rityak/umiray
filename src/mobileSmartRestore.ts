import { t } from "./i18n";
import { surveySummary } from "./smartSurvey";
import type {
  RedactedNodeView,
  SmartPoolCache,
  SmartStateView,
} from "./v2Api";

export interface ServiceCheckStatus {
  tgOk: boolean | null;
  ytOk: boolean | null;
  igOk: boolean | null;
  openaiOk: boolean | null;
  cfOk: boolean | null;
  cfDownloadOk?: boolean;
}

export interface SmartPoolItem {
  repeatFirstByteMs?: number | null;
  id: string;
  name: string;
  flag: string | null;
  proto: string;
  ping: number | null;
  tgOk: boolean | null;
  ytOk: boolean | null;
  igOk: boolean | null;
  openaiOk: boolean | null;
  cfOk: boolean | null;
  cfDownloadOk?: boolean;
  kbps: number | null;
  transferMs: number | null;
  outcome: "ready" | "slow" | "stalled" | "incomplete" | "invalid" | null;
  stage: "probing" | "done";
  dead: boolean;
  /** true, если строка показана как активный подключённый сервер без свежих/кэшированных замеров Smart */
  activeFallback?: boolean;
}

export interface SmartPoolRestoreMeta {
  source: "live" | "cache" | "active-only" | "empty";
  updatedAtMs: number;
  stale: boolean;
  networkChanged: boolean;
}

export interface SmartPoolRestoreResult {
  rows: SmartPoolItem[];
  latencies: Record<string, number | null>;
  speeds: Record<string, number | null>;
  serviceChecks: Record<string, ServiceCheckStatus>;
  summary: { checked: number; total: number; admitted: number };
  meta: SmartPoolRestoreMeta;
}

export interface NodeMetaHelpers {
  stripFlag: (text: string) => string;
  extractFlag: (name: string) => string | null;
  getProto: (node: RedactedNodeView) => string;
}

const SMART_FRESH_TTL_MS = 10 * 60 * 1000;

function ensureActiveFirst(
  rows: SmartPoolItem[],
  activeMeta: RedactedNodeView | null,
  connected: boolean,
  activePing: number | null,
  helpers: NodeMetaHelpers,
): SmartPoolItem[] {
  if (!connected || !activeMeta) return rows;
  const idx = rows.findIndex((r) => r.id === activeMeta.id);
  const next = rows.slice();
  if (idx >= 0) {
    const [existing] = next.splice(idx, 1);
    next.unshift({ ...existing, dead: false });
    return next;
  }
  const rawName = activeMeta.display_name ?? activeMeta.name ?? activeMeta.id;
  next.unshift({
    id: activeMeta.id,
    name: helpers.stripFlag(rawName),
    flag: helpers.extractFlag(rawName),
    proto: helpers.getProto(activeMeta),
    ping: activePing,
    tgOk: null,
    ytOk: null,
    igOk: null,
    openaiOk: null,
    cfOk: null,
    kbps: null,
    transferMs: null,
    outcome: null,
    stage: "done",
    dead: false,
    activeFallback: true,
  });
  return next;
}

/**
 * Вычисляет отображаемый пул Smart (и метрики узлов) с fallback на персистентный кэш
 * после повторного открытия WebView, истечения 10-минутного TTL или смены сети.
 * При активном VPN (`connected === true`) гарантирует отсутствие пустого состояния и
 * плейсхолдера «Готов к подбору».
 */
export function restoreSmartPoolView(params: {
  smartState: SmartStateView | null;
  cache: SmartPoolCache | null;
  compatNodes: RedactedNodeView[];
  activeNodeId: string | null;
  connected: boolean;
  isRunningNow?: boolean;
  manualPingOverride?: Record<string, number | null> | null;
  nowMs?: number;
  helpers: NodeMetaHelpers;
}): SmartPoolRestoreResult {
  const {
    smartState,
    cache,
    compatNodes,
    activeNodeId,
    connected,
    manualPingOverride,
    helpers,
  } = params;
  const nowMs = params.nowMs ?? Date.now();
  const byId = new Map(compatNodes.map((n) => [n.id, n]));
  const isNodeExcludedByLte = (node: RedactedNodeView | null | undefined): boolean => {
    if (!node || smartState?.manual_mode || node.is_lte !== true) return false;
    if (smartState?.lte_policy === "always_exclude") return true;
    return smartState?.lte_policy === "cellular_only" && smartState?.network_kind !== "cellular";
  };
  const requestedMeta = activeNodeId ? byId.get(activeNodeId) ?? null : null;
  const fallbackSmartMeta =
    smartState?.active_node_id ? byId.get(smartState.active_node_id) ?? null : null;
  const activeMeta =
    requestedMeta && !isNodeExcludedByLte(requestedMeta)
      ? requestedMeta
      : fallbackSmartMeta && !isNodeExcludedByLte(fallbackSmartMeta)
        ? fallbackSmartMeta
        : null;
  const effectiveActiveId = activeMeta?.id ?? null;

  const latencies: Record<string, number | null> = {};
  const speeds: Record<string, number | null> = {};
  const serviceChecks: Record<string, ServiceCheckStatus> = {};

  const persistedManualPings: Record<string, number | null> = {};
  for (const [nid, ms] of Object.entries(cache?.manual_pings ?? {})) {
    if (byId.has(nid) && typeof ms === "number" && ms > 0) {
      latencies[nid] = ms;
      persistedManualPings[nid] = ms;
    }
  }

  const ranked = (smartState?.ranked_nodes ?? []).filter(
    (n) => byId.has(n.node_id) && !isNodeExcludedByLte(byId.get(n.node_id)),
  );
  const isRunningNow = Boolean(params.isRunningNow || (smartState && smartState.phase !== "idle"));
  const hasLiveMeasurements = ranked.some(
    (nv) => nv.admitted || nv.last_outcome != null || nv.ping_ms != null ||
      nv.speed_kbps != null || nv.transfer_64k_ms != null,
  );
  const winnerRate = (node: { node_id: string; admitted: boolean; winner_speed_kbps?: number | null }) =>
    connected && smartState?.network_kind === "wifi" && node.admitted && node.node_id === effectiveActiveId &&
    node.node_id === smartState.active_node_id && (node.winner_speed_kbps ?? 0) > 0
      ? node.winner_speed_kbps ?? null : null;
  const liveSummary = { ...surveySummary(ranked), total: compatNodes.length };

  const applyManualOverride = () => {
    if (manualPingOverride) {
      for (const [nid, ms] of Object.entries(manualPingOverride)) {
        if (byId.has(nid)) latencies[nid] = ms;
      }
    }
  };

  // 0) Нет допустимых узлов для текущей сети — не скрываем это старым poolCache.
  if (smartState?.no_eligible_nodes === true) {
    applyManualOverride();
    return {
      rows: [],
      latencies,
      speeds,
      serviceChecks,
      summary: liveSummary,
      meta: {
        source: "live",
        updatedAtMs: nowMs,
        stale: false,
        networkChanged: false,
      },
    };
  }

  // 1) Свежий живой снимок Rust Smart (или прямо сейчас идёт подбор).
  if (smartState && (isRunningNow || hasLiveMeasurements)) {
    const rows: SmartPoolItem[] = [];
    for (const nv of ranked) {
      const meta = byId.get(nv.node_id);
      if (!meta) continue;
      // Текущая проверка не наследует прошлый пинг после таймаута.
      latencies[nv.node_id] = nv.ping_ms;
      const rate = winnerRate(nv);
      if (rate !== null) speeds[nv.node_id] = rate;
      const checks = {
        tgOk: nv.tg_ok ?? null,
        ytOk: nv.yt_ok ?? null,
        igOk: nv.ig_ok ?? null,
        openaiOk: nv.openai_ok ?? null,
        cfOk: nv.cf_ok ?? null,
        cfDownloadOk: connected && smartState.connected && nv.cf_download_ok === true,
      };
      serviceChecks[nv.node_id] = checks;
      const dead =
        nv.last_outcome === "stalled" ||
        nv.last_outcome === "incomplete" ||
        nv.last_outcome === "invalid";
      if (!nv.admitted || nv.finalist === false || dead) continue;
      const rawName = meta.display_name ?? meta.name ?? meta.id;
      rows.push({
        id: meta.id,
        name: helpers.stripFlag(rawName),
        flag: helpers.extractFlag(rawName),
        proto: helpers.getProto(meta),
        ping: nv.ping_ms,
        repeatFirstByteMs: connected && smartState.connected ? nv.repeat_first_byte_ms : null,
        ...checks,
        kbps: rate,
        transferMs: nv.transfer_64k_ms,
        outcome: nv.last_outcome,
        stage: !nv.admitted ? "probing" : "done",
        dead,
      });
    }
    applyManualOverride();
    const finalRows = ensureActiveFirst(
      rows,
      activeMeta,
      connected,
      ranked.find((nv) => nv.node_id === effectiveActiveId)?.ping_ms ?? null,
      helpers,
    );
    return {
      rows: finalRows.slice(0, 5),
      latencies,
      speeds,
      serviceChecks,
      summary: liveSummary,
      meta: {
        source: "live",
        updatedAtMs: nowMs,
        stale: false,
        networkChanged: false,
      },
    };
  }

  // 2) Персистентный кэш с диска (после закрытия WebView, >10 мин TTL или рестарта).
  const cachedValid = (cache?.nodes ?? []).filter(
    (cn) => byId.has(cn.node_id) && !isNodeExcludedByLte(byId.get(cn.node_id)),
  );
  if (cache && cachedValid.length > 0) {
    const rows: SmartPoolItem[] = [];
    const updatedAtMs = cache.updated_at_ms || 0;
    const stale = updatedAtMs > 0 && nowMs - updatedAtMs > SMART_FRESH_TTL_MS;
    const curNetKey = smartState?.network_key ?? "";
    const networkChanged = Boolean(cache.network_key && curNetKey && cache.network_key !== curNetKey);
    const cacheIsCurrent = !stale && updatedAtMs > 0 && updatedAtMs <= nowMs &&
      cache.network_kind === "wifi" && !!curNetKey && cache.network_key === curNetKey;
    const sameRun = connected && smartState?.connected && !ranked.length && curNetKey && cache.network_key === curNetKey &&
      cache.service_session === smartState.session_generation &&
      cache.service_network === smartState.network_generation && cache.service_run === smartState.run_id;
    for (const cn of cachedValid) {
      const meta = byId.get(cn.node_id)!;
      if (cn.ping_ms !== null) latencies[cn.node_id] = cn.ping_ms;
      const rate = cacheIsCurrent && cn.node_id === cache.active_node_id ? winnerRate(cn) : null;
      if (rate !== null) speeds[cn.node_id] = rate;
      const checks = {
        tgOk: cn.tg_ok ?? null,
        ytOk: cn.yt_ok ?? null,
        igOk: cn.ig_ok ?? null,
        openaiOk: cn.openai_ok ?? null,
        cfOk: cn.cf_ok ?? null,
      };
      if (!sameRun || stale || !updatedAtMs || updatedAtMs > nowMs ||
          !cn.checked_at_ms || cn.checked_at_ms > nowMs || nowMs - cn.checked_at_ms > SMART_FRESH_TTL_MS) {
        checks.tgOk = checks.ytOk = checks.igOk = checks.openaiOk = checks.cfOk = null;
      }
      serviceChecks[cn.node_id] = checks;
      const dead =
        cn.last_outcome === "stalled" ||
        cn.last_outcome === "incomplete" ||
        cn.last_outcome === "invalid";
      if (!cn.admitted || cn.finalist === false || dead || stale || networkChanged || !updatedAtMs || updatedAtMs > nowMs) continue;
      const rawName = meta.display_name ?? meta.name ?? meta.id;
      rows.push({
        id: meta.id,
        name: helpers.stripFlag(rawName),
        flag: helpers.extractFlag(rawName),
        proto: helpers.getProto(meta),
        ping: cn.ping_ms,
        ...checks,
        kbps: rate,
        transferMs: cn.transfer_64k_ms ?? null,
        outcome: cn.last_outcome,
        stage: "done",
        dead,
      });
    }
    applyManualOverride();
    const finalRows = ensureActiveFirst(
      rows,
      activeMeta,
      connected,
      effectiveActiveId ? persistedManualPings[effectiveActiveId] ?? null : null,
      helpers,
    );
    if (finalRows.length > 0 || cachedValid.some((cn) => cn.last_outcome != null)) {
      return {
        rows: finalRows.slice(0, 5),
        latencies,
        speeds,
        serviceChecks,
        summary: { ...surveySummary(cachedValid), total: compatNodes.length },
        meta: {
          source: "cache",
          updatedAtMs,
          stale,
          networkChanged,
        },
      };
    }
  }

  // 3) Нет ни свежих, ни кэшированных замеров Smart, но VPN подключён — показываем активный сервер.
  applyManualOverride();
  if (connected && activeMeta) {
    const finalRows = ensureActiveFirst(
      [],
      activeMeta,
      true,
      effectiveActiveId ? persistedManualPings[effectiveActiveId] ?? null : null,
      helpers,
    );
    return {
      rows: finalRows.slice(0, 5),
      latencies,
      speeds,
      serviceChecks,
      summary: liveSummary,
      meta: {
        source: "active-only",
        updatedAtMs: 0,
        stale: false,
        networkChanged: false,
      },
    };
  }

  return {
    rows: [],
    latencies,
    speeds,
    serviceChecks,
    summary: liveSummary,
    meta: {
      source: "empty",
      updatedAtMs: 0,
      stale: false,
      networkChanged: false,
    },
  };
}

export interface ReserveOrderState {
  runKey: string | null;
  order: string[];
}

/**
 * Стабилизирует порядок резервных узлов на время активного подбора:
 * - активный узел остаётся на 1-й позиции (если подключён и есть в списке);
 * - уже показанные подтверждённые резервы сохраняют свои относительные позиции;
 * - новые подтверждённые резервы добавляются снизу;
 * - потерявшие допуск (отсутствующие в `rows`) удаляются немедленно;
 * - при завершении подбора (`isRunningNow === false`) применяется итоговый рейтинг Rust.
 */
export function stabilizeReserveOrder(
  rows: SmartPoolItem[],
  prev: ReserveOrderState,
  opts: {
    isRunningNow: boolean;
    runKey: string;
    activeNodeId: string | null;
    connected: boolean;
  },
): { rows: SmartPoolItem[]; next: ReserveOrderState } {
  if (!opts.isRunningNow) {
    return { rows, next: { runKey: null, order: [] } };
  }
  const activeRow =
    opts.connected && opts.activeNodeId
      ? rows.find((r) => r.id === opts.activeNodeId) ?? null
      : null;
  const reserves = activeRow ? rows.filter((r) => r.id !== activeRow.id) : rows;
  const reserveById = new Map(reserves.map((r) => [r.id, r]));

  const prevOrder = prev.runKey === opts.runKey ? prev.order : [];
  const keptIds: string[] = [];
  const seen = new Set<string>();
  for (const id of prevOrder) {
    if (reserveById.has(id) && !seen.has(id)) {
      keptIds.push(id);
      seen.add(id);
    }
  }
  for (const r of reserves) {
    if (!seen.has(r.id)) {
      keptIds.push(r.id);
      seen.add(r.id);
    }
  }

  const orderedReserves = keptIds.map((id) => reserveById.get(id)!);
  const finalRows = activeRow ? [activeRow, ...orderedReserves] : orderedReserves;
  return {
    rows: finalRows,
    next: { runKey: opts.runKey, order: keptIds },
  };
}

export function formatBytes(bytes: number): string {
  const safe = Math.max(0, Number.isFinite(bytes) ? bytes : 0);
  if (safe < 1024) return `${Math.round(safe)} ${t("B", undefined, "ru")}`;
  const kb = safe / 1024;
  if (kb < 1024) return `${kb < 10 ? kb.toFixed(1) : Math.round(kb)} ${t("KB", undefined, "ru")}`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb < 100 ? mb.toFixed(1) : Math.round(mb)} ${t("MB", undefined, "ru")}`;
  const gb = mb / 1024;
  if (gb < 1024) return `${gb < 100 ? gb.toFixed(2) : gb.toFixed(1)} ${t("GB", undefined, "ru")}`;
  const tb = gb / 1024;
  return `${tb.toFixed(2)} ${t("TB", undefined, "ru")}`;
}

export function formatDurationCompact(ms: number): string {
  const sec = Math.max(0, Math.floor(ms / 1000));
  if (sec < 60) return t("{n} s", { n: sec }, "ru");
  const m = Math.floor((sec % 3600) / 60);
  const h = Math.floor(sec / 3600);
  if (h >= 100) return m > 0 ? t("{hours} h {minutes} min", { hours: h, minutes: m }, "ru") : t("{n} h", { n: h }, "ru");
  if (h > 0) return t("{hours} h {minutes} min", { hours: h, minutes: m }, "ru");
  return t("{minutes} min {seconds} s", { minutes: m, seconds: sec % 60 }, "ru");
}

export function formatRelativeAge(updatedAtMs: number, nowMs = Date.now()): string {
  if (!updatedAtMs || updatedAtMs <= 0) return "";
  const diffSec = Math.max(0, Math.floor((nowMs - updatedAtMs) / 1000));
  if (diffSec < 60) return t("just now", undefined, "ru");
  const min = Math.floor(diffSec / 60);
  if (min < 60) return t("{n} min ago", { n: min }, "ru");
  const hours = Math.floor(min / 60);
  if (hours < 24) return t("{n} h ago", { n: hours }, "ru");
  const days = Math.floor(hours / 24);
  return t("{n} d ago", { n: days }, "ru");
}

export function formatSessionClock(ms: number): string {
  const totalSec = Math.max(0, Math.floor((Number.isFinite(ms) ? ms : 0) / 1000));
  const h = Math.floor(totalSec / 3600);
  const m = Math.floor((totalSec % 3600) / 60);
  const s = totalSec % 60;
  const hh = String(h).padStart(2, "0");
  const mm = String(m).padStart(2, "0");
  const ss = String(s).padStart(2, "0");
  return `${hh}:${mm}:${ss}`;
}

export function formatBytesRu(bytes: number): string {
  const safe = Math.max(0, Number.isFinite(bytes) ? bytes : 0);
  if (safe < 1024) return `${Math.round(safe)} ${t("B", undefined, "ru")}`;
  const kb = safe / 1024;
  if (kb < 1024) {
    return `${kb < 10 ? kb.toFixed(1).replace(".", ",") : Math.round(kb)} ${t("KB", undefined, "ru")}`;
  }
  const mb = kb / 1024;
  if (mb < 1024) {
    if (mb < 500 && Math.abs(mb - Math.round(mb)) >= 0.05) {
      return `${mb.toFixed(1).replace(".", ",")} ${t("MB", undefined, "ru")}`;
    }
    return `${Math.round(mb)} ${t("MB", undefined, "ru")}`;
  }
  const gb = mb / 1024;
  if (gb < 100) return `${gb.toFixed(1).replace(".", ",")} ${t("GB", undefined, "ru")}`;
  return `${Math.round(gb)} ${t("GB", undefined, "ru")}`;
}

export function formatDurationStats(ms: number): string {
  const totalSec = Math.max(0, Math.floor((Number.isFinite(ms) ? ms : 0) / 1000));
  if (totalSec < 60) return t("{n} s", { n: totalSec }, "ru");
  const h = Math.floor(totalSec / 3600);
  const m = Math.floor((totalSec % 3600) / 60);
  if (h === 0) return t("{n} min", { n: m }, "ru");
  if (m === 0) return t("{n} h", { n: h }, "ru");
  return t("{hours} h {minutes} min", { hours: h, minutes: String(m).padStart(2, "0") }, "ru");
}

export interface ServerStatLike {
  node_id: string;
  node_label: string;
  started_at_ms: number;
  ended_at_ms: number;
  duration_ms: number;
  rx_bytes: number;
  tx_bytes: number;
  reason: string;
  active: boolean;
}

export interface AggregatedServerStat {
  key: string;
  node_id: string;
  node_label: string;
  duration_ms: number;
  rx_bytes: number;
  tx_bytes: number;
  sessions: number;
  last_ended_at_ms: number;
  last_reason: string;
  active: boolean;
}

export function aggregateServerStats(entries: ServerStatLike[]): AggregatedServerStat[] {
  const map = new Map<string, AggregatedServerStat>();
  for (const e of entries) {
    const key = e.node_id || e.node_label;
    const existing = map.get(key);
    if (!existing) {
      map.set(key, {
        key,
        node_id: e.node_id,
        node_label: e.node_label,
        duration_ms: Math.max(0, e.duration_ms || 0),
        rx_bytes: Math.max(0, e.rx_bytes || 0),
        tx_bytes: Math.max(0, e.tx_bytes || 0),
        sessions: 1,
        last_ended_at_ms: e.ended_at_ms || 0,
        last_reason: e.reason,
        active: Boolean(e.active),
      });
    } else {
      existing.duration_ms += Math.max(0, e.duration_ms || 0);
      existing.rx_bytes += Math.max(0, e.rx_bytes || 0);
      existing.tx_bytes += Math.max(0, e.tx_bytes || 0);
      existing.sessions += 1;
      if (e.active) {
        existing.active = true;
        existing.last_reason = e.reason;
      }
      if ((e.ended_at_ms || 0) >= existing.last_ended_at_ms) {
        existing.last_ended_at_ms = e.ended_at_ms || 0;
        if (!existing.active) existing.last_reason = e.reason;
        if (e.node_label) existing.node_label = e.node_label;
      }
    }
  }
  return Array.from(map.values()).sort((a, b) => {
    if (a.active !== b.active) return a.active ? -1 : 1;
    if (b.last_ended_at_ms !== a.last_ended_at_ms) return b.last_ended_at_ms - a.last_ended_at_ms;
    return b.duration_ms - a.duration_ms;
  });
}
