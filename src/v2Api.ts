import { t } from "./i18n";
import type { Changes, ManualConfig, Scalar } from "./manualDiff";
import { invoke } from "@tauri-apps/api/core";

export type EngineKind = "mihomo" | "miray" | "sing-box" | "qd" | "xray";

export type InterceptMode = "local-proxy" | "system-proxy" | "tun";
export type CoreLogLevel = "silent" | "error" | "warn" | "info" | "debug";
export type DnsMode = "fake-ip" | "real-ip";
export type KillSwitchMode = "single-owner" | "experimental-fallback-guard";

export type GpuMode = "auto" | "on" | "off";

export async function setGpuMode(mode: GpuMode): Promise<void> {
  if (isTauriRuntime()) await invoke("set_gpu_mode", { mode });
}

export async function gpuReady(): Promise<void> {
  if (isTauriRuntime()) await invoke("gpu_ready");
}

export interface AppMeta {
  platform?: "desktop" | "android";
  gpu?: { mode: GpuMode; software: boolean } | null;
  is_dev: boolean;
  app_name: string;
  version: string;
  service_socket: string;
  service_connected: boolean;
}

export interface ProtectionPolicy {
  kill_switch_enabled: boolean;
  mode: KillSwitchMode;
  allow_lan: boolean;
  allow_service_network: boolean;
  allow_bootstrap_dns: boolean;
}

export type ConnectionState =
  | { state: "disconnected" }
  | {
      state: "connected";
      engine: EngineKind;
      pid: number;
      mixed_port: number;
      config_sha256: string;
      rulesets_materialized: boolean;
    }
  | {
      state: "qd-prepared";
      state_db_path: string;
      args: string[];
      manage_external_service: boolean;
    }
  | { state: "error"; message: string };

export type RuleAction =
  | { kind: "direct" }
  | { kind: "block" }
  | { kind: "group"; group_id: string }
  | { kind: "node"; node_id: string };

export interface EngineInstallView {
  engine: EngineKind;
  version: string;
  license: string;
  installed: boolean;
  binary_path: string | null;
  binary_sha256: string | null;
}

export interface LegacyInspection {
  db_path: string;
  db_exists: boolean;
  wal_present: boolean;
  sources: { id: string; name: string; expected_nodes?: number | null }[];
  presets: { id: string; name: string; rule_lines_estimate: number }[];
  state: { found: boolean; kill_switch?: boolean | null; system_proxy?: boolean | null };
  warnings: string[];
}

export interface LegacyImportReport {
  sources_imported: number;
  sources_updated: number;
  nodes_added: number;
  nodes_skipped: number;
  presets_imported: number;
  rules_added: number;
  rules_skipped: number;
  warnings: string[];
}

export interface ServiceSnapshot {
  revision: number | { 0: number };
  active_engine: EngineKind;
  protection: ProtectionPolicy;
  mcp_enabled: boolean;
  sources_count?: number;
  nodes_count?: number;
  active_node_id?: string | null;
  active_target?: RuleAction | null;
  connection?: ConnectionState;
  [key: string]: unknown;
}

export type MobileLteNodePolicy = "off" | "cellular_only" | "always_exclude";
export type MobileLteNodeOverride = "lte" | "regular";
export type MobileLteClassificationSource =
  | "manual_lte"
  | "manual_regular"
  | "keyword"
  | "source_keyword"
  | "dialer"
  | "none";

export interface MobileLteNodeFilter {
  policy: MobileLteNodePolicy;
  keywords: string[];
  match_source_name: boolean;
}

// Default keywords matching Rust LteNodeFilter::default() (escaped to satisfy locales.test.ts).
export const DEFAULT_MOBILE_LTE_KEYWORDS: string[] = [
  "lte",
  "4g",
  "wl",
  "\u0431\u0441",
  "\u0431\u0435\u043b\u044b\u0435 \u0441\u043f\u0438\u0441\u043a\u0438",
  "\u0431\u0435\u043b\u044b\u0439 \u0441\u043f\u0438\u0441\u043e\u043a",
  "\u0431\u0435\u043b\u044b\u0445 \u0441\u043f\u0438\u0441\u043a\u043e\u0432",
  "\u0431\u0435\u043b\u043e\u0433\u043e \u0441\u043f\u0438\u0441\u043a\u0430",
  "\u0431\u0435\u043b\u044b\u0439 \u0438\u043d\u0442\u0435\u0440\u043d\u0435\u0442",
  "white list",
  "whitelist",
  "\u043c\u043e\u0441\u0442",
  "\u043e\u0431\u0445\u043e\u0434",
  "\u0430\u043d\u0442\u0438\u0433\u043b\u0443\u0448\u0438\u043b\u043a\u0430",
  "\u0433\u043b\u0443\u0448\u0438\u043b\u043a\u0430",
];

export const DEFAULT_MOBILE_LTE_NODE_FILTER: MobileLteNodeFilter = {
  policy: "off",
  keywords: [...DEFAULT_MOBILE_LTE_KEYWORDS],
  match_source_name: false,
};

export function normalizeMobileLteFilter(
  raw?: Partial<MobileLteNodeFilter> | null,
): MobileLteNodeFilter {
  const policy: MobileLteNodePolicy =
    raw?.policy === "cellular_only" || raw?.policy === "always_exclude" || raw?.policy === "off"
      ? raw.policy
      : "off";
  const keywords = Array.isArray(raw?.keywords)
    ? raw.keywords.filter((k): k is string => typeof k === "string")
    : [...DEFAULT_MOBILE_LTE_KEYWORDS];
  return {
    policy,
    keywords,
    match_source_name: Boolean(raw?.match_source_name),
  };
}

export interface RedactedNodeView {
  incompatibility_reason?: string | null;
  id: string;
  source_id?: string;
  display_name?: string;
  name?: string;
  protocol: string;
  transport?: string | null;
  server?: string;
  port?: number;
  favorite?: boolean;
  country?: string | null;
  region?: string | null;
  endpoint?: string | null;
  latency_ms?: number | null;
  compatible?: boolean;
  source_name?: string | null;
  lte_override?: MobileLteNodeOverride | null;
  is_lte?: boolean;
  lte_source?: MobileLteClassificationSource;
  lte_matched_keyword?: string | null;
  lte_via_node_name?: string | null;
  [key: string]: unknown;
}

// Формат Rust EngineCompatibilityReport и модель для отображения различаются.
interface EngineCompatibilityPayload {
  target_engine: EngineKind;
  can_activate: boolean;
  compatible_node_ids: string[];
  incompatible_nodes: { node_id: string; display_name: string; reason: string }[];
  degraded_groups: { group_id: string; group_name: string; original: string; effective: string }[];
  empty_group_ids: string[];
  skipped_engine_scoped_rule_ids: string[];
  blocking_errors: string[];
}

export interface EngineCompatibilityReport {
  target_engine: EngineKind;
  current_engine?: EngineKind;
  compatible: boolean;
  compatible_nodes?: number;
  degraded_groups_count?: number;
  incompatible_nodes?: number;
  warnings: string[];
  summary?: string;
}

export function toCompatibilityReport(data: EngineCompatibilityPayload): EngineCompatibilityReport {
  const skipped = data.skipped_engine_scoped_rule_ids.length;
  return {
    target_engine: data.target_engine,
    compatible: data.can_activate,
    compatible_nodes: data.compatible_node_ids.length,
    incompatible_nodes: data.incompatible_nodes.length,
    degraded_groups_count: data.degraded_groups.length,
    warnings: [
      ...data.blocking_errors,
      ...data.degraded_groups.map(g => `${g.group_name}: ${g.original} → ${g.effective}`),
      ...(skipped ? [t("Skipped rules for other cores: {count}", { count: skipped }, "ru")] : []),
      ...data.incompatible_nodes.map(n => `${n.display_name}: ${n.reason}`),
    ],
  };
}

export interface JournalEntry {
  id?: string | number;
  seq?: number;
  timestamp_ms?: number;
  timestamp?: string | number;
  route_action?: string | null;
  code?: string | null;
  engine?: EngineKind | null;
  node_id?: string | null;
  group_id?: string | null;
  session_id?: string | null;
  ts?: string;
  level?: string;
  severity?: string;
  subsystem?: string;
  component?: string;
  source?: string;
  domain?: string | null;
  action?: string | null;
  message?: string;
  msg?: string;
  [key: string]: unknown;
}

export interface RedactedSourceView {
  id: string;
  name: string;
  kind: "subscription-url" | "local-manual" | "imported-file" | string;
  has_url: boolean;
  nodes_count: number;
  updated_at?: number | null;
  etag?: string | null;
  enabled: boolean;
  userinfo?: SubscriptionUserinfo | null;
  profile_title?: string | null;
  update_interval_hours?: number | null;
  support_url?: string | null;
  web_page_url?: string | null;
  last_checked_at?: number | null;
  last_error?: string | null;
}

export interface NodePingResult {
  node_id: string;
  latency_ms: number | null;
  error: string | null;
}

export interface NodesPingResult {
  results: NodePingResult[];
  throttled: number;
}

export interface RefreshAllResult {
  snapshot: ServiceSnapshot;
  refreshed: number;
  not_modified: number;
  failed: string[];
  failure_codes?: string[];
}

export interface JournalPage {
  events?: JournalEntry[];
  entries?: JournalEntry[];
  total?: number;
  total_matched?: number;
  truncated?: boolean;
  unattributed_count?: number;
  next_cursor?: string | number | null;
  [key: string]: unknown;
}

export interface BuiltinPresetInfo {
  id: string;
  name: string;
  description: string;
}

export interface RoutePresetsResult {
  active_preset_id: string;
  presets: BuiltinPresetInfo[];
}

export interface SubscriptionUserinfo {
  upload_bytes: number;
  download_bytes: number;
  total_bytes: number;
  expire_unix: number | null;
}

export interface ImportCompatibility {
  compatible_count?: number;
  incompatible_count?: number;
  incompatibility_reasons?: string[];
}

export interface ImportCommandError {
  code?: string;
  http_status?: number | null;
}

export const ACTIVE_NODE_REMOVED = "active_node_removed";

export interface SubscriptionRefreshResult extends ImportCompatibility {
  snapshot: ServiceSnapshot;
  not_modified: boolean;
  added: number;
  updated: number;
  removed: number;
  transport: "local-proxy" | "direct";
  userinfo?: SubscriptionUserinfo | null;
}

export interface VpnSettings {
  intercept_mode: InterceptMode;
  ipv6: boolean;
  strict_route: boolean;
  tun_mtu: number | null;
  sniffer_enabled: boolean;
  dns_hijack: boolean;
  mixed_port: number;
  allow_lan: boolean;
  log_level: CoreLogLevel;
  health_check_url: string;
  health_check_interval_sec: number;
  routing_enabled: boolean;
  adblock_enabled: boolean;
}

export interface QdSettings {
  mtu: number;
  dns_enabled: boolean;
  capture_readers: number;
  state_db_path: string | null;
  manage_external_service: boolean;
}

export interface AdvancedEngineSettings {
  dns_mode: DnsMode;
  mihomo: Record<string, unknown>;
  singbox: Record<string, unknown>;
}

export interface EffectiveSettingOverride {
  field: string;
  saved_value: string;
  effective_value: string;
  reason: string;
}

export interface SettingsBundle {
  active_engine?: EngineKind;
  revision?: number;
  vpn: VpnSettings;
  qd: QdSettings;
  advanced: AdvancedEngineSettings;
  effective_overrides?: EffectiveSettingOverride[];
  protection?: ProtectionPolicy;
}

export interface ImportSubscriptionParams {
  expectedRevision: number;
  sourceId: string;
  sourceName: string;
  sourceUrl: string | null;
  rawPayload: string;
  deduplicateExistingNodes?: boolean;
}

export interface ClipboardImportPreview {
  kind: "url" | "nodes" | "invalid";
  added: number;
  existing: number;
}

export interface DesktopClipboardImportPreview {
  kind: "url" | "nodes" | "invalid";
  total_count: number;
  new_count: number;
  existing_count: number;
  duplicate_url: boolean;
}

export interface ClipboardNodesImportParams {
  expectedRevision: number;
  sourceId: string;
  sourceName: string;
  rawPayload: string;
}

export interface ClipboardNodesImportResult extends ImportCompatibility {
  snapshot: ServiceSnapshot;
  added: number;
  existing: number;
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export function extractRevision(value: unknown): number {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (value && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    if ("revision" in obj) return extractRevision(obj.revision);
    if ("0" in obj) {
      const inner = obj["0"];
      if (typeof inner === "number" && Number.isFinite(inner)) return inner;
    }
  }
  return 1;
}

export function normalizeEngine(value: unknown): EngineKind {
  const raw = String(value ?? "mihomo").toLowerCase();
  if (raw === "xray") return "xray";
  if (raw.includes("sing")) return "sing-box";
  if (raw.includes("miray")) return "miray";
  if (raw === "qd") return "qd";
  return "mihomo";
}

export function isSnapshotConnected(snap: ServiceSnapshot | null): boolean {
  if (!snap) return false;
  return snap.connection?.state === "connected";
}

/* Browser-preview fallback state when opened outside Tauri */
const previewState: {
  snapshot: ServiceSnapshot;
  nodes: RedactedNodeView[];
  settings: SettingsBundle;
  logs: JournalEntry[];
} = {
  snapshot: {
    revision: 1,
    active_engine: "mihomo",
    mcp_enabled: false,
    sources_count: 1,
    nodes_count: 2,
    connection: { state: "disconnected" },
    protection: {
      kill_switch_enabled: false,
      mode: "single-owner",
      allow_lan: true,
      allow_service_network: true,
      allow_bootstrap_dns: true,
    },
  },
  nodes: [
    {
      id: "de-fra-01",
      display_name: "Germany 0",
      name: "Germany 0",
      protocol: "vless",
      transport: "reality",
      country: "DE",
      latency_ms: 64,
      compatible: true,
      source_name: "Preview",
    },
    {
      id: "fi-hel-01",
      display_name: "Finland-1",
      name: "Finland-1",
      protocol: "trojan",
      transport: "tls",
      country: "FI",
      latency_ms: 59,
      compatible: true,
      source_name: "Preview",
    },
  ],
  settings: {
    active_engine: "mihomo",
    vpn: {
      intercept_mode: "local-proxy",
      ipv6: false,
      strict_route: true,
      tun_mtu: null,
      sniffer_enabled: true,
      dns_hijack: true,
      mixed_port: 17890,
      allow_lan: false,
      log_level: "info",
      health_check_url: "https://www.gstatic.com/generate_204",
      health_check_interval_sec: 300,
      routing_enabled: true,
      adblock_enabled: false,
    },
    qd: {
      mtu: 1500,
      dns_enabled: true,
      capture_readers: 1,
      state_db_path: null,
      manage_external_service: true,
    },
    advanced: {
      dns_mode: "fake-ip",
      mihomo: {},
      singbox: {},
    },
    effective_overrides: [],
  },
  logs: [
    {
      id: 1,
      timestamp: new Date().toISOString(),
      level: "INFO",
      subsystem: "service",
      message: t("Browser preview (connect via tauri dev for live IPC)", undefined, "ru"),
    },
  ],
};

function bumpRev() {
  previewState.snapshot.revision = extractRevision(previewState.snapshot.revision) + 1;
}

export async function appMeta(): Promise<AppMeta> {
  if (!isTauriRuntime()) {
    return {
      is_dev: true,
      app_name: "umiray-dev",
      version: "2.0.0-alpha.0",
      service_socket: "/run/user/1000/umiray-dev-service.sock",
      service_connected: false,
    };
  }
  return invoke<AppMeta>("app_meta");
}

export async function pollSnapshot(): Promise<ServiceSnapshot> {
  if (!isTauriRuntime()) return structuredClone(previewState.snapshot);
  return invoke<ServiceSnapshot>("poll_snapshot");
}

export async function initialSnapshot(): Promise<ServiceSnapshot> {
  if (!isTauriRuntime()) return structuredClone(previewState.snapshot);
  return invoke<ServiceSnapshot>("initial_snapshot");
}

export async function listNodes(): Promise<RedactedNodeView[]> {
  if (!isTauriRuntime()) return structuredClone(previewState.nodes);
  const raw = await invoke<Array<Record<string, unknown>>>("list_nodes");
  return raw.map((n) => {
    const protoObj =
      n.protocol && typeof n.protocol === "object"
        ? (n.protocol as Record<string, unknown>)
        : null;
    const protoName = protoObj
      ? String(protoObj.protocol ?? "unknown")
      : String(n.protocol ?? "unknown");
    const transport = protoObj
      ? (protoObj.transport as string | null | undefined)
      : (n.transport as string | null | undefined);
    const port = protoObj
      ? (protoObj.port as number | undefined)
      : (n.port as number | undefined);
    return {
      ...n,
      id: String(n.id ?? ""),
      source_id: n.source_id ? String(n.source_id) : undefined,
      display_name: n.display_name ? String(n.display_name) : undefined,
      name: String(n.display_name ?? n.name ?? n.id ?? ""),
      protocol: protoName,
      transport: transport ?? null,
      port,
      favorite: Boolean(n.favorite),
      endpoint:
        n.server && port
          ? `${n.server}:${port}`
          : n.endpoint
            ? String(n.endpoint)
            : null,
      compatible: n.compatible !== undefined ? Boolean(n.compatible) : true,
    } as RedactedNodeView;
  });
}

export interface DesktopImportCounts {
  added: number;
  skipped_existing: number;
  conflict: boolean;
}

export async function importSubscription(
  params: ImportSubscriptionParams,
): Promise<ServiceSnapshot & ImportCompatibility & Partial<DesktopImportCounts>> {
  if (!isTauriRuntime()) {
    bumpRev();
    previewState.nodes.push({
      id: `imp-${Date.now()}`,
      display_name: params.sourceName,
      name: params.sourceName,
      protocol: "vless",
      compatible: true,
      source_name: params.sourceName,
    });
    return {
      ...structuredClone(previewState.snapshot),
      compatible_count: 1,
      incompatible_count: 0,
      added: 1,
      skipped_existing: 0,
      conflict: false,
    };
  }
  return invoke<ServiceSnapshot & ImportCompatibility & Partial<DesktopImportCounts>>("import_subscription", {
    expectedRevision: params.expectedRevision,
    sourceId: params.sourceId,
    sourceName: params.sourceName,
    sourceUrl: params.sourceUrl,
    rawPayload: params.rawPayload,
    deduplicateExistingNodes: params.deduplicateExistingNodes,
  });
}

export async function previewClipboardImport(rawPayload: string): Promise<ClipboardImportPreview> {
  return invoke<ClipboardImportPreview>("preview_clipboard_import", { rawPayload });
}

export async function previewDesktopClipboardImport(rawPayload: string): Promise<DesktopClipboardImportPreview> {
  if (!isTauriRuntime()) return { kind: "invalid", total_count: 0, new_count: 0, existing_count: 0, duplicate_url: false };
  return invoke<DesktopClipboardImportPreview>("preview_clipboard_import", { rawPayload });
}

export async function importClipboardNodes(
  params: ClipboardNodesImportParams,
): Promise<ClipboardNodesImportResult> {
  return invoke<ClipboardNodesImportResult>("import_clipboard_nodes", {
    expectedRevision: params.expectedRevision,
    sourceId: params.sourceId,
    sourceName: params.sourceName,
    rawPayload: params.rawPayload,
  });
}

export async function connectVpn(
  enableTun: boolean | null,
  verifyTunnel: boolean,
): Promise<ServiceSnapshot> {
  if (!isTauriRuntime()) {
    previewState.snapshot.connection = {
      state: "connected",
      engine: previewState.snapshot.active_engine,
      pid: 4242,
      mixed_port: previewState.settings.vpn.mixed_port,
      config_sha256: "preview",
      rulesets_materialized: true,
    };
    return structuredClone(previewState.snapshot);
  }
  return invoke<ServiceSnapshot>("connect_vpn", {
    enableTun,
    verifyTunnel,
  });
}

export async function cancelConnectVpn(): Promise<void> {
  if (!isTauriRuntime()) {
    await disconnectVpn();
    return;
  }
  await invoke("cancel_connect_vpn");
}

export async function disconnectVpn(): Promise<ServiceSnapshot> {
  if (!isTauriRuntime()) {
    previewState.snapshot.connection = { state: "disconnected" };
    return structuredClone(previewState.snapshot);
  }
  return invoke<ServiceSnapshot>("disconnect_vpn");
}

export async function switchEngine(
  expectedRevision: number,
  engine: EngineKind,
): Promise<ServiceSnapshot> {
  if (!isTauriRuntime()) {
    bumpRev();
    previewState.snapshot.active_engine = engine;
    return structuredClone(previewState.snapshot);
  }
  return invoke<ServiceSnapshot>("switch_engine", { expectedRevision, engine });
}

export async function analyzeEngineSwitch(
  targetEngine: EngineKind,
): Promise<EngineCompatibilityReport> {
  if (!isTauriRuntime()) {
    return {
      target_engine: targetEngine,
      current_engine: previewState.snapshot.active_engine,
      compatible: true,
      compatible_nodes: previewState.nodes.length,
      degraded_groups_count: 0,
      incompatible_nodes: 0,
      warnings: [],
      summary: t("Switch to {engine} ready", { engine: targetEngine }, "ru"),
    };
  }
  return toCompatibilityReport(await invoke<EngineCompatibilityPayload>("analyze_engine_switch", { targetEngine }));
}

export async function setMcpEnabled(
  expectedRevision: number,
  enabled: boolean,
): Promise<ServiceSnapshot> {
  if (!isTauriRuntime()) {
    bumpRev();
    previewState.snapshot.mcp_enabled = enabled;
    return structuredClone(previewState.snapshot);
  }
  return invoke<ServiceSnapshot>("set_mcp_enabled", { expectedRevision, enabled });
}

export async function updateProtection(
  expectedRevision: number,
  policy: ProtectionPolicy,
): Promise<ServiceSnapshot> {
  if (!isTauriRuntime()) {
    bumpRev();
    previewState.snapshot.protection = structuredClone(policy);
    return structuredClone(previewState.snapshot);
  }
  return invoke<ServiceSnapshot>("update_protection", { expectedRevision, policy });
}

export async function previewConfig(engine: EngineKind | null): Promise<string> {
  if (!isTauriRuntime()) {
    return `# Preview config for ${engine ?? previewState.snapshot.active_engine}\nmixed-port: ${previewState.settings.vpn.mixed_port}\n`;
  }
  return invoke<string>("preview_config", { engine });
}

export const JOURNAL_LIMIT_OPTIONS = [50, 100, 200, 500, 1000] as const;

export async function queryDiagnostics(limit = 100): Promise<JournalPage> {
  if (!isTauriRuntime()) {
    const sliced = previewState.logs.slice(0, Math.max(1, limit));
    return {
      events: structuredClone(sliced),
      entries: structuredClone(sliced),
      total: previewState.logs.length,
      total_matched: previewState.logs.length,
      truncated: previewState.logs.length > sliced.length,
    };
  }
  const page = await invoke<JournalPage>("query_diagnostics", { limit });
  const list = Array.isArray(page.events) ? page.events : Array.isArray(page.entries) ? page.entries : [];
  return { ...page, events: list, entries: list };
}

export async function getSettings(): Promise<SettingsBundle> {
  if (!isTauriRuntime()) return structuredClone(previewState.settings);
  return invoke<SettingsBundle>("get_settings");
}

export async function updateVpnSettings(
  expectedRevision: number,
  settings: VpnSettings,
): Promise<ServiceSnapshot> {
  if (!isTauriRuntime()) {
    bumpRev();
    previewState.settings.vpn = structuredClone(settings);
    return structuredClone(previewState.snapshot);
  }
  return invoke<ServiceSnapshot>("update_vpn_settings", { expectedRevision, settings });
}

export async function updateQdSettings(
  expectedRevision: number,
  settings: QdSettings,
): Promise<ServiceSnapshot> {
  if (!isTauriRuntime()) {
    bumpRev();
    previewState.settings.qd = structuredClone(settings);
    return structuredClone(previewState.snapshot);
  }
  return invoke<ServiceSnapshot>("update_qd_settings", { expectedRevision, settings });
}

export async function updateAdvancedSettings(
  expectedRevision: number,
  settings: AdvancedEngineSettings,
): Promise<ServiceSnapshot> {
  if (!isTauriRuntime()) {
    bumpRev();
    previewState.settings.advanced = structuredClone(settings);
    return structuredClone(previewState.snapshot);
  }
  return invoke<ServiceSnapshot>("update_advanced_settings", { expectedRevision, settings });
}

export async function selectTarget(
  expectedRevision: number,
  target: RuleAction | null,
): Promise<ServiceSnapshot> {
  if (!isTauriRuntime()) {
    bumpRev();
    previewState.snapshot.active_target = target;
    return structuredClone(previewState.snapshot);
  }
  return invoke<ServiceSnapshot>("select_target", { expectedRevision, target });
}

export async function listEngines(): Promise<EngineInstallView[]> {
  if (!isTauriRuntime()) {
    return [
      { engine: "mihomo", version: "v1.19.35", license: "GPL-3.0-or-later", installed: true, binary_path: null, binary_sha256: "preview" },
      { engine: "miray", version: "v1.19.33-miray.1", license: "GPL-3.0-or-later", installed: true, binary_path: null, binary_sha256: "preview" },
      { engine: "sing-box", version: "v1.14.10", license: "GPL-3.0-or-later", installed: true, binary_path: null, binary_sha256: "preview" },
      { engine: "qd", version: "v0.4.5-alpha", license: "MIT", installed: true, binary_path: null, binary_sha256: "preview" },
    ];
  }
  return invoke<EngineInstallView[]>("list_engines");
}

export async function inspectLegacyV1(dbPath: string | null = null): Promise<LegacyInspection> {
  if (!isTauriRuntime()) {
    return {
      db_path: "~/.local/share/umiray/umiray.db",
      db_exists: false,
      wal_present: false,
      sources: [],
      presets: [],
      state: { found: false },
      warnings: [],
    };
  }
  return invoke<LegacyInspection>("inspect_legacy_v1", { dbPath });
}

export async function importLegacyV1(
  expectedRevision: number,
  dbPath: string | null = null,
): Promise<{ snapshot: ServiceSnapshot; report: LegacyImportReport }> {
  if (!isTauriRuntime()) {
    return {
      snapshot: structuredClone(previewState.snapshot),
      report: {
        sources_imported: 0,
        sources_updated: 0,
        nodes_added: 0,
        nodes_skipped: 0,
        presets_imported: 0,
        rules_added: 0,
        rules_skipped: 0,
        warnings: [],
      },
    };
  }
  return invoke<{ snapshot: ServiceSnapshot; report: LegacyImportReport }>("import_legacy_v1", {
    expectedRevision,
    dbPath,
    options: null,
  });
}

export async function fetchSubscriptionUrl(
  expectedRevision: number,
  sourceId: string,
  sourceName: string,
  url: string,
): Promise<SubscriptionRefreshResult> {
  if (!isTauriRuntime()) {
    bumpRev();
    return {
      snapshot: structuredClone(previewState.snapshot),
      not_modified: false,
      compatible_count: 1,
      incompatible_count: 0,
      added: 1,
      updated: 0,
      removed: 0,
      transport: "direct",
    };
  }
  return invoke<SubscriptionRefreshResult>("fetch_subscription_url", {
    expectedRevision,
    sourceId,
    sourceName,
    url,
  });
}

export async function listRoutePresets(): Promise<RoutePresetsResult> {
  if (!isTauriRuntime()) {
    return {
      active_preset_id: "route-default",
      presets: [
        { id: "route-default", name: t("All via VPN (except LAN)", undefined, "ru"), description: "" },
        { id: "preset-smart-ru", name: t("Smart mode (RU and LAN direct)", undefined, "ru"), description: "" },
        { id: "preset-direct-only", name: t("Direct exit (selected only)", undefined, "ru"), description: "" },
      ],
    };
  }
  return invoke<RoutePresetsResult>("list_route_presets");
}

export async function selectRoutePreset(
  expectedRevision: number,
  presetId: string,
): Promise<ServiceSnapshot> {
  if (!isTauriRuntime()) {
    bumpRev();
    return structuredClone(previewState.snapshot);
  }
  return invoke<ServiceSnapshot>("select_route_preset", { expectedRevision, presetId });
}

export async function listSources(): Promise<RedactedSourceView[]> {
  if (!isTauriRuntime()) {
    return [
      {
        id: "preview-src",
        name: t("Main subscription", undefined, "ru"),
        kind: "subscription-url",
        has_url: true,
        nodes_count: previewState.nodes.length,
        updated_at: Math.floor(Date.now() / 1000),
        enabled: true,
      },
    ];
  }
  return invoke<RedactedSourceView[]>("list_sources");
}

export async function refreshSubscription(
  expectedRevision: number,
  sourceId: string,
): Promise<SubscriptionRefreshResult> {
  if (!isTauriRuntime()) {
    return {
      snapshot: structuredClone(previewState.snapshot),
      not_modified: true,
      added: 0,
      updated: 0,
      removed: 0,
      transport: "direct",
    };
  }
  return invoke<SubscriptionRefreshResult>("refresh_subscription", {
    expectedRevision,
    sourceId,
  });
}

export async function replaceSourceUrl(
  expectedRevision: number,
  sourceId: string,
  url: string,
): Promise<SubscriptionRefreshResult> {
  return invoke<SubscriptionRefreshResult>("replace_source_url", { expectedRevision, sourceId, url });
}

export async function refreshAllSubscriptions(
  expectedRevision: number,
): Promise<RefreshAllResult> {
  if (!isTauriRuntime()) {
    return {
      snapshot: structuredClone(previewState.snapshot),
      refreshed: 0,
      not_modified: 1,
      failed: [],
    };
  }
  return invoke<RefreshAllResult>("refresh_all_subscriptions", { expectedRevision });
}

export async function deleteSource(
  expectedRevision: number,
  sourceId: string,
): Promise<ServiceSnapshot> {
  if (!isTauriRuntime()) {
    bumpRev();
    return structuredClone(previewState.snapshot);
  }
  return invoke<ServiceSnapshot>("delete_source", { expectedRevision, sourceId });
}

export async function pingNodes(
  nodeIds: string[] | null = null,
  timeoutMs = 1500,
): Promise<NodesPingResult> {
  if (!isTauriRuntime()) {
    return {
      results: previewState.nodes.filter((n) => !nodeIds || nodeIds.includes(n.id)).map((n) => ({
        node_id: n.id,
        latency_ms: Math.floor(35 + Math.random() * 60),
        error: null,
      })),
      throttled: 0,
    };
  }
  return invoke<NodesPingResult>("ping_nodes", { nodeIds, timeoutMs });
}

export async function exportEncryptedBackup(password: string): Promise<string> {
  if (!isTauriRuntime()) {
    return JSON.stringify({ format: "umiray-backup-v1", preview: true }, null, 2);
  }
  return invoke<string>("export_encrypted_backup", { password });
}

export async function importEncryptedBackup(
  expectedRevision: number,
  password: string,
  backupJson: string,
): Promise<ServiceSnapshot> {
  if (!isTauriRuntime()) {
    bumpRev();
    return structuredClone(previewState.snapshot);
  }
  return invoke<ServiceSnapshot>("import_encrypted_backup", {
    expectedRevision,
    password,
    backupJson,
  });
}

export async function installEngine(engine: EngineKind): Promise<EngineInstallView> {
  if (!isTauriRuntime()) {
    return {
      engine,
      version: "preview",
      license: "GPL-3.0-or-later",
      installed: true,
      binary_path: null,
      binary_sha256: "preview",
    };
  }
  return invoke<EngineInstallView>("install_engine", { engine });
}

export async function windowMinimize(): Promise<void> {
  if (isTauriRuntime()) await invoke("window_minimize");
}

export async function windowToggleMaximize(): Promise<void> {
  if (isTauriRuntime()) await invoke("window_toggle_maximize");
}

export async function windowClose(): Promise<void> {
  if (isTauriRuntime()) await invoke("window_close");
}

export type AndroidSystemSettingsSection = "notifications" | "battery" | "vpn" | "autostart";
export type AndroidSystemSettingsState = Record<AndroidSystemSettingsSection, boolean | null> & {
  vpn_lockdown?: boolean | null;
};
export type AndroidSystemSettingsResult = "opened" | "app_details" | "unavailable";

export async function getAndroidSystemSettings(): Promise<AndroidSystemSettingsState | null> {
  return isTauriRuntime() ? invoke("get_android_system_settings") : null;
}

export async function openAndroidSystemSettings(
  section: AndroidSystemSettingsSection,
): Promise<AndroidSystemSettingsResult> {
  if (!isTauriRuntime()) return "unavailable";
  if (section === "vpn") return invoke("open_vpn_settings");
  return invoke("open_android_system_settings", { section });
}

export type SiteExclusionMatchType = "domain_suffix" | "domain_exact" | "cidr";
export type SiteExclusionAction = "direct" | "proxy" | "block";

export interface SiteExclusionRule {
  pattern: string;
  match_type: SiteExclusionMatchType;
  action: SiteExclusionAction;
}

export interface MobileRoutingState {
  adblock: boolean;
  ru_direct: boolean;
  lan_direct: boolean;
  default_direct: boolean;
  categories: Record<string, string | null>;
  site_rules?: SiteExclusionRule[];
}

export interface NodeSpeedResult {
  node_id: string;
  latency_ms: number | null;
  speed_mbps: number | null;
  error: string | null;
}

export type VpnServiceState = "disconnected" | "connecting" | "connected" | "recovering";

export interface TrafficStatsSnapshot {
  rx_bytes: number;
  tx_bytes: number;
  connected_since_ms: number;
  is_running: boolean;
  service_state?: VpnServiceState;
  session_rx_bytes?: number;
  session_tx_bytes?: number;
  session_duration_ms?: number;
  total_connected_ms?: number;
}

export interface SmartPoolCachedNode {
  node_id: string;
  ping_ms: number | null;
  speed_kbps: number | null;
  winner_speed_kbps?: number | null;
  transfer_64k_ms?: number | null;
  last_outcome: "ready" | "slow" | "stalled" | "incomplete" | "invalid" | null;
  tg_ok: boolean | null;
  yt_ok: boolean | null;
  ig_ok: boolean | null;
  openai_ok: boolean | null;
  cf_ok: boolean | null;
  admitted: boolean;
  finalist?: boolean;
  checked_at_ms: number;
}

export interface SmartPoolCache {
  service_session?: number;
  service_network?: number;
  service_run?: number;
  version: number;
  updated_at_ms: number;
  network_key: string;
  network_kind: string;
  active_node_id: string;
  nodes: SmartPoolCachedNode[];
  manual_pings: Record<string, number>;
  manual_pings_updated_at_ms: number;
}

export interface RecentServerEntry {
  node_id: string;
  node_label: string;
  started_at_ms: number;
  ended_at_ms: number;
  duration_ms: number;
  rx_bytes: number;
  tx_bytes: number;
  reason: "connect" | "auto" | "manual" | string;
  active: boolean;
}

export interface VpnStatsSnapshot {
  is_connected: boolean;
  session_started_at_ms: number;
  session_duration_ms: number;
  session_rx_bytes: number;
  session_tx_bytes: number;
  session_switches: number;
  current_node_id: string;
  current_node_label: string;
  total_connected_ms: number;
  total_rx_bytes: number;
  total_tx_bytes: number;
  total_sessions: number;
  total_auto_switches: number;
  last_session_duration_ms: number;
  last_session_rx_bytes: number;
  last_session_tx_bytes: number;
  last_session_ended_at_ms: number;
  recent_servers: RecentServerEntry[];
}

export const EMPTY_SMART_POOL_CACHE: SmartPoolCache = {
  version: 1,
  updated_at_ms: 0,
  network_key: "",
  network_kind: "unknown",
  active_node_id: "",
  nodes: [],
  manual_pings: {},
  manual_pings_updated_at_ms: 0,
};

export const EMPTY_VPN_STATS: VpnStatsSnapshot = {
  is_connected: false,
  session_started_at_ms: 0,
  session_duration_ms: 0,
  session_rx_bytes: 0,
  session_tx_bytes: 0,
  session_switches: 0,
  current_node_id: "",
  current_node_label: "",
  total_connected_ms: 0,
  total_rx_bytes: 0,
  total_tx_bytes: 0,
  total_sessions: 0,
  total_auto_switches: 0,
  last_session_duration_ms: 0,
  last_session_rx_bytes: 0,
  last_session_tx_bytes: 0,
  last_session_ended_at_ms: 0,
  recent_servers: [],
};

export interface InstalledAppInfo {
  package_name: string;
  label: string;
  is_system?: boolean;
  icon_base64?: string | null;
}

export async function measureNodesSpeed(nodeIds: string[]): Promise<NodeSpeedResult[]> {
  if (!isTauriRuntime()) {
    return nodeIds.map((id) => ({
      node_id: id,
      latency_ms: 48 + Math.floor(Math.random() * 40),
      speed_mbps: Number((55 + Math.random() * 45).toFixed(1)),
      error: null,
    }));
  }
  return invoke<NodeSpeedResult[]>("measure_nodes_speed", { nodeIds });
}

export async function getMobileRouting(): Promise<MobileRoutingState> {
  if (!isTauriRuntime()) {
    return {
      adblock: false,
      ru_direct: true,
      lan_direct: true,
      default_direct: false,
      categories: { ai: null, streaming: null },
      site_rules: [],
    };
  }
  const res = await invoke<MobileRoutingState>("get_mobile_routing");
  return {
    ...res,
    default_direct: Boolean(res.default_direct),
    site_rules: Array.isArray(res.site_rules) ? res.site_rules : [],
  };
}

export async function setMobileRouting(
  expectedRevision: number,
  routing: MobileRoutingState,
): Promise<{ snapshot: ServiceSnapshot; routing: MobileRoutingState }> {
  if (!isTauriRuntime()) {
    bumpRev();
    return {
      snapshot: structuredClone(previewState.snapshot),
      routing: {
        ...routing,
        site_rules: Array.isArray(routing.site_rules) ? routing.site_rules : [],
      },
    };
  }
  return invoke<{ snapshot: ServiceSnapshot; routing: MobileRoutingState }>("set_mobile_routing", {
    expectedRevision,
    routing,
  });
}

export async function getTrafficStats(): Promise<TrafficStatsSnapshot> {
  if (!isTauriRuntime()) {
    return {
      rx_bytes: 0,
      tx_bytes: 0,
      connected_since_ms: 0,
      is_running: false,
      service_state: "disconnected",
      session_rx_bytes: 0,
      session_tx_bytes: 0,
      session_duration_ms: 0,
      total_connected_ms: 0,
    };
  }
  return invoke<TrafficStatsSnapshot>("get_traffic_stats");
}

export async function getSmartPoolCache(): Promise<SmartPoolCache> {
  if (!isTauriRuntime()) return { ...EMPTY_SMART_POOL_CACHE };
  const raw = await invoke<Partial<SmartPoolCache>>("get_smart_pool_cache");
  return {
    ...EMPTY_SMART_POOL_CACHE,
    ...raw,
    nodes: Array.isArray(raw?.nodes) ? raw.nodes : [],
    manual_pings: raw?.manual_pings && typeof raw.manual_pings === "object" ? raw.manual_pings : {},
  };
}

export async function getVpnStats(): Promise<VpnStatsSnapshot> {
  if (!isTauriRuntime()) return { ...EMPTY_VPN_STATS };
  const raw = await invoke<Partial<VpnStatsSnapshot>>("get_vpn_stats");
  return {
    ...EMPTY_VPN_STATS,
    ...raw,
    recent_servers: Array.isArray(raw?.recent_servers) ? raw.recent_servers : [],
  };
}

export async function flushStatsCheckpoint(): Promise<boolean> {
  if (!isTauriRuntime()) return true;
  return invoke<boolean>("flush_stats_checkpoint");
}

export async function resetVpnStats(): Promise<VpnStatsSnapshot> {
  if (!isTauriRuntime()) return { ...EMPTY_VPN_STATS };
  const raw = await invoke<Partial<VpnStatsSnapshot>>("reset_vpn_stats");
  return {
    ...EMPTY_VPN_STATS,
    ...raw,
    recent_servers: Array.isArray(raw?.recent_servers) ? raw.recent_servers : [],
  };
}

export async function listInstalledApps(includeSystem = false): Promise<InstalledAppInfo[]> {
  if (!isTauriRuntime()) {
    return [
      { package_name: "org.telegram.messenger", label: "Telegram", is_system: false, icon_base64: null },
      { package_name: "com.openai.chatgpt", label: "ChatGPT", is_system: false, icon_base64: null },
      { package_name: "ru.sberbankmobile", label: t("SberBank", undefined, "ru"), is_system: false, icon_base64: null },
      { package_name: "ru.yandex.taxi", label: t("Yandex Go", undefined, "ru"), is_system: false, icon_base64: null },
      ...(includeSystem
        ? [{ package_name: "com.android.providers.media", label: t("System media player", undefined, "ru"), is_system: true, icon_base64: null }]
        : []),
    ];
  }
  return invoke<InstalledAppInfo[]>("list_installed_apps", { includeSystem });
}

export async function getExcludedApps(mode: "direct" | "vpn" = "direct"): Promise<string[]> {
  if (!isTauriRuntime()) return [];
  return invoke<string[]>("get_excluded_apps", { mode });
}

export async function setExcludedApps(
  packages: string[],
  mode: "direct" | "vpn" = "direct",
): Promise<string[]> {
  if (!isTauriRuntime()) return packages;
  return invoke<string[]>("set_excluded_apps", { packages, mode });
}

export interface QrScanResult {
  text: string | null;
  cancelled: boolean;
}

export async function scanQrCode(): Promise<QrScanResult> {
  if (!isTauriRuntime()) return { text: null, cancelled: true };
  return invoke<QrScanResult>("scan_qr_code");
}

export interface PendingImport {
  text: string | null;
  name: string | null;
  error: string | null;
}

export async function takePendingImport(): Promise<PendingImport | null> {
  if (!isTauriRuntime()) return null;
  return invoke<PendingImport | null>("take_pending_import");
}

export interface ImportPickerResult {
  text?: string | null;
  cancelled: boolean;
  error?: string;
}

export async function pickQrImage(): Promise<ImportPickerResult> {
  if (!isTauriRuntime()) return { cancelled: true };
  return invoke<ImportPickerResult>("pick_qr_image");
}

export async function pickImportFile(): Promise<ImportPickerResult> {
  if (!isTauriRuntime()) return { cancelled: true };
  return invoke<ImportPickerResult>("pick_import_file");
}

export async function readClipboard(options: { automatic?: boolean } = {}): Promise<string> {
  if (!isTauriRuntime()) {
    try {
      return await navigator.clipboard.readText();
    } catch {
      return "";
    }
  }
  return invoke<string>("read_clipboard", { automatic: options.automatic ?? false });
}

export async function copyToClipboard(text: string): Promise<boolean> {
  if (!isTauriRuntime()) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      return false;
    }
  }
  return invoke<boolean>("copy_to_clipboard", { text });
}

export type SmartCheckDepth = "auto" | "always" | "off";
export type EffectiveCheckDepth = "basic" | "enhanced";

export interface MobileSmartSettings {
  check_depth: SmartCheckDepth;
  auto_check_enabled: boolean;
  interval_min: number;
  auto_switch_enabled: boolean;
  keep_high_ping: boolean;
  check_telegram: boolean;
  check_youtube: boolean;
  check_instagram: boolean;
  check_openai: boolean;
  check_cloudflare: boolean;
  sub_auto_update_enabled: boolean;
  sub_auto_update_hours: number;
  lte_filter?: MobileLteNodeFilter;
}

export interface SmartPingEntry {
  node_id: string;
  cold_ms: number | null;
  warm_ms: number | null;
  method: "proxy" | "tcp" | "icmp-fallback" | "failed";
  reachable: boolean;
}

export interface SmartNodeView {
  repeat_first_byte_ms?: number | null;
  node_id: string;
  ping_ms: number | null;
  transfer_64k_ms: number | null;
  transfer_256k_ms: number | null;
  speed_kbps: number | null;
  winner_speed_kbps?: number | null;
  last_outcome: "ready" | "slow" | "stalled" | "incomplete" | "invalid" | null;
  ready_count: number;
  sample_count: number;
  services_passed: number;
  services_total: number;
  tg_ok: boolean | null;
  yt_ok: boolean | null;
  ig_ok: boolean | null;
  openai_ok: boolean | null;
  cf_ok: boolean | null;
  cf_download_ok?: boolean;
  admitted: boolean;
  finalist?: boolean;
}

export type SmartDecisionSummary =
  | { kind: "idle" }
  | { kind: "keep"; node_id: string; reason: string }
  | { kind: "switched"; from: string | null; to: string; reason: string }
  | { kind: "recommended"; node_id: string; reason: string }
  | { kind: "rolled-back"; to: string; reason: string }
  | { kind: "wait-for-network" }
  | { kind: "backoff"; retry_after_ms: number; reason: string }
  | { kind: "failed"; code: string; message: string };

export interface SmartStateView {
  phase: string;
  phase_label: string;
  check_depth_setting: SmartCheckDepth;
  effective_depth: EffectiveCheckDepth;
  network_kind: "none" | "cellular" | "wifi" | "ethernet" | "unknown";
  network_key: string;
  network_generation: number;
  session_generation: number;
  run_id: number;
  connected: boolean;
  manual_mode: boolean;
  progress_watch_enabled: boolean;
  active_node_id: string | null;
  consecutive_active_failures: number;
  cooling_down: boolean;
  backoff_active: boolean;
  bytes_spent_hour: number;
  winner_bytes_spent_hour?: number;
  bytes_budget_hour: number;
  budget_limited: boolean;
  no_eligible_nodes?: boolean;
  excluded_lte_count?: number;
  lte_policy?: MobileLteNodePolicy;
  last_decision: SmartDecisionSummary;
  ranked_nodes: SmartNodeView[];
}

export interface SmartRunResult {
  state: SmartStateView;
  snapshot: ServiceSnapshot;
}

export interface MobileAppLogs {
  app_logs: string[];
  core_logs: string[];
}

export const DEFAULT_MOBILE_SMART_SETTINGS: MobileSmartSettings = {
  check_depth: "auto",
  auto_check_enabled: true,
  interval_min: 5,
  auto_switch_enabled: true,
  keep_high_ping: true,
  check_telegram: true,
  check_youtube: true,
  check_instagram: false,
  check_openai: false,
  check_cloudflare: false,
  sub_auto_update_enabled: true,
  sub_auto_update_hours: 24,
  lte_filter: {
    policy: "off",
    keywords: [...DEFAULT_MOBILE_LTE_KEYWORDS],
    match_source_name: false,
  },
};

export interface MobileDnsEntry {
  id: string;
  label: string;
  type: "local" | "udp" | "https";
  host: string;
  port: number;
  path: string;
  is_adblock: boolean;
  latency_ms: number;
  resolved: number;
  total: number;
}

export interface MobileDirectDnsProfile {
  ranked: MobileDnsEntry[];
  tested_at_ms: number;
  network_key: string;
  last_attempt_at_ms?: number;
  last_attempt_network_key?: string;
  consecutive_failures?: number;
}

export interface MobileDnsState {
  direct_ranked: MobileDnsEntry[];
  direct_tested_at_ms: number;
  direct_network_key: string;
  direct_profiles?: Record<string, MobileDirectDnsProfile>;
  proxy_ranked: MobileDnsEntry[];
  proxy_best: MobileDnsEntry | null;
  proxy_adblock_best: MobileDnsEntry | null;
  proxy_tested_at_ms: number;
  proxy_last_attempt_at_ms?: number;
  proxy_consecutive_failures?: number;
}

export const EMPTY_MOBILE_DNS_STATE: MobileDnsState = {
  direct_ranked: [],
  direct_tested_at_ms: 0,
  direct_network_key: "",
  direct_profiles: {
    wifi: { ranked: [], tested_at_ms: 0, network_key: "" },
    cellular: { ranked: [], tested_at_ms: 0, network_key: "" },
  },
  proxy_ranked: [],
  proxy_best: null,
  proxy_adblock_best: null,
  proxy_tested_at_ms: 0,
};

export async function getDnsState(): Promise<MobileDnsState> {
  if (!isTauriRuntime()) return { ...EMPTY_MOBILE_DNS_STATE };
  const raw = await invoke<Partial<MobileDnsState>>("get_dns_state");
  return { ...EMPTY_MOBILE_DNS_STATE, ...raw };
}

export async function probeDns(
  force = true,
  includeProxy = true,
  scope: "all" | "direct" | "proxy" = "all",
): Promise<MobileDnsState> {
  if (!isTauriRuntime()) return { ...EMPTY_MOBILE_DNS_STATE };
  const raw = await invoke<Partial<MobileDnsState>>("probe_dns", { force, includeProxy, scope });
  return { ...EMPTY_MOBILE_DNS_STATE, ...raw };
}

export async function getSmartSettings(): Promise<MobileSmartSettings> {
  if (!isTauriRuntime()) {
    return {
      ...DEFAULT_MOBILE_SMART_SETTINGS,
      lte_filter: normalizeMobileLteFilter(DEFAULT_MOBILE_SMART_SETTINGS.lte_filter),
    };
  }
  const raw = await invoke<Partial<MobileSmartSettings>>("get_smart_settings");
  return {
    ...DEFAULT_MOBILE_SMART_SETTINGS,
    ...raw,
    lte_filter: normalizeMobileLteFilter(raw?.lte_filter),
  };
}

export async function setSmartSettings(settings: MobileSmartSettings): Promise<MobileSmartSettings> {
  const payload: MobileSmartSettings = {
    ...DEFAULT_MOBILE_SMART_SETTINGS,
    ...settings,
    lte_filter: normalizeMobileLteFilter(settings.lte_filter),
  };
  if (!isTauriRuntime()) return payload;
  const saved = await invoke<MobileSmartSettings>("set_smart_settings", { settings: payload });
  return {
    ...DEFAULT_MOBILE_SMART_SETTINGS,
    ...saved,
    lte_filter: normalizeMobileLteFilter(saved?.lte_filter ?? payload.lte_filter),
  };
}

export async function mobileSetNodeLteOverride(
  nodeId: string,
  lteOverride: MobileLteNodeOverride | null,
): Promise<ServiceSnapshot> {
  if (!isTauriRuntime()) {
    bumpRev();
    const target = previewState.nodes.find((n) => n.id === nodeId);
    if (target) {
      target.lte_override = lteOverride;
      target.is_lte = lteOverride === "lte";
      target.lte_source =
        lteOverride === "lte"
          ? "manual_lte"
          : lteOverride === "regular"
            ? "manual_regular"
            : "none";
      target.lte_matched_keyword = null;
      target.lte_via_node_name = null;
    }
    return structuredClone(previewState.snapshot);
  }
  return invoke<ServiceSnapshot>("mobile_set_node_lte_override", { nodeId, lteOverride });
}

export async function smartProbePing(nodeIds: string[]): Promise<SmartPingEntry[]> {
  if (!isTauriRuntime()) return [];
  return invoke<SmartPingEntry[]>("smart_probe_ping", { nodeIds });
}

export async function runSmartSelection(
  trigger: "startup" | "manual-refresh" = "startup",
): Promise<SmartRunResult> {
  if (!isTauriRuntime()) {
    return {
      snapshot: structuredClone(previewState.snapshot),
      state: {
        phase: "idle",
        phase_label: "",
        check_depth_setting: "auto",
        effective_depth: "basic",
        network_kind: "wifi",
        network_key: "preview",
        network_generation: 1,
        session_generation: 1,
        run_id: 1,
        connected: false,
        manual_mode: false,
        progress_watch_enabled: false,
        active_node_id: previewState.nodes[0]?.id ?? null,
        consecutive_active_failures: 0,
        cooling_down: false,
        backoff_active: false,
        bytes_spent_hour: 0,
        bytes_budget_hour: 4_194_304,
        budget_limited: false,
        last_decision: { kind: "idle" },
        ranked_nodes: [],
      },
    };
  }
  return invoke<SmartRunResult>("run_smart_selection", { trigger });
}

export async function getSmartState(): Promise<SmartStateView | null> {
  if (!isTauriRuntime()) return null;
  return invoke<SmartStateView>("get_smart_state");
}

export interface MobileRulesetsOtaStatus {
  serial: number | null;
  last_check_at_ms: number | null;
  last_status: string | null;
  has_trusted_keys: boolean;
  in_progress: boolean;
}

export interface MobileRulesetsOtaCheckResult extends MobileRulesetsOtaStatus {
  status: string;
  error: string | null;
}

export async function getMobileRulesetsOtaStatus(): Promise<MobileRulesetsOtaStatus | null> {
  if (!isTauriRuntime() || !/Android/i.test(navigator.userAgent)) return null;
  return invoke("mobile_get_rulesets_ota_status");
}

export async function checkMobileRulesetsOta(force?: boolean): Promise<MobileRulesetsOtaCheckResult> {
  if (!isTauriRuntime() || !/Android/i.test(navigator.userAgent)) {
    return {
      serial: null,
      last_check_at_ms: null,
      last_status: null,
      has_trusted_keys: false,
      in_progress: false,
      status: "unavailable",
      error: null,
    };
  }
  return invoke("mobile_check_rulesets_ota", { force });
}

export async function setSmartManualMode(manualMode: boolean): Promise<SmartStateView | null> {
  if (!isTauriRuntime()) return null;
  return invoke<SmartStateView>("set_smart_manual_mode", { manualMode });
}

export async function notifyManualNodeSelected(
  nodeId: string,
  revision: number,
): Promise<SmartStateView | null> {
  if (!isTauriRuntime()) return null;
  return invoke<SmartStateView>("notify_manual_node_selected", { nodeId, revision });
}

export type SwitchActiveProxyResult = {
  status: "switched" | "reload_required" | "cancelled" | "stale_session";
};

export async function switchActiveProxy(nodeId: string, label: string): Promise<SwitchActiveProxyResult | boolean> {
  if (!isTauriRuntime()) return false;
  return invoke<SwitchActiveProxyResult | boolean>("switch_active_proxy", { nodeId, label });
}

export async function getAppLogs(): Promise<MobileAppLogs> {
  if (!isTauriRuntime()) return { app_logs: [], core_logs: [] };
  return invoke<MobileAppLogs>("get_app_logs");
}

export interface MobileDeviceIdentity {
  effective_hwid: string;
  custom_hwid: string | null;
  default_hwid: string;
  device_os: string;
  ver_os: string;
  device_model: string;
}

export async function getDeviceIdentity(): Promise<MobileDeviceIdentity | null> {
  if (!isTauriRuntime()) return null;
  return invoke<MobileDeviceIdentity>("get_device_identity");
}

export async function setCustomHwid(hwid: string | null): Promise<MobileDeviceIdentity | null> {
  if (!isTauriRuntime()) return null;
  return invoke<MobileDeviceIdentity>("set_custom_hwid", { hwid });
}

export async function clearAppLogs(): Promise<boolean> {
  if (!isTauriRuntime()) return true;
  return invoke<boolean>("clear_app_logs");
}


const previewOverrides = new Map<EngineKind, Record<string, Scalar>>();

export async function inspectManual(engine: EngineKind): Promise<ManualConfig> {
  if (isTauriRuntime()) return invoke("inspect_manual", { engine });
  const sb = engine === "sing-box";
  const vpn = previewState.settings.vpn;
  const base: Record<string, unknown> = sb
    ? { log: vpn.log_level === "silent" ? { disabled: true } : { level: vpn.log_level }, inbounds: [{ type: "mixed", listen_port: vpn.mixed_port }] }
    : { "mixed-port": vpn.mixed_port, ipv6: vpn.ipv6, "log-level": vpn.log_level === "warn" ? "warning" : vpn.log_level,
        "tcp-concurrent": false, "unified-delay": true };
  const allowed: ManualConfig["allowed"] = sb
    ? { "/log/level": ["error", "warn", "info", "debug", "trace"], "/log/timestamp": [true, false] }
    : { "/log-level": ["silent", "error", "warning", "info", "debug"], "/tcp-concurrent": [true, false],
        "/unified-delay": [true, false], "/disable-keep-alive": [true, false] };
  const overrides = { ...previewOverrides.get(engine) };
  const effective = structuredClone(base);
  for (const [path, value] of Object.entries(overrides)) {
    const parent = sb ? effective.log as Record<string, unknown> : effective;
    parent[path.slice(path.lastIndexOf("/") + 1)] = value;
  }
  return { engine, revision: extractRevision(previewState.snapshot.revision), base, effective, overrides, allowed };
}

export async function patchManual(config: ManualConfig, changes: Changes): Promise<ServiceSnapshot> {
  const { engine, revision: expectedRevision } = config;
  if (isTauriRuntime()) return invoke("patch_manual", { expectedRevision, engine, changes });
  if (expectedRevision !== extractRevision(previewState.snapshot.revision)) throw Error("revision_conflict");
  const next = { ...config.overrides };
  for (const [path, value] of Object.entries(changes)) {
    if (value === null) delete next[path];
    else next[path] = value;
  }
  previewOverrides.set(engine, next);
  bumpRev();
  return structuredClone(previewState.snapshot);
}

export interface ServiceMeasurement {
  ok: boolean;
  ms: number;
}

export function compareSmartService(service: string, active: string, reserve: string) {
  return invoke<{ service: string; active: ServiceMeasurement; reserve: ServiceMeasurement }>(
    "compare_smart_service", { service, active, reserve },
  );
}

export interface XrayRoutesSummary {
  node_id?: string;
  name?: string;
  id: number;
  version: number;
  enabled: boolean;
  total: number;
  included: number;
  balancers: number;
}

type XrayRoutesRef = Pick<XrayRoutesSummary, "id" | "version">;
export type XrayRoutesEdit =
  | { action: "set_profile_rules"; node_id: string; version: number; enabled: boolean }
  | { action: "list" }
  | { action: "add"; raw: string }
  | ({ action: "refresh"; raw: string } & XrayRoutesRef)
  | ({ action: "remove" } & XrayRoutesRef)
  | ({ action: "toggle"; enabled: boolean } & XrayRoutesRef);

export async function editXrayRoutes(edit: XrayRoutesEdit): Promise<XrayRoutesSummary[]> {
  if (!isTauriRuntime() && edit.action === "list") return [];
  return invoke<XrayRoutesSummary[]>("xray_routes", { edit });
}
