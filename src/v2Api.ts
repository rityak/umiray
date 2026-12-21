import { invoke } from "@tauri-apps/api/core";

export type EngineKind = "mihomo" | "miray" | "sing-box" | "qd";

export type InterceptMode = "local-proxy" | "system-proxy" | "tun";
export type CoreLogLevel = "silent" | "error" | "warn" | "info" | "debug";
export type DnsMode = "fake-ip" | "real-ip";
export type KillSwitchMode = "single-owner" | "experimental-fallback-guard";

export interface AppMeta {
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

export interface RedactedNodeView {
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
  [key: string]: unknown;
}

export interface EngineCompatibilityItem {
  feature?: string;
  node_id?: string;
  node_name?: string;
  status?: string;
  reason?: string;
  [key: string]: unknown;
}

export interface EngineCompatibilityReport {
  target_engine?: EngineKind | string;
  current_engine?: EngineKind | string;
  compatible?: boolean;
  compatible_nodes?: number;
  degraded_nodes?: number;
  incompatible_nodes?: number;
  warnings?: string[];
  details?: EngineCompatibilityItem[];
  summary?: string;
  [key: string]: unknown;
}

export interface JournalEntry {
  id?: string | number;
  seq?: number;
  timestamp_ms?: number;
  timestamp?: string;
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
}

export interface JournalPage {
  events?: JournalEntry[];
  entries?: JournalEntry[];
  total?: number;
  total_matched?: number;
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

export interface SubscriptionRefreshResult {
  snapshot: ServiceSnapshot;
  not_modified: boolean;
  added: number;
  updated: number;
  removed: number;
  transport: "local-proxy" | "direct";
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
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export function extractRevision(value: unknown): number {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (value && typeof value === "object" && "0" in value) {
    const inner = (value as Record<string, unknown>)["0"];
    if (typeof inner === "number" && Number.isFinite(inner)) return inner;
  }
  return 1;
}

export function normalizeEngine(value: unknown): EngineKind {
  const raw = String(value ?? "mihomo").toLowerCase();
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
      message: "Предпросмотр в браузере (подключитесь через tauri dev для живого IPC)",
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

export async function importSubscription(
  params: ImportSubscriptionParams,
): Promise<ServiceSnapshot> {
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
    return structuredClone(previewState.snapshot);
  }
  return invoke<ServiceSnapshot>("import_subscription", {
    expectedRevision: params.expectedRevision,
    sourceId: params.sourceId,
    sourceName: params.sourceName,
    sourceUrl: params.sourceUrl,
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
      degraded_nodes: 0,
      incompatible_nodes: 0,
      warnings: [],
      summary: `Переключение на ${targetEngine} готово`,
    };
  }
  return invoke<EngineCompatibilityReport>("analyze_engine_switch", { targetEngine });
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

export async function queryDiagnostics(limit = 100): Promise<JournalPage> {
  if (!isTauriRuntime()) {
    return { events: structuredClone(previewState.logs), entries: structuredClone(previewState.logs), total: previewState.logs.length };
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
        { id: "route-default", name: "Всё через VPN (кроме LAN)", description: "" },
        { id: "preset-smart-ru", name: "Умный режим (РФ и LAN напрямую)", description: "" },
        { id: "preset-direct-only", name: "Прямой выход (только выбранные)", description: "" },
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
        name: "Основная подписка",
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
      results: previewState.nodes.map((n) => ({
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
