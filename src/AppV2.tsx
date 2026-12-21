import {
  Activity,
  AlertTriangle,
  ArrowRightLeft,
  Check,
  CheckCircle2,
  Cpu,
  Eye,
  EyeOff,
  Globe,
  Info,
  Loader2,
  Lock,
  Minus,
  Network,
  Plus,
  Power,
  RefreshCw,
  Route,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  SlidersHorizontal,
  Square,
  Terminal,
  X,
} from "lucide-react";
import { type CSSProperties, type ReactNode, useCallback, useEffect, useMemo, useState } from "react";
import { FlagSvg } from "./shell/Flag";
import * as splash from "./splash";
import {
  type AdvancedEngineSettings,
  type AppMeta,
  analyzeEngineSwitch,
  appMeta,
  type BuiltinPresetInfo,
  connectVpn,
  deleteSource,
  disconnectVpn,
  type EngineCompatibilityReport,
  type EngineInstallView,
  type EngineKind,
  exportEncryptedBackup,
  extractRevision,
  fetchSubscriptionUrl,
  getSettings,
  importEncryptedBackup,
  importLegacyV1,
  importSubscription,
  initialSnapshot,
  inspectLegacyV1,
  installEngine,
  isSnapshotConnected,
  isTauriRuntime,
  type JournalEntry,
  type LegacyInspection,
  listEngines,
  listNodes,
  listRoutePresets,
  listSources,
  normalizeEngine,
  pingNodes,
  previewConfig,
  type ProtectionPolicy,
  type QdSettings,
  queryDiagnostics,
  type RedactedNodeView,
  type RedactedSourceView,
  refreshAllSubscriptions,
  refreshSubscription,
  type RuleAction,
  selectRoutePreset,
  selectTarget,
  type ServiceSnapshot,
  setMcpEnabled,
  switchEngine,
  updateAdvancedSettings,
  updateProtection,
  updateQdSettings,
  updateVpnSettings,
  type VpnSettings,
  windowClose,
  windowMinimize,
  windowToggleMaximize,
} from "./v2Api";

type MainTab = "network" | "routes" | "monitor" | "settings";
type SettingsSubTab = "general" | "protection" | "qd" | "advanced";
type LogFilter = "ALL" | "INFO" | "WARN" | "ERROR";

const ENGINES: { id: EngineKind; label: string }[] = [
  { id: "mihomo", label: "mihomo" },
  { id: "miray", label: "miray" },
  { id: "sing-box", label: "sing-box" },
];

const DEFAULT_PROTECTION: ProtectionPolicy = {
  kill_switch_enabled: false,
  mode: "single-owner",
  allow_lan: true,
  allow_service_network: true,
  allow_bootstrap_dns: true,
};

const DEFAULT_VPN: VpnSettings = {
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
};

const DEFAULT_QD: QdSettings = {
  mtu: 1500,
  dns_enabled: true,
  capture_readers: 1,
  state_db_path: null,
  manage_external_service: true,
};

const DEFAULT_ADVANCED: AdvancedEngineSettings = {
  dns_mode: "fake-ip",
  mihomo: {},
  singbox: {},
};

function inferCountryCode(node: RedactedNodeView): string | null {
  if (node.country && /^[A-Za-z]{2}$/.test(node.country)) return node.country.toUpperCase();
  const text = `${node.name ?? ""} ${node.display_name ?? ""}`.toLowerCase();
  const pairs: [string, string][] = [
    ["germany", "DE"], ["frankfurt", "DE"], ["finland", "FI"], ["helsinki", "FI"],
    ["poland", "PL"], ["estonia", "EE"], ["sweden", "SE"], ["netherlands", "NL"],
    ["amsterdam", "NL"], ["serbia", "RS"], ["turkey", "TR"], ["norway", "NO"],
    ["denmark", "DK"], ["russia", "RU"], ["msk", "RU"], ["lte", "RU"],
    ["france", "FR"], ["japan", "JP"], ["singapore", "SG"], ["united states", "US"],
    ["usa", "US"], ["london", "GB"], ["uk", "GB"], ["latvia", "LV"], ["lithuania", "LT"],
  ];
  for (const [needle, code] of pairs) {
    if (text.includes(needle)) return code;
  }
  return null;
}

function formatError(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}

function maskText(text: string, hidden: boolean): string {
  if (!hidden) return text;
  if (text.length <= 4) return "••••";
  return `${text.slice(0, 2)}••••${text.slice(-2)}`;
}

function latencyTone(ms: number | null | undefined): string {
  if (typeof ms !== "number") return "var(--rk-fg-muted)";
  if (ms < 60) return "var(--rk-success)";
  if (ms < 140) return "var(--rk-warning)";
  return "var(--rk-danger)";
}

function logLevel(entry: JournalEntry): "INFO" | "WARN" | "ERROR" {
  const raw = String(entry.level ?? entry.severity ?? "INFO").toUpperCase();
  if (raw.includes("ERR") || raw.includes("CRIT") || raw.includes("FATAL")) return "ERROR";
  if (raw.includes("WARN")) return "WARN";
  return "INFO";
}

function logLevelColor(level: "INFO" | "WARN" | "ERROR"): string {
  if (level === "ERROR") return "var(--rk-danger)";
  if (level === "WARN") return "var(--rk-warning)";
  return "var(--rk-info)";
}

const cardStyle: CSSProperties = {
  borderRadius: "var(--rk-radius-lg)",
  border: "1px solid var(--rk-hairline-subtle)",
  background: "color-mix(in oklch, var(--rk-bg-surface) 82%, transparent)",
};

const recessedStyle: CSSProperties = {
  borderRadius: "var(--rk-radius-md)",
  border: "1px solid var(--rk-hairline-subtle)",
  background: "var(--rk-bg-recessed)",
};

const inputStyle: CSSProperties = {
  height: 32,
  paddingInline: 10,
  borderRadius: "var(--rk-radius-md)",
  border: "1px solid var(--rk-hairline)",
  background: "var(--rk-bg-recessed)",
  color: "var(--rk-fg-primary)",
  fontSize: "var(--rk-text-xs)",
  outline: "none",
  width: "100%",
};

const btnBase: CSSProperties = {
  display: "inline-flex",
  alignItems: "center",
  justifyContent: "center",
  gap: 6,
  height: 30,
  paddingInline: 10,
  borderRadius: "var(--rk-radius-md)",
  border: "1px solid var(--rk-hairline)",
  background: "var(--rk-bg-surface)",
  color: "var(--rk-fg-primary)",
  fontSize: "var(--rk-text-xs)",
  fontWeight: 500,
  cursor: "pointer",
  transition: "border-color var(--rk-dur-fast) var(--rk-ease-out), background var(--rk-dur-fast) var(--rk-ease-out)",
  whiteSpace: "nowrap",
};

const btnPrimary: CSSProperties = {
  ...btnBase,
  borderColor: "color-mix(in oklch, var(--rk-primary) 70%, transparent)",
  background: "var(--rk-primary)",
  color: "#fff",
};

const iconBtn: CSSProperties = {
  display: "inline-flex",
  alignItems: "center",
  justifyContent: "center",
  width: 28,
  height: 28,
  borderRadius: "var(--rk-radius-sm)",
  border: "1px solid transparent",
  background: "transparent",
  color: "var(--rk-fg-secondary)",
  cursor: "pointer",
};

function ToggleRow({
  label,
  description,
  checked,
  onChange,
  disabled,
}: {
  label: string;
  description?: string;
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
}) {
  return (
    <label
      style={{
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        gap: 12,
        padding: "9px 12px",
        borderRadius: "var(--rk-radius-md)",
        border: "1px solid var(--rk-hairline-subtle)",
        background: "color-mix(in oklch, var(--rk-bg-recessed) 60%, transparent)",
        cursor: disabled ? "not-allowed" : "pointer",
        opacity: disabled ? 0.6 : 1,
      }}
    >
      <div style={{ minWidth: 0 }}>
        <div style={{ fontSize: "var(--rk-text-xs)", fontWeight: 500, color: "var(--rk-fg-primary)" }}>
          {label}
        </div>
        {description ? (
          <div style={{ fontSize: "11px", color: "var(--rk-fg-muted)", marginTop: 2 }}>
            {description}
          </div>
        ) : null}
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        disabled={disabled}
        onClick={(e) => {
          e.preventDefault();
          onChange(!checked);
        }}
        style={{
          position: "relative",
          width: 34,
          height: 18,
          borderRadius: 9999,
          border: `1px solid ${checked ? "var(--rk-primary)" : "var(--rk-hairline-strong)"}`,
          background: checked ? "var(--rk-primary)" : "var(--rk-bg-surface)",
          cursor: disabled ? "not-allowed" : "pointer",
          flexShrink: 0,
          padding: 0,
          transition: "background var(--rk-dur-fast) var(--rk-ease-out)",
        }}
      >
        <span
          style={{
            position: "absolute",
            top: 2,
            left: checked ? 17 : 2,
            width: 12,
            height: 12,
            borderRadius: "50%",
            background: checked ? "#fff" : "var(--rk-fg-secondary)",
            transition: "left var(--rk-dur-fast) var(--rk-ease-out)",
          }}
        />
      </button>
    </label>
  );
}

function Modal({
  title,
  icon,
  onClose,
  children,
}: {
  title: string;
  icon?: ReactNode;
  onClose: () => void;
  children: ReactNode;
}) {
  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={title}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      style={{
        position: "fixed",
        inset: 0,
        zIndex: 80,
        display: "grid",
        placeItems: "center",
        padding: 16,
        background: "rgba(0, 0, 0, 0.58)",
        backdropFilter: "blur(6px)",
      }}
    >
      <div
        style={{
          width: "min(480px, 100%)",
          maxHeight: "88vh",
          display: "flex",
          flexDirection: "column",
          borderRadius: "var(--rk-radius-lg)",
          border: "1px solid var(--rk-hairline-strong)",
          background: "var(--rk-bg-surface)",
          boxShadow: "0 20px 60px rgba(0, 0, 0, 0.45)",
          overflow: "hidden",
        }}
      >
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 8,
            padding: "10px 14px",
            borderBottom: "1px solid var(--rk-hairline-subtle)",
          }}
        >
          <div style={{ display: "inline-flex", alignItems: "center", gap: 8, fontSize: "var(--rk-text-sm)", fontWeight: 600 }}>
            {icon}
            <span>{title}</span>
          </div>
          <button type="button" onClick={onClose} style={iconBtn} aria-label="Закрыть">
            <X size={15} />
          </button>
        </div>
        <div className="um-scroll" style={{ padding: 14, overflow: "auto", display: "flex", flexDirection: "column", gap: 10 }}>
          {children}
        </div>
      </div>
    </div>
  );
}

export default function AppV2() {
  const [tab, setTab] = useState<MainTab>("network");
  const [settingsTab, setSettingsTab] = useState<SettingsSubTab>("general");

  const [meta, setMeta] = useState<AppMeta | null>(null);
  const [snapshot, setSnapshot] = useState<ServiceSnapshot | null>(null);
  const [nodes, setNodes] = useState<RedactedNodeView[]>([]);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [privacyHidden, setPrivacyHidden] = useState(true);

  const [previewEngine, setPreviewEngine] = useState<EngineKind>("mihomo");
  const [configText, setConfigText] = useState("");
  const [routesCompat, setRoutesCompat] = useState<EngineCompatibilityReport | null>(null);
  const [routesLoading, setRoutesLoading] = useState(false);

  const [logs, setLogs] = useState<JournalEntry[]>([]);
  const [logFilter, setLogFilter] = useState<LogFilter>("ALL");
  const [logLimit, setLogLimit] = useState(100);
  const [logsLoading, setLogsLoading] = useState(false);

  const [vpnDraft, setVpnDraft] = useState<VpnSettings>(DEFAULT_VPN);
  const [protectionDraft, setProtectionDraft] = useState<ProtectionPolicy>(DEFAULT_PROTECTION);
  const [qdDraft, setQdDraft] = useState<QdSettings>(DEFAULT_QD);
  const [advancedDraft, setAdvancedDraft] = useState<AdvancedEngineSettings>(DEFAULT_ADVANCED);

  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ tone: "info" | "success" | "danger"; text: string } | null>(null);

  // Import modal
  const [importOpen, setImportOpen] = useState(false);
  const [importName, setImportName] = useState("");
  const [importUrl, setImportUrl] = useState("");
  const [importPayload, setImportPayload] = useState("");

  // Engine switch analysis modal
  const [switchModal, setSwitchModal] = useState<{
    target: EngineKind;
    report: EngineCompatibilityReport | null;
    loading: boolean;
  } | null>(null);
  const [enginesStatus, setEnginesStatus] = useState<EngineInstallView[]>([]);
  const [legacyInfo, setLegacyInfo] = useState<LegacyInspection | null>(null);
  const [presets, setPresets] = useState<BuiltinPresetInfo[]>([]);
  const [activePresetId, setActivePresetId] = useState<string>("route-default");
  const [networkSubTab, setNetworkSubTab] = useState<"nodes" | "sources">("nodes");
  const [sources, setSources] = useState<RedactedSourceView[]>([]);
  const [backupPassword, setBackupPassword] = useState("");

  const showNotice = useCallback((tone: "info" | "success" | "danger", text: string) => {
    setNotice({ tone, text });
  }, []);

  useEffect(() => {
    if (!notice) return;
    const timer = window.setTimeout(() => setNotice(null), 4200);
    return () => window.clearTimeout(timer);
  }, [notice]);

  const applySnapshot = useCallback((next: ServiceSnapshot) => {
    setSnapshot(next);
    if (next.protection) {
      setProtectionDraft({ ...DEFAULT_PROTECTION, ...next.protection });
    }
    if (next.active_target && next.active_target.kind === "node") {
      setSelectedNodeId(next.active_target.node_id);
    } else if (next.active_node_id) {
      setSelectedNodeId(next.active_node_id);
    }
    setPreviewEngine(normalizeEngine(next.active_engine));
  }, []);

  const refreshNodes = useCallback(async () => {
    const [list, srcs] = await Promise.all([
      listNodes(),
      listSources().catch(() => [] as RedactedSourceView[]),
    ]);
    setNodes(list);
    setSources(srcs);
    setSelectedNodeId((prev) => prev ?? list[0]?.id ?? null);
  }, []);

  const refreshSettings = useCallback(async () => {
    const bundle = await getSettings();
    if (bundle.vpn) setVpnDraft({ ...DEFAULT_VPN, ...bundle.vpn });
    if (bundle.qd) setQdDraft({ ...DEFAULT_QD, ...bundle.qd });
    if (bundle.advanced) setAdvancedDraft({ ...DEFAULT_ADVANCED, ...bundle.advanced });
    if (bundle.protection) setProtectionDraft({ ...DEFAULT_PROTECTION, ...bundle.protection });
  }, []);

  const refreshRoutes = useCallback(
    async (engineOverride?: EngineKind) => {
      const target = engineOverride ?? previewEngine;
      setRoutesLoading(true);
      try {
        const [cfg, report] = await Promise.all([
          previewConfig(target),
          analyzeEngineSwitch(target).catch(() => null),
        ]);
        setConfigText(cfg);
        setRoutesCompat(report);
      } catch (err) {
        showNotice("danger", `Ошибка предпросмотра: ${formatError(err)}`);
      } finally {
        setRoutesLoading(false);
      }
    },
    [previewEngine, showNotice],
  );

  const refreshLogs = useCallback(
    async (limitOverride?: number) => {
      setLogsLoading(true);
      try {
        const page = await queryDiagnostics(limitOverride ?? logLimit);
        setLogs(Array.isArray(page.entries) ? page.entries : []);
      } catch (err) {
        showNotice("danger", `Ошибка журнала: ${formatError(err)}`);
      } finally {
        setLogsLoading(false);
      }
    },
    [logLimit, showNotice],
  );

  // Initial load + splash.done()
  useEffect(() => {
    let active = true;
    splash.step("подключение к umiray-service");
    Promise.all([
      appMeta().catch(() => null),
      initialSnapshot().catch(() => null),
      listNodes().catch(() => [] as RedactedNodeView[]),
      getSettings().catch(() => null),
      listEngines().catch(() => [] as EngineInstallView[]),
      inspectLegacyV1().catch(() => null),
      listRoutePresets().catch(() => null),
      listSources().catch(() => [] as RedactedSourceView[]),
    ])
      .then(([m, s, n, cfg, engs, leg, presetRes, srcs]) => {
        if (!active) return;
        if (m) setMeta(m);
        if (s) applySnapshot(s);
        setNodes(n);
        setSources(srcs);
        setEnginesStatus(engs);
        setLegacyInfo(leg);
        if (presetRes) {
          setPresets(presetRes.presets);
          setActivePresetId(presetRes.active_preset_id);
        }
        if (n.length > 0 && !s?.active_node_id && s?.active_target?.kind !== "node") {
          setSelectedNodeId(n[0].id);
        }
        if (cfg) {
          if (cfg.vpn) setVpnDraft({ ...DEFAULT_VPN, ...cfg.vpn });
          if (cfg.qd) setQdDraft({ ...DEFAULT_QD, ...cfg.qd });
          if (cfg.advanced) setAdvancedDraft({ ...DEFAULT_ADVANCED, ...cfg.advanced });
          if (cfg.protection) setProtectionDraft({ ...DEFAULT_PROTECTION, ...cfg.protection });
        }
      })
      .finally(() => {
        if (active) splash.done();
      });
    return () => {
      active = false;
    };
  }, [applySnapshot]);

  // Lazy load tab data when switching
  useEffect(() => {
    if (tab === "routes") {
      void refreshRoutes(previewEngine);
    } else if (tab === "monitor") {
      void refreshLogs(logLimit);
    }
  }, [tab, previewEngine, logLimit, refreshRoutes, refreshLogs]);

  const revision = extractRevision(snapshot?.revision);
  const connected = isSnapshotConnected(snapshot);
  const activeEngine = normalizeEngine(snapshot?.active_engine);
  const killSwitchOn =
    snapshot?.protection?.kill_switch_enabled ?? protectionDraft.kill_switch_enabled;
  const mcpOn = Boolean(snapshot?.mcp_enabled);

  const filteredNodes = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = !q
      ? [...nodes]
      : nodes.filter((n) =>
          [n.name, n.protocol, n.country, n.region, n.source_name, n.id]
            .filter(Boolean)
            .some((field) => String(field).toLowerCase().includes(q)),
        );
    // По решению владельца (T-012): несовместимые с текущим ядром узлы опускаются в самый низ списка.
    list.sort((a, b) => {
      const aOk = a.supported !== false && a.compatible !== false ? 0 : 1;
      const bOk = b.supported !== false && b.compatible !== false ? 0 : 1;
      return aOk - bOk;
    });
    return list;
  }, [nodes, search]);

  const filteredLogs = useMemo(() => {
    if (logFilter === "ALL") return logs;
    return logs.filter((entry) => logLevel(entry) === logFilter);
  }, [logs, logFilter]);

  const activeNode = useMemo(
    () => nodes.find((n) => n.id === selectedNodeId) ?? null,
    [nodes, selectedNodeId],
  );

  const handleSelectTarget = async (target: RuleAction | null) => {
    setBusyAction("target");
    try {
      const next = await selectTarget(revision, target);
      applySnapshot(next);
      if (target?.kind === "node") {
        setSelectedNodeId(target.node_id);
      } else {
        setSelectedNodeId(null);
      }
      const label =
        target === null
          ? "AUTO"
          : target.kind === "direct"
            ? "DIRECT"
            : target.kind === "node"
              ? nodes.find((n) => n.id === target.node_id)?.name ?? target.node_id
              : target.kind;
      showNotice("info", `Выход: ${label}`);
    } catch (err) {
      showNotice("danger", `Ошибка выбора выхода: ${formatError(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const handleImportLegacy = async () => {
    setBusyAction("legacy-import");
    try {
      const { snapshot: next, report } = await importLegacyV1(revision, null);
      applySnapshot(next);
      await refreshNodes();
      showNotice(
        "success",
        `Перенесено из 1.x: источников +${report.sources_imported}, узлов +${report.nodes_added}, правил +${report.rules_added}`,
      );
    } catch (err) {
      showNotice("danger", `Ошибка переноса 1.x: ${formatError(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const handleTogglePower = async () => {
    setBusyAction("power");
    try {
      const next = connected
        ? await disconnectVpn()
        : await connectVpn(vpnDraft.intercept_mode === "tun", false);
      applySnapshot(next);
      showNotice(
        "success",
        isSnapshotConnected(next) ? "Туннель подключён" : "Туннель отключён",
      );
    } catch (err) {
      showNotice("danger", `Ошибка переключения: ${formatError(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const handleToggleKillSwitch = async () => {
    const nextPolicy: ProtectionPolicy = {
      ...protectionDraft,
      kill_switch_enabled: !killSwitchOn,
    };
    setBusyAction("kill_switch");
    try {
      const next = await updateProtection(revision, nextPolicy);
      applySnapshot(next);
      setProtectionDraft(nextPolicy);
      showNotice(
        "info",
        nextPolicy.kill_switch_enabled ? "Kill Switch включён" : "Kill Switch выключен",
      );
    } catch (err) {
      showNotice("danger", `Не удалось изменить Kill Switch: ${formatError(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const handleToggleMcp = async () => {
    setBusyAction("mcp");
    try {
      const next = await setMcpEnabled(revision, !mcpOn);
      applySnapshot(next);
      showNotice("info", next.mcp_enabled ? "MCP активирован" : "MCP отключён");
    } catch (err) {
      showNotice("danger", `Ошибка MCP: ${formatError(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const handleOpenEngineSwitch = async (target: EngineKind) => {
    if (target === activeEngine) return;
    setSwitchModal({ target, report: null, loading: true });
    try {
      const report = await analyzeEngineSwitch(target);
      setSwitchModal({ target, report, loading: false });
    } catch (err) {
      setSwitchModal({
        target,
        report: {
          target_engine: target,
          current_engine: activeEngine,
          compatible: false,
          warnings: [formatError(err)],
        },
        loading: false,
      });
    }
  };

  const handleConfirmEngineSwitch = async () => {
    if (!switchModal) return;
    const target = switchModal.target;
    setBusyAction("engine");
    try {
      const next = await switchEngine(revision, target);
      applySnapshot(next);
      setSwitchModal(null);
      showNotice("success", `Движок переключён на ${target}`);
      if (tab === "routes") void refreshRoutes(target);
    } catch (err) {
      showNotice("danger", `Ошибка переключения движка: ${formatError(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const handlePingNodes = async () => {
    setBusyAction("ping");
    try {
      const res = await pingNodes(null, 1500);
      const map = new Map(res.results.map((r) => [r.node_id, r.latency_ms]));
      setNodes((prev) =>
        prev.map((n) => (map.has(n.id) ? { ...n, latency_ms: map.get(n.id) ?? null } : n)),
      );
      const okCount = res.results.filter((r) => r.latency_ms !== null).length;
      showNotice(
        "info",
        `Пинг завершён: ответили ${okCount}/${res.results.length}${res.throttled > 0 ? ` (ограничено: ${res.throttled})` : ""}`,
      );
    } catch (err) {
      showNotice("danger", `Ошибка пинга: ${formatError(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const handleRefreshSource = async (sourceId: string) => {
    setBusyAction(`refresh-${sourceId}`);
    try {
      const res = await refreshSubscription(revision, sourceId);
      applySnapshot(res.snapshot);
      await refreshNodes();
      showNotice(
        "success",
        res.not_modified
          ? `Подписка актуальна (304, ${res.transport})`
          : `Обновлено (${res.transport}): +${res.added} / ~${res.updated} / -${res.removed}`,
      );
    } catch (err) {
      showNotice("danger", `Ошибка обновления: ${formatError(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const handleRefreshAllSources = async () => {
    setBusyAction("refresh-all");
    try {
      const res = await refreshAllSubscriptions(revision);
      applySnapshot(res.snapshot);
      await refreshNodes();
      if (res.failed.length > 0) {
        showNotice("danger", `Обновлено: ${res.refreshed}, 304: ${res.not_modified}, ошибок: ${res.failed.length}`);
      } else {
        showNotice("success", `Подписки проверены: обновлено ${res.refreshed}, актуальных ${res.not_modified}`);
      }
    } catch (err) {
      showNotice("danger", `Ошибка обновления подписок: ${formatError(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const handleInstallEngine = async (engine: EngineKind) => {
    setBusyAction(`install-${engine}`);
    try {
      const installed = await installEngine(engine);
      setEnginesStatus((prev) =>
        prev.map((e) => (e.engine === engine ? installed : e)),
      );
      showNotice("success", `Ядро ${engine} ${installed.version} установлено (SHA-256 OK)`);
    } catch (err) {
      showNotice("danger", `Ошибка установки ${engine}: ${formatError(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const handleExportBackup = async () => {
    if (backupPassword.length < 4) {
      showNotice("danger", "Введите пароль для .umiray-backup (минимум 4 символа)");
      return;
    }
    setBusyAction("backup-export");
    try {
      const json = await exportEncryptedBackup(backupPassword);
      const blob = new Blob([json], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `umiray-profile-${new Date().toISOString().slice(0, 10)}.umiray-backup`;
      a.click();
      URL.revokeObjectURL(url);
      showNotice("success", "Зашифрованный .umiray-backup сохранён (Argon2id + XChaCha20Poly1305)");
    } catch (err) {
      showNotice("danger", `Ошибка экспорта бэкапа: ${formatError(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const handleImportBackupFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    if (backupPassword.length < 4) {
      showNotice("danger", "Сначала введите пароль от файла .umiray-backup");
      return;
    }
    setBusyAction("backup-import");
    try {
      const text = await file.text();
      const next = await importEncryptedBackup(revision, backupPassword, text);
      applySnapshot(next);
      await refreshNodes();
      await refreshSettings();
      showNotice("success", "Профиль восстановлен из .umiray-backup");
    } catch (err) {
      showNotice("danger", `Ошибка импорта бэкапа: ${formatError(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const handleDeleteSource = async (sourceId: string) => {
    setBusyAction(`del-${sourceId}`);
    try {
      const next = await deleteSource(revision, sourceId);
      applySnapshot(next);
      await refreshNodes();
      showNotice("info", "Источник удалён");
    } catch (err) {
      showNotice("danger", `Ошибка удаления: ${formatError(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const handleSelectPreset = async (presetId: string) => {
    setBusyAction("preset");
    try {
      const next = await selectRoutePreset(revision, presetId);
      applySnapshot(next);
      setActivePresetId(presetId);
      await refreshRoutes();
      showNotice("success", "Пресет маршрутизации применён");
    } catch (err) {
      showNotice("danger", `Ошибка пресета: ${formatError(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const handleImportSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedUrl = importUrl.trim();
    const trimmedPayload = importPayload.trim();
    if (!trimmedPayload && !trimmedUrl) {
      showNotice("danger", "Укажите HTTPS URL подписки или вставьте ссылки вручную");
      return;
    }
    const name = importName.trim() || "Подписка";
    const sourceId = `src-${Date.now().toString(36)}`;
    setBusyAction("import");
    try {
      if (!trimmedPayload && trimmedUrl) {
        const res = await fetchSubscriptionUrl(revision, sourceId, name, trimmedUrl);
        applySnapshot(res.snapshot);
        await refreshNodes();
        setImportOpen(false);
        setImportName("");
        setImportUrl("");
        setImportPayload("");
        showNotice(
          "success",
          `Подписка «${name}» загружена (${res.transport}): +${res.added} узлов`,
        );
      } else {
        const next = await importSubscription({
          expectedRevision: revision,
          sourceId,
          sourceName: name,
          sourceUrl: trimmedUrl || null,
          rawPayload: trimmedPayload,
        });
        applySnapshot(next);
        await refreshNodes();
        setImportOpen(false);
        setImportName("");
        setImportUrl("");
        setImportPayload("");
        showNotice("success", `Подписка «${name}» импортирована`);
      }
    } catch (err) {
      showNotice("danger", `Ошибка импорта: ${formatError(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const handleSaveSettings = async (section: SettingsSubTab) => {
    setBusyAction(`save-${section}`);
    try {
      let next: ServiceSnapshot;
      if (section === "general") {
        next = await updateVpnSettings(revision, vpnDraft);
      } else if (section === "protection") {
        next = await updateProtection(revision, protectionDraft);
      } else if (section === "qd") {
        next = await updateQdSettings(revision, qdDraft);
      } else {
        next = await updateAdvancedSettings(revision, advancedDraft);
      }
      applySnapshot(next);
      await refreshSettings().catch(() => undefined);
      showNotice("success", "Настройки сохранены");
    } catch (err) {
      showNotice("danger", `Ошибка сохранения: ${formatError(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const isPreviewMode = !isTauriRuntime();

  return (
    <div
      style={{
        display: "flex",
        flexDirection: "column",
        height: "100%",
        width: "100%",
        background: "var(--rk-bg-canvas, var(--rk-bg-recessed))",
        color: "var(--rk-fg-primary)",
        overflow: "hidden",
      }}
    >
      {/* Frameless Topbar */}
      <header
        className="rk-top-bar"
        data-tauri-drag-region
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          height: 40,
          paddingInline: 12,
          borderBottom: "1px solid var(--rk-hairline-subtle)",
          background: "color-mix(in oklch, var(--rk-bg-surface) 90%, transparent)",
          flexShrink: 0,
          gap: 8,
        }}
      >
        <div style={{ display: "inline-flex", alignItems: "center", gap: 8 }} data-tauri-drag-region>
          <span
            style={{
              width: 8,
              height: 8,
              borderRadius: "50%",
              background: connected
                ? "var(--rk-success)"
                : meta?.service_connected === false
                  ? "var(--rk-danger)"
                  : "var(--rk-fg-muted)",
              boxShadow: connected ? "0 0 8px var(--rk-success)" : "none",
            }}
          />
          <span style={{ fontWeight: 700, fontSize: 13, letterSpacing: "0.02em" }}>umiray</span>
          {(meta?.is_dev ?? true) ? (
            <span
              style={{
                fontSize: 10,
                fontWeight: 700,
                letterSpacing: "0.06em",
                padding: "1px 5px",
                borderRadius: "var(--rk-radius-sm)",
                border: "1px solid color-mix(in oklch, var(--rk-warning) 55%, transparent)",
                background: "color-mix(in oklch, var(--rk-warning) 14%, transparent)",
                color: "var(--rk-warning)",
              }}
            >
              DEV
            </span>
          ) : null}
          {isPreviewMode ? (
            <span style={{ fontSize: 10, color: "var(--rk-fg-muted)" }}>preview</span>
          ) : null}
        </div>

        <div style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
          <button
            type="button"
            onClick={() => void handleToggleKillSwitch()}
            disabled={busyAction === "kill_switch"}
            title={killSwitchOn ? "Kill Switch активен" : "Kill Switch выключен"}
            aria-label="Kill Switch"
            style={{
              ...btnBase,
              height: 26,
              paddingInline: 8,
              borderColor: killSwitchOn
                ? "color-mix(in oklch, var(--rk-success) 48%, transparent)"
                : "var(--rk-hairline)",
              color: killSwitchOn ? "var(--rk-success)" : "var(--rk-fg-muted)",
              background: killSwitchOn
                ? "color-mix(in oklch, var(--rk-success) 10%, transparent)"
                : "transparent",
            }}
          >
            {killSwitchOn ? <ShieldCheck size={14} /> : <ShieldOff size={14} />}
            <span style={{ fontSize: 11 }}>KS</span>
          </button>

          <button
            type="button"
            onClick={() => setImportOpen(true)}
            title="Импорт подписки"
            aria-label="Импорт подписки"
            style={{ ...iconBtn, border: "1px solid var(--rk-hairline-subtle)" }}
          >
            <Plus size={14} />
          </button>

          <span style={{ width: 1, height: 16, background: "var(--rk-hairline-subtle)", marginInline: 4 }} />

          <button
            type="button"
            onClick={() => void windowMinimize()}
            title="Свернуть"
            aria-label="Свернуть"
            style={iconBtn}
          >
            <Minus size={14} />
          </button>
          <button
            type="button"
            onClick={() => void windowToggleMaximize()}
            title="Развернуть"
            aria-label="Развернуть"
            style={iconBtn}
          >
            <Square size={12} />
          </button>
          <button
            type="button"
            onClick={() => void windowClose()}
            title="Закрыть"
            aria-label="Закрыть"
            style={iconBtn}
          >
            <X size={14} />
          </button>
        </div>
      </header>

      {/* Hero Bar */}
      <section
        className="rk-hero-band"
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          flexWrap: "wrap",
          gap: 12,
          padding: "12px 16px",
          borderBottom: "1px solid var(--rk-hairline-subtle)",
          background: connected
            ? "linear-gradient(120deg, color-mix(in oklch, var(--rk-success) 10%, transparent), var(--rk-bg-surface) 60%)"
            : "var(--rk-bg-surface)",
          flexShrink: 0,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 14, minWidth: 0 }}>
          <button
            type="button"
            onClick={() => void handleTogglePower()}
            disabled={busyAction === "power"}
            aria-label={connected ? "Отключиться" : "Подключиться"}
            style={{
              width: 52,
              height: 52,
              borderRadius: "50%",
              border: `2px solid ${connected ? "var(--rk-success)" : "var(--rk-hairline-strong)"}`,
              background: connected
                ? "color-mix(in oklch, var(--rk-success) 18%, var(--rk-bg-recessed))"
                : "var(--rk-bg-recessed)",
              color: connected ? "var(--rk-success)" : "var(--rk-fg-secondary)",
              display: "grid",
              placeItems: "center",
              cursor: busyAction === "power" ? "wait" : "pointer",
              boxShadow: connected
                ? "0 0 0 4px color-mix(in oklch, var(--rk-success) 16%, transparent)"
                : "none",
              flexShrink: 0,
              transition: "all var(--rk-dur-fast) var(--rk-ease-out)",
            }}
          >
            {busyAction === "power" ? (
              <Loader2 size={22} className="animate-spin" />
            ) : (
              <Power size={22} />
            )}
          </button>

          <div style={{ minWidth: 0 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <span style={{ fontSize: 15, fontWeight: 600, color: "var(--rk-fg-primary)" }}>
                {busyAction === "power"
                  ? connected
                    ? "Отключение..."
                    : "Подключение..."
                  : connected
                    ? "Защита активна"
                    : "Отключено"}
              </span>
              <span className="um-num" style={{ fontSize: 11, color: "var(--rk-fg-muted)" }}>
                rev {revision}
              </span>
            </div>
            <div
              style={{
                fontSize: "var(--rk-text-xs)",
                color: "var(--rk-fg-secondary)",
                marginTop: 2,
                whiteSpace: "nowrap",
                overflow: "hidden",
                textOverflow: "ellipsis",
                maxWidth: 280,
              }}
            >
              {activeNode
                ? `${activeNode.name} · ${activeNode.protocol}`
                : `Узлов: ${nodes.length}`}
            </div>
          </div>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          {/* Engine Switcher */}
          <div
            role="group"
            aria-label="Выбор движка"
            style={{
              display: "inline-flex",
              alignItems: "center",
              padding: 2,
              borderRadius: "var(--rk-radius-md)",
              border: "1px solid var(--rk-hairline)",
              background: "var(--rk-bg-recessed)",
              gap: 2,
            }}
          >
            {ENGINES.map((eng) => {
              const active = activeEngine === eng.id;
              return (
                <button
                  key={eng.id}
                  type="button"
                  onClick={() => void handleOpenEngineSwitch(eng.id)}
                  style={{
                    height: 24,
                    paddingInline: 9,
                    borderRadius: "calc(var(--rk-radius-md) - 2px)",
                    border: "none",
                    background: active ? "var(--rk-bg-surface-raised, var(--rk-bg-surface))" : "transparent",
                    color: active ? "var(--rk-primary)" : "var(--rk-fg-secondary)",
                    fontSize: 11,
                    fontWeight: active ? 600 : 500,
                    cursor: active ? "default" : "pointer",
                  }}
                >
                  {eng.label}
                </button>
              );
            })}
          </div>

          {/* MCP Badge */}
          <button
            type="button"
            onClick={() => void handleToggleMcp()}
            disabled={busyAction === "mcp"}
            title="Переключить локальный MCP"
            style={{
              ...btnBase,
              height: 28,
              paddingInline: 9,
              borderColor: mcpOn
                ? "color-mix(in oklch, var(--rk-primary) 55%, transparent)"
                : "var(--rk-hairline)",
              background: mcpOn
                ? "color-mix(in oklch, var(--rk-primary) 14%, transparent)"
                : "transparent",
              color: mcpOn ? "var(--rk-primary)" : "var(--rk-fg-muted)",
            }}
          >
            <Cpu size={13} />
            <span style={{ fontSize: 11, fontWeight: 600 }}>MCP</span>
            <span
              style={{
                width: 6,
                height: 6,
                borderRadius: "50%",
                background: mcpOn ? "var(--rk-primary)" : "var(--rk-fg-muted)",
              }}
            />
          </button>
        </div>
      </section>

      {/* Inline status notice */}
      {notice ? (
        <div
          role="status"
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 8,
            margin: "8px 14px 0",
            padding: "7px 10px",
            borderRadius: "var(--rk-radius-md)",
            border: `1px solid color-mix(in oklch, ${
              notice.tone === "danger"
                ? "var(--rk-danger)"
                : notice.tone === "success"
                  ? "var(--rk-success)"
                  : "var(--rk-info)"
            } 35%, transparent)`,
            background: `color-mix(in oklch, ${
              notice.tone === "danger"
                ? "var(--rk-danger)"
                : notice.tone === "success"
                  ? "var(--rk-success)"
                  : "var(--rk-info)"
            } 10%, var(--rk-bg-surface))`,
            fontSize: "var(--rk-text-xs)",
            flexShrink: 0,
          }}
        >
          <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
            {notice.tone === "danger" ? (
              <AlertTriangle size={14} color="var(--rk-danger)" />
            ) : notice.tone === "success" ? (
              <CheckCircle2 size={14} color="var(--rk-success)" />
            ) : (
              <Info size={14} color="var(--rk-info)" />
            )}
            {notice.text}
          </span>
          <button
            type="button"
            onClick={() => setNotice(null)}
            style={{ ...iconBtn, width: 20, height: 20 }}
            aria-label="Скрыть уведомление"
          >
            <X size={12} />
          </button>
        </div>
      ) : null}

      {/* Main Content */}
      <main className="um-content" style={{ flex: 1, minHeight: 0, padding: "12px 14px", display: "flex", flexDirection: "column" }}>
        {tab === "network" ? (
          <div className="um-directory-layout" style={{ gap: 10 }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexShrink: 0 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
                <button
                  type="button"
                  onClick={() => setNetworkSubTab("nodes")}
                  style={{
                    background: "transparent",
                    border: "none",
                    borderBottom: networkSubTab === "nodes" ? "2px solid var(--rk-primary)" : "2px solid transparent",
                    padding: "4px 2px",
                    fontSize: "var(--rk-text-xs)",
                    fontWeight: 600,
                    color: networkSubTab === "nodes" ? "var(--rk-fg-primary)" : "var(--rk-fg-muted)",
                    cursor: "pointer",
                  }}
                >
                  Узлы <span style={{ color: "var(--rk-fg-muted)", marginLeft: 3 }}>{nodes.length}</span>
                </button>
                <button
                  type="button"
                  onClick={() => setNetworkSubTab("sources")}
                  style={{
                    background: "transparent",
                    border: "none",
                    borderBottom: networkSubTab === "sources" ? "2px solid var(--rk-primary)" : "2px solid transparent",
                    padding: "4px 2px",
                    fontSize: "var(--rk-text-xs)",
                    fontWeight: 600,
                    color: networkSubTab === "sources" ? "var(--rk-fg-primary)" : "var(--rk-fg-muted)",
                    cursor: "pointer",
                  }}
                >
                  Источники <span style={{ color: "var(--rk-fg-muted)", marginLeft: 3 }}>{sources.length}</span>
                </button>
              </div>
              {networkSubTab === "sources" ? (
                <button
                  type="button"
                  onClick={() => void handleRefreshAllSources()}
                  disabled={busyAction === "refresh-all" || sources.length === 0}
                  style={{ ...btnBase, height: 28, fontSize: 11 }}
                >
                  {busyAction === "refresh-all" ? <Loader2 size={12} className="animate-spin" /> : <RefreshCw size={12} />}
                  <span>Обновить все</span>
                </button>
              ) : null}
            </div>

            {networkSubTab === "sources" ? (
              <div className="um-directory" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {sources.length === 0 ? (
                  <div style={{ ...cardStyle, padding: 24, textAlign: "center", fontSize: "var(--rk-text-xs)", color: "var(--rk-fg-secondary)" }}>
                    Источников подписок пока нет. Нажмите «+» или «Импорт», чтобы добавить HTTPS URL или ссылки.
                  </div>
                ) : (
                  sources.map((src) => (
                    <div
                      key={src.id}
                      style={{
                        ...cardStyle,
                        padding: "10px 12px",
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 10,
                      }}
                    >
                      <div style={{ minWidth: 0 }}>
                        <div style={{ fontSize: "var(--rk-text-xs)", fontWeight: 600 }}>
                          {maskText(src.name, privacyHidden)}
                        </div>
                        <div style={{ fontSize: 11, color: "var(--rk-fg-muted)" }}>
                          {src.nodes_count} узл. · {src.has_url ? "HTTPS-подписка" : "локальный"}
                          {src.etag ? ` · ETag` : ""}
                        </div>
                      </div>
                      <div style={{ display: "flex", gap: 6 }}>
                        {src.has_url ? (
                          <button
                            type="button"
                            onClick={() => void handleRefreshSource(src.id)}
                            disabled={busyAction === `refresh-${src.id}`}
                            style={{ ...btnBase, height: 28, padding: "0 9px", fontSize: 11 }}
                          >
                            {busyAction === `refresh-${src.id}` ? <Loader2 size={12} className="animate-spin" /> : <RefreshCw size={12} />}
                            <span>Обновить</span>
                          </button>
                        ) : null}
                        <button
                          type="button"
                          onClick={() => void handleDeleteSource(src.id)}
                          disabled={busyAction === `del-${src.id}`}
                          style={{ ...btnBase, height: 28, padding: "0 9px", fontSize: 11, color: "var(--rk-danger)" }}
                        >
                          <X size={12} />
                        </button>
                      </div>
                    </div>
                  ))
                )}
              </div>
            ) : (
            <>
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
              <div style={{ position: "relative", flex: 1, minWidth: 0 }}>
                <Search
                  size={14}
                  style={{
                    position: "absolute",
                    left: 9,
                    top: "50%",
                    transform: "translateY(-50%)",
                    color: "var(--rk-fg-muted)",
                    pointerEvents: "none",
                  }}
                />
                <input
                  type="search"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Поиск узлов, стран, протоколов..."
                  style={{ ...inputStyle, paddingLeft: 30 }}
                />
              </div>
              <button
                type="button"
                onClick={() => void handleSelectTarget(null)}
                style={{
                  ...btnBase,
                  height: 32,
                  color: !snapshot?.active_target ? "var(--rk-primary)" : "var(--rk-fg-secondary)",
                  borderColor: !snapshot?.active_target ? "var(--rk-primary)" : "var(--rk-hairline-subtle)",
                }}
              >
                AUTO
              </button>
              <button
                type="button"
                onClick={() => void handleSelectTarget({ kind: "direct" })}
                style={{
                  ...btnBase,
                  height: 32,
                  color: snapshot?.active_target?.kind === "direct" ? "var(--rk-primary)" : "var(--rk-fg-secondary)",
                  borderColor: snapshot?.active_target?.kind === "direct" ? "var(--rk-primary)" : "var(--rk-hairline-subtle)",
                }}
              >
                DIRECT
              </button>
              <button
                type="button"
                onClick={() => void handlePingNodes()}
                disabled={busyAction === "ping" || nodes.length === 0}
                title="Замерить задержку узлов (с лимитом параллельности)"
                aria-label="Замерить задержку узлов"
                style={{
                  ...btnBase,
                  height: 32,
                  color: busyAction === "ping" ? "var(--rk-primary)" : "var(--rk-fg-secondary)",
                }}
              >
                {busyAction === "ping" ? <Loader2 size={14} className="animate-spin" /> : <Activity size={14} />}
              </button>
              <button
                type="button"
                onClick={() => setPrivacyHidden((prev) => !prev)}
                title={privacyHidden ? "Показать адреса" : "Скрыть адреса"}
                aria-label={privacyHidden ? "Показать адреса" : "Скрыть адреса"}
                style={{
                  ...btnBase,
                  height: 32,
                  color: privacyHidden ? "var(--rk-primary)" : "var(--rk-fg-secondary)",
                }}
              >
                {privacyHidden ? <EyeOff size={14} /> : <Eye size={14} />}
              </button>
              <button
                type="button"
                onClick={() => setImportOpen(true)}
                style={{ ...btnPrimary, height: 32 }}
              >
                <Plus size={14} />
                <span>Импорт</span>
              </button>
            </div>

            <div className="um-directory" style={{ paddingTop: 2 }}>
              {filteredNodes.length === 0 ? (
                <div
                  style={{
                    ...cardStyle,
                    padding: 28,
                    textAlign: "center",
                    display: "flex",
                    flexDirection: "column",
                    alignItems: "center",
                    gap: 10,
                  }}
                >
                  <Globe size={24} color="var(--rk-fg-muted)" />
                  <div style={{ fontSize: "var(--rk-text-sm)", color: "var(--rk-fg-secondary)" }}>
                    {nodes.length === 0 ? "Список узлов пуст" : "Ничего не найдено"}
                  </div>
                  {nodes.length === 0 ? (
                    <div style={{ display: "flex", gap: 8, flexWrap: "wrap", justifyContent: "center" }}>
                      <button type="button" onClick={() => setImportOpen(true)} style={btnPrimary}>
                        <Plus size={14} />
                        Импортировать подписку
                      </button>
                      {legacyInfo?.db_exists ? (
                        <button
                          type="button"
                          onClick={() => void handleImportLegacy()}
                          disabled={busyAction === "legacy-import"}
                          style={btnBase}
                        >
                          {busyAction === "legacy-import" ? (
                            <Loader2 size={14} className="animate-spin" />
                          ) : (
                            <ArrowRightLeft size={14} />
                          )}
                          Перенести из 1.x ({legacyInfo.sources.length} ист.)
                        </button>
                      ) : null}
                    </div>
                  ) : null}
                </div>
              ) : (
                <div className="um-node-grid" style={{ paddingInline: 0 }}>
                  {filteredNodes.map((node) => {
                    const selected = node.id === selectedNodeId;
                    const supported = node.supported !== false && node.compatible !== false;
                    return (
                      <button
                        key={node.id}
                        type="button"
                        className="um-node-card"
                        data-selected={selected ? "true" : "false"}
                        onClick={() => void handleSelectTarget({ kind: "node", node_id: node.id })}
                        style={{
                          textAlign: "left",
                          padding: "10px 12px",
                          display: "flex",
                          flexDirection: "column",
                          gap: 6,
                          cursor: "pointer",
                          color: "inherit",
                          background: selected
                            ? "color-mix(in oklch, var(--rk-primary) 10%, var(--rk-bg-surface))"
                            : "color-mix(in oklch, var(--rk-bg-surface) 74%, transparent)",
                        }}
                      >
                        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                          <div style={{ display: "flex", alignItems: "center", gap: 7, minWidth: 0 }}>
                            {(() => {
                              const cc = inferCountryCode(node);
                              return cc ? (
                                <FlagSvg code={cc} />
                              ) : (
                                <span
                                  style={{
                                    fontSize: 10,
                                    fontWeight: 700,
                                    padding: "2px 5px",
                                    borderRadius: "var(--rk-radius-sm)",
                                    background: "var(--rk-bg-recessed)",
                                    color: "var(--rk-fg-secondary)",
                                    flexShrink: 0,
                                  }}
                                >
                                  {node.country || node.region || "??"}
                                </span>
                              );
                            })()}
                            <span
                              style={{
                                fontSize: "var(--rk-text-xs)",
                                fontWeight: 600,
                                color: "var(--rk-fg-primary)",
                                overflow: "hidden",
                                textOverflow: "ellipsis",
                                whiteSpace: "nowrap",
                              }}
                            >
                              {node.name}
                            </span>
                          </div>
                          {selected ? (
                            <Check size={14} color="var(--rk-primary)" />
                          ) : !supported ? (
                            <AlertTriangle size={13} color="var(--rk-warning)" />
                          ) : null}
                        </div>

                        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, fontSize: 11 }}>
                          <span className="um-mono" style={{ color: "var(--rk-fg-muted)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                            {privacyHidden ? maskText(node.endpoint || node.id, true) : node.endpoint || node.id}
                          </span>
                          <div className="um-node-meta" data-supported={supported ? "true" : "false"}>
                            <span className="um-node-proto-label">{node.protocol}</span>
                            <span
                              className="um-num"
                              style={{
                                color: latencyTone(node.latency_ms),
                                fontWeight: 500,
                                minWidth: 42,
                                textAlign: "right",
                              }}
                            >
                              {typeof node.latency_ms === "number" ? `${node.latency_ms} мс` : "—"}
                            </span>
                          </div>
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
            </>
            )}
          </div>
        ) : null}

        {tab === "routes" ? (
          <div style={{ display: "flex", flexDirection: "column", gap: 10, height: "100%", minHeight: 0 }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap", flexShrink: 0 }}>
              <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                <span style={{ fontSize: "var(--rk-text-xs)", color: "var(--rk-fg-secondary)" }}>Профиль:</span>
                {ENGINES.map((eng) => (
                  <button
                    key={eng.id}
                    type="button"
                    onClick={() => setPreviewEngine(eng.id)}
                    style={{
                      ...btnBase,
                      height: 26,
                      paddingInline: 9,
                      borderColor: previewEngine === eng.id ? "var(--rk-primary)" : "var(--rk-hairline-subtle)",
                      color: previewEngine === eng.id ? "var(--rk-primary)" : "var(--rk-fg-secondary)",
                    }}
                  >
                    {eng.label}
                  </button>
                ))}
              </div>
              <button
                type="button"
                onClick={() => void refreshRoutes(previewEngine)}
                disabled={routesLoading}
                style={{ ...btnBase, height: 28 }}
              >
                <RefreshCw size={13} className={routesLoading ? "animate-spin" : ""} />
                <span>Обновить</span>
              </button>
            </div>

            {routesCompat ? (
              <div style={{ ...cardStyle, padding: "10px 12px", display: "flex", flexDirection: "column", gap: 6, flexShrink: 0 }}>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: "var(--rk-text-xs)", fontWeight: 600 }}>
                    {routesCompat.compatible === false ? (
                      <AlertTriangle size={14} color="var(--rk-warning)" />
                    ) : (
                      <CheckCircle2 size={14} color="var(--rk-success)" />
                    )}
                    Совместимость с {String(routesCompat.target_engine ?? previewEngine)}
                  </span>
                  <div style={{ display: "inline-flex", gap: 10, fontSize: 11 }} className="um-num">
                    <span style={{ color: "var(--rk-success)" }}>OK: {routesCompat.compatible_nodes ?? "—"}</span>
                    <span style={{ color: "var(--rk-warning)" }}>Огр.: {routesCompat.degraded_nodes ?? 0}</span>
                    <span style={{ color: "var(--rk-danger)" }}>Несовм.: {routesCompat.incompatible_nodes ?? 0}</span>
                  </div>
                </div>
                {routesCompat.summary ? (
                  <div style={{ fontSize: 11, color: "var(--rk-fg-secondary)" }}>{routesCompat.summary}</div>
                ) : null}
                {Array.isArray(routesCompat.warnings) && routesCompat.warnings.length > 0 ? (
                  <ul style={{ margin: 0, paddingLeft: 18, fontSize: 11, color: "var(--rk-warning)" }}>
                    {routesCompat.warnings.map((w, i) => (
                      <li key={`${w.slice(0, 16)}-${i}`}>{w}</li>
                    ))}
                  </ul>
                ) : null}
              </div>
            ) : null}

            <div style={{ ...recessedStyle, flex: 1, minHeight: 0, display: "flex", flexDirection: "column", overflow: "hidden" }}>
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  padding: "6px 10px",
                  borderBottom: "1px solid var(--rk-hairline-subtle)",
                  fontSize: 11,
                  color: "var(--rk-fg-muted)",
                }}
              >
                <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                  <Lock size={12} />
                  Редактированный предпросмотр конфигурации (секреты скрыты)
                </span>
                <span className="um-mono">{previewEngine}</span>
              </div>
              <pre
                className="um-mono um-scroll selectable"
                style={{
                  margin: 0,
                  padding: 12,
                  fontSize: 11.5,
                  lineHeight: 1.5,
                  color: "var(--rk-fg-primary)",
                  overflow: "auto",
                  flex: 1,
                  whiteSpace: "pre",
                }}
              >
                {routesLoading ? "Компиляция предпросмотра..." : configText || "Конфигурация недоступна."}
              </pre>
            </div>
          </div>
        ) : null}

        {tab === "monitor" ? (
          <div style={{ display: "flex", flexDirection: "column", gap: 10, height: "100%", minHeight: 0 }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap", flexShrink: 0 }}>
              <div style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                {(["ALL", "INFO", "WARN", "ERROR"] as LogFilter[]).map((lvl) => (
                  <button
                    key={lvl}
                    type="button"
                    onClick={() => setLogFilter(lvl)}
                    style={{
                      ...btnBase,
                      height: 26,
                      paddingInline: 9,
                      borderColor: logFilter === lvl ? "var(--rk-primary)" : "var(--rk-hairline-subtle)",
                      color: logFilter === lvl ? "var(--rk-primary)" : "var(--rk-fg-secondary)",
                    }}
                  >
                    {lvl === "ALL" ? "Все" : lvl}
                  </button>
                ))}
              </div>
              <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                <select
                  value={logLimit}
                  onChange={(e) => setLogLimit(Number(e.target.value))}
                  aria-label="Лимит записей"
                  style={{ ...inputStyle, width: 92, height: 28 }}
                >
                  <option value={50}>50 строк</option>
                  <option value={100}>100 строк</option>
                  <option value={250}>250 строк</option>
                </select>
                <button
                  type="button"
                  onClick={() => void refreshLogs(logLimit)}
                  disabled={logsLoading}
                  style={{ ...btnBase, height: 28 }}
                >
                  <RefreshCw size={13} className={logsLoading ? "animate-spin" : ""} />
                  <span>Обновить</span>
                </button>
              </div>
            </div>

            <div style={{ ...recessedStyle, flex: 1, minHeight: 0, overflow: "auto" }} className="um-scroll selectable">
              {filteredLogs.length === 0 ? (
                <div style={{ padding: 24, textAlign: "center", fontSize: "var(--rk-text-xs)", color: "var(--rk-fg-muted)" }}>
                  {logsLoading ? "Загрузка журнала..." : "Записей не найдено"}
                </div>
              ) : (
                <div className="um-mono" style={{ display: "flex", flexDirection: "column" }}>
                  {filteredLogs.map((entry, idx) => {
                    const lvl = logLevel(entry);
                    const ts = String(entry.timestamp ?? entry.ts ?? "--:--:--");
                    const sub = String(entry.subsystem ?? entry.component ?? entry.source ?? "core");
                    const msg = String(entry.message ?? entry.msg ?? JSON.stringify(entry));
                    return (
                      <div
                        key={String(entry.id ?? idx)}
                        style={{
                          display: "grid",
                          gridTemplateColumns: "74px 48px 86px minmax(0, 1fr)",
                          gap: 8,
                          padding: "6px 10px",
                          fontSize: 11,
                          lineHeight: 1.45,
                          borderBottom: "1px solid var(--rk-hairline-subtle)",
                          alignItems: "baseline",
                        }}
                      >
                        <span className="um-num" style={{ color: "var(--rk-fg-muted)" }}>{ts}</span>
                        <span style={{ color: logLevelColor(lvl), fontWeight: 600 }}>{lvl}</span>
                        <span style={{ color: "var(--rk-fg-secondary)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                          {sub}
                        </span>
                        <span style={{ color: "var(--rk-fg-primary)", wordBreak: "break-word" }}>{msg}</span>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        ) : null}

        {tab === "settings" ? (
          <div style={{ display: "flex", flexDirection: "column", gap: 10, height: "100%", minHeight: 0 }}>
            {/* D-018 Sub-tabs */}
            <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap", flexShrink: 0 }}>
              {(
                [
                  { id: "general", label: "Обычные", icon: SlidersHorizontal },
                  { id: "protection", label: "Защита", icon: Shield },
                  { id: "qd", label: "QD", icon: Activity },
                  { id: "advanced", label: "Расширенные", icon: Terminal },
                ] as const
              ).map(({ id, label, icon: Icon }) => {
                const active = settingsTab === id;
                return (
                  <button
                    key={id}
                    type="button"
                    onClick={() => setSettingsTab(id)}
                    style={{
                      ...btnBase,
                      height: 30,
                      borderColor: active ? "var(--rk-primary)" : "var(--rk-hairline-subtle)",
                      background: active
                        ? "color-mix(in oklch, var(--rk-primary) 12%, var(--rk-bg-surface))"
                        : "transparent",
                      color: active ? "var(--rk-primary)" : "var(--rk-fg-secondary)",
                    }}
                  >
                    <Icon size={13} />
                    <span>{label}</span>
                  </button>
                );
              })}
            </div>

            <div className="um-scroll" style={{ flex: 1, minHeight: 0, overflow: "auto", display: "flex", flexDirection: "column", gap: 10, paddingRight: 2 }}>
              <div style={{ ...cardStyle, padding: 14, display: "flex", flexDirection: "column", gap: 10 }}>
                {settingsTab === "general" ? (
                  <>
                    <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11, color: "var(--rk-fg-secondary)" }}>
                      Режим перехвата
                      <select
                        value={vpnDraft.intercept_mode}
                        onChange={(e) =>
                          setVpnDraft((s) => ({
                            ...s,
                            intercept_mode: e.target.value as VpnSettings["intercept_mode"],
                          }))
                        }
                        style={inputStyle}
                      >
                        <option value="local-proxy">Local Proxy (без прав)</option>
                        <option value="system-proxy">System Proxy</option>
                        <option value="tun">TUN (через System Helper)</option>
                      </select>
                    </label>
                    <ToggleRow
                      label="Маршрутизация по правилам"
                      description="Если выключено — весь трафик идёт напрямую в выбранный выход"
                      checked={vpnDraft.routing_enabled}
                      onChange={(v) => setVpnDraft((s) => ({ ...s, routing_enabled: v }))}
                    />
                    <ToggleRow
                      label="Блокировка рекламы (AdBlock)"
                      description="Включить встроенные правила блокировки рекламы в пресете"
                      checked={vpnDraft.adblock_enabled}
                      onChange={(v) => setVpnDraft((s) => ({ ...s, adblock_enabled: v }))}
                    />
                    {presets.length > 0 ? (
                      <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11, color: "var(--rk-fg-secondary)" }}>
                        Готовый пресет маршрутов
                        <select
                          value={activePresetId}
                          disabled={busyAction === "preset"}
                          onChange={(e) => void handleSelectPreset(e.target.value)}
                          style={inputStyle}
                        >
                          {presets.map((p) => (
                            <option key={p.id} value={p.id}>
                              {p.name}
                            </option>
                          ))}
                        </select>
                      </label>
                    ) : null}
                    <ToggleRow
                      label="IPv6"
                      description="Разрешить маршрутизацию IPv6-трафика"
                      checked={vpnDraft.ipv6}
                      onChange={(v) => setVpnDraft((s) => ({ ...s, ipv6: v }))}
                    />
                    <ToggleRow
                      label="Strict Route"
                      description="Автоматически перекрывается в режиме Kill Switch SingleOwner"
                      checked={vpnDraft.strict_route}
                      onChange={(v) => setVpnDraft((s) => ({ ...s, strict_route: v }))}
                    />
                    <ToggleRow
                      label="Sniffer доменов"
                      description="Распознавать целевые домены по SNI/HTTP"
                      checked={vpnDraft.sniffer_enabled}
                      onChange={(v) => setVpnDraft((s) => ({ ...s, sniffer_enabled: v }))}
                    />
                    <ToggleRow
                      label="DNS Hijack"
                      description="Перехватывать DNS-запросы внутри туннеля"
                      checked={vpnDraft.dns_hijack}
                      onChange={(v) => setVpnDraft((s) => ({ ...s, dns_hijack: v }))}
                    />
                    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 10 }}>
                      <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11, color: "var(--rk-fg-secondary)" }}>
                        Mixed Port
                        <input
                          type="number"
                          value={vpnDraft.mixed_port}
                          onChange={(e) =>
                            setVpnDraft((s) => ({ ...s, mixed_port: Number(e.target.value) || 7890 }))
                          }
                          style={inputStyle}
                        />
                      </label>
                      <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11, color: "var(--rk-fg-secondary)" }}>
                        TUN MTU
                        <input
                          type="number"
                          placeholder="авто"
                          value={vpnDraft.tun_mtu ?? ""}
                          onChange={(e) =>
                            setVpnDraft((s) => ({
                              ...s,
                              tun_mtu: e.target.value ? Number(e.target.value) : null,
                            }))
                          }
                          style={inputStyle}
                        />
                      </label>
                      <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11, color: "var(--rk-fg-secondary)" }}>
                        Уровень логов
                        <select
                          value={vpnDraft.log_level}
                          onChange={(e) =>
                            setVpnDraft((s) => ({
                              ...s,
                              log_level: e.target.value as VpnSettings["log_level"],
                            }))
                          }
                          style={inputStyle}
                        >
                          <option value="silent">silent</option>
                          <option value="error">error</option>
                          <option value="warn">warn</option>
                          <option value="info">info</option>
                          <option value="debug">debug</option>
                        </select>
                      </label>
                    </div>
                  </>
                ) : null}

                {settingsTab === "protection" ? (
                  <>
                    <ToggleRow
                      label="Постоянный Kill Switch"
                      description="Защищать от утечки при падении туннеля (явный DIRECT разрешён, D-014)"
                      checked={protectionDraft.kill_switch_enabled}
                      onChange={(v) => setProtectionDraft((s) => ({ ...s, kill_switch_enabled: v }))}
                    />
                    <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11, color: "var(--rk-fg-secondary)" }}>
                      Режим владения файрволом
                      <select
                        value={protectionDraft.mode}
                        onChange={(e) =>
                          setProtectionDraft((s) => ({
                            ...s,
                            mode: e.target.value as ProtectionPolicy["mode"],
                          }))
                        }
                        style={inputStyle}
                      >
                        <option value="single-owner">Единый владелец (SingleOwner, по умолчанию)</option>
                        <option value="experimental-fallback-guard">
                          Fallback Guard + strict-route [Экспериментально]
                        </option>
                      </select>
                    </label>
                    <ToggleRow
                      label="Разрешить локальную сеть (LAN)"
                      description="Не блокировать локальные подсети при активном Kill Switch"
                      checked={protectionDraft.allow_lan}
                      onChange={(v) => setProtectionDraft((s) => ({ ...s, allow_lan: v }))}
                    />
                    <ToggleRow
                      label="Служебный трафик (Service Network)"
                      description="Скачивание ядер, обновление подписок и служебные подключения"
                      checked={protectionDraft.allow_service_network}
                      onChange={(v) =>
                        setProtectionDraft((s) => ({ ...s, allow_service_network: v }))
                      }
                    />
                    <ToggleRow
                      label="Bootstrap DNS"
                      description="Разрешать домены VPN-серверов и источников без самоблокировки"
                      checked={protectionDraft.allow_bootstrap_dns}
                      onChange={(v) => setProtectionDraft((s) => ({ ...s, allow_bootstrap_dns: v }))}
                    />
                  </>
                ) : null}

                {settingsTab === "qd" ? (
                  <>
                    <ToggleRow
                      label="DNS на TUN (QD)"
                      description="Передавать флаг -dns в qd-client (MIT, отдельная client.db)"
                      checked={qdDraft.dns_enabled}
                      onChange={(v) => setQdDraft((s) => ({ ...s, dns_enabled: v }))}
                    />
                    <ToggleRow
                      label="Управлять внешней qd-client.service"
                      description="Приостанавливать системную службу на время работы и возвращать при выходе"
                      checked={qdDraft.manage_external_service}
                      onChange={(v) => setQdDraft((s) => ({ ...s, manage_external_service: v }))}
                    />
                    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
                      <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11, color: "var(--rk-fg-secondary)" }}>
                        MTU (-mtu)
                        <input
                          type="number"
                          value={qdDraft.mtu}
                          onChange={(e) => setQdDraft((s) => ({ ...s, mtu: Number(e.target.value) || 1500 }))}
                          style={inputStyle}
                        />
                      </label>
                      <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11, color: "var(--rk-fg-secondary)" }}>
                        Capture Readers (1..8)
                        <input
                          type="number"
                          min={1}
                          max={8}
                          value={qdDraft.capture_readers}
                          onChange={(e) =>
                            setQdDraft((s) => ({
                              ...s,
                              capture_readers: Math.min(8, Math.max(1, Number(e.target.value) || 1)),
                            }))
                          }
                          style={inputStyle}
                        />
                      </label>
                    </div>
                  </>
                ) : null}

                {settingsTab === "advanced" ? (
                  <>
                    <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11, color: "var(--rk-fg-secondary)" }}>
                      Режим DNS ядра (общий расширенный)
                      <select
                        value={advancedDraft.dns_mode}
                        onChange={(e) =>
                          setAdvancedDraft((s) => ({
                            ...s,
                            dns_mode: e.target.value as AdvancedEngineSettings["dns_mode"],
                          }))
                        }
                        style={inputStyle}
                      >
                        <option value="fake-ip">Fake-IP (по умолчанию)</option>
                        <option value="real-ip">Real-IP</option>
                      </select>
                    </label>
                    <div style={{ fontSize: 11, color: "var(--rk-fg-muted)" }}>
                      Настройки неактивного ядра (`Mihomo`/`Miray` и `sing-box`) сохраняются
                      раздельно и не теряются при переключении движка (D-018).
                    </div>
                  </>
                ) : null}

                <div style={{ display: "flex", justifyContent: "flex-end", paddingTop: 4 }}>
                  <button
                    type="button"
                    onClick={() => void handleSaveSettings(settingsTab)}
                    disabled={busyAction === `save-${settingsTab}`}
                    style={btnPrimary}
                  >
                    {busyAction === `save-${settingsTab}` ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
                    <span>Сохранить</span>
                  </button>
                </div>
              </div>

              {/* MCP Card */}
              <div style={{ ...cardStyle, padding: 14, display: "flex", flexDirection: "column", gap: 8 }}>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                  <div style={{ display: "inline-flex", alignItems: "center", gap: 7, fontSize: "var(--rk-text-xs)", fontWeight: 600 }}>
                    <Cpu size={14} color="var(--rk-primary)" />
                    <span>Локальный MCP</span>
                  </div>
                  <span style={{ fontSize: 11, color: mcpOn ? "var(--rk-success)" : "var(--rk-fg-muted)" }}>
                    {mcpOn ? "Активен" : "Выключен"}
                  </span>
                </div>
                <ToggleRow
                  label="Разрешить управление через MCP"
                  description={meta?.service_socket ? `IPC: ${meta.service_socket}` : "Локальный сокет службы umiray-service"}
                  checked={mcpOn}
                  disabled={busyAction === "mcp"}
                  onChange={() => void handleToggleMcp()}
                />
              </div>

              {/* Installed Cores & Legacy 1.x Migration Card */}
              <div style={{ ...cardStyle, padding: 14, display: "flex", flexDirection: "column", gap: 8 }}>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                  <div style={{ display: "inline-flex", alignItems: "center", gap: 7, fontSize: "var(--rk-text-xs)", fontWeight: 600 }}>
                    <Network size={14} color="var(--rk-primary)" />
                    <span>Ядра (SHA-256) и перенос из 1.x</span>
                  </div>
                  {legacyInfo?.db_exists ? (
                    <button
                      type="button"
                      onClick={() => void handleImportLegacy()}
                      disabled={busyAction === "legacy-import"}
                      style={{ ...btnBase, height: 26, padding: "0 10px", fontSize: 11 }}
                    >
                      {busyAction === "legacy-import" ? <Loader2 size={12} className="animate-spin" /> : <ArrowRightLeft size={12} />}
                      <span>Перенести из 1.x (read-only)</span>
                    </button>
                  ) : null}
                </div>
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 6 }}>
                  {enginesStatus.map((eng) => (
                    <div
                      key={eng.engine}
                      style={{
                        ...recessedStyle,
                        padding: "6px 9px",
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        fontSize: 11,
                      }}
                    >
                      <span style={{ fontWeight: 600 }}>
                        {eng.engine} <span style={{ color: "var(--rk-fg-muted)", fontWeight: 400 }}>{eng.version}</span>
                      </span>
                      {eng.installed ? (
                        <span style={{ color: "var(--rk-success)" }}>SHA-256 OK</span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => void handleInstallEngine(eng.engine)}
                          disabled={busyAction === `install-${eng.engine}`}
                          style={{ ...btnBase, height: 22, padding: "0 8px", fontSize: 10 }}
                        >
                          {busyAction === `install-${eng.engine}` ? "..." : "Скачать"}
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              </div>

              {/* Encrypted .umiray-backup Card (D-017) */}
              <div style={{ ...cardStyle, padding: 14, display: "flex", flexDirection: "column", gap: 8 }}>
                <div style={{ display: "inline-flex", alignItems: "center", gap: 7, fontSize: "var(--rk-text-xs)", fontWeight: 600 }}>
                  <Lock size={14} color="var(--rk-primary)" />
                  <span>Резервная копия (.umiray-backup · Argon2id)</span>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                  <input
                    type="password"
                    value={backupPassword}
                    onChange={(e) => setBackupPassword(e.target.value)}
                    placeholder="Пароль для шифрования / расшифровки"
                    style={{ ...inputStyle, flex: 1, minWidth: 180 }}
                  />
                  <button
                    type="button"
                    onClick={() => void handleExportBackup()}
                    disabled={busyAction === "backup-export"}
                    style={{ ...btnPrimary, height: 32 }}
                  >
                    Экспорт
                  </button>
                  <label style={{ ...btnBase, height: 32, cursor: "pointer" }}>
                    Импорт
                    <input
                      type="file"
                      accept=".umiray-backup,.json"
                      onChange={(e) => void handleImportBackupFile(e)}
                      style={{ display: "none" }}
                    />
                  </label>
                </div>
              </div>
            </div>
          </div>
        ) : null}
      </main>

      {/* Bottom 4-Tab Bar */}
      <nav
        aria-label="Навигация"
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(4, minmax(0, 1fr))",
          height: "var(--rk-bottombar-height, 56px)",
          borderTop: "1px solid var(--rk-hairline-subtle)",
          background: "color-mix(in oklch, var(--rk-bg-surface) 92%, transparent)",
          flexShrink: 0,
          paddingInline: 8,
        }}
      >
        {(
          [
            { id: "network", label: "Сеть", icon: Network },
            { id: "routes", label: "Маршруты", icon: Route },
            { id: "monitor", label: "Монитор", icon: Activity },
            { id: "settings", label: "Настройки", icon: Settings },
          ] as const
        ).map(({ id, label, icon: Icon }) => {
          const active = tab === id;
          return (
            <button
              key={id}
              type="button"
              onClick={() => setTab(id)}
              aria-current={active ? "page" : undefined}
              style={{
                display: "flex",
                flexDirection: "column",
                alignItems: "center",
                justifyContent: "center",
                gap: 3,
                border: "none",
                background: "transparent",
                color: active ? "var(--rk-primary)" : "var(--rk-fg-muted)",
                fontSize: 11,
                fontWeight: active ? 600 : 500,
                cursor: "pointer",
                position: "relative",
              }}
            >
              {active ? (
                <span
                  style={{
                    position: "absolute",
                    top: 0,
                    width: 28,
                    height: 2,
                    borderRadius: 2,
                    background: "var(--rk-primary)",
                  }}
                />
              ) : null}
              <Icon size={17} />
              <span>{label}</span>
            </button>
          );
        })}
      </nav>

      {/* Import Subscription Modal */}
      {importOpen ? (
        <Modal
          title="Импорт подписки"
          icon={<Plus size={15} color="var(--rk-primary)" />}
          onClose={() => setImportOpen(false)}
        >
          <form onSubmit={(e) => void handleImportSubmit(e)} style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11, color: "var(--rk-fg-secondary)" }}>
              Название источника
              <input
                type="text"
                value={importName}
                onChange={(e) => setImportName(e.target.value)}
                placeholder="Например, Основная подписка"
                style={inputStyle}
              />
            </label>
            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11, color: "var(--rk-fg-secondary)" }}>
              URL подписки (необязательно)
              <input
                type="url"
                value={importUrl}
                onChange={(e) => setImportUrl(e.target.value)}
                placeholder="https://example.com/sub"
                style={inputStyle}
              />
            </label>
            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11, color: "var(--rk-fg-secondary)" }}>
              Содержимое (YAML / JSON / ссылки)
              <textarea
                value={importPayload}
                onChange={(e) => setImportPayload(e.target.value)}
                placeholder="vless://... или конфиг"
                rows={5}
                style={{
                  ...inputStyle,
                  height: "auto",
                  padding: 10,
                  fontFamily: "var(--rk-font-mono)",
                  resize: "vertical",
                }}
              />
            </label>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" onClick={() => setImportOpen(false)} style={btnBase}>
                Отмена
              </button>
              <button type="submit" disabled={busyAction === "import"} style={btnPrimary}>
                {busyAction === "import" ? <Loader2 size={13} className="animate-spin" /> : <Plus size={13} />}
                <span>Импортировать</span>
              </button>
            </div>
          </form>
        </Modal>
      ) : null}

      {/* Engine Switch Compatibility Modal */}
      {switchModal ? (
        <Modal
          title={`Переключение на ${switchModal.target}`}
          icon={<ArrowRightLeft size={15} color="var(--rk-primary)" />}
          onClose={() => setSwitchModal(null)}
        >
          {switchModal.loading ? (
            <div style={{ display: "flex", alignItems: "center", gap: 8, padding: "12px 0", fontSize: "var(--rk-text-xs)", color: "var(--rk-fg-secondary)" }}>
              <Loader2 size={16} className="animate-spin" />
              Анализ совместимости профиля...
            </div>
          ) : (
            <>
              <div style={{ ...recessedStyle, padding: 10, display: "flex", flexDirection: "column", gap: 8 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 7, fontSize: "var(--rk-text-xs)", fontWeight: 600 }}>
                  {switchModal.report?.compatible === false ? (
                    <ShieldAlert size={15} color="var(--rk-warning)" />
                  ) : (
                    <ShieldCheck size={15} color="var(--rk-success)" />
                  )}
                  <span>
                    {switchModal.report?.summary ??
                      `Переход с ${activeEngine} на ${switchModal.target}`}
                  </span>
                </div>
                <div style={{ display: "grid", gridTemplateColumns: "repeat(3, minmax(0, 1fr))", gap: 8, fontSize: 11 }} className="um-num">
                  <div style={{ ...cardStyle, padding: 8, textAlign: "center" }}>
                    <div style={{ color: "var(--rk-success)", fontWeight: 700, fontSize: 14 }}>
                      {switchModal.report?.compatible_nodes ?? "—"}
                    </div>
                    <div style={{ color: "var(--rk-fg-muted)" }}>Совместимы</div>
                  </div>
                  <div style={{ ...cardStyle, padding: 8, textAlign: "center" }}>
                    <div style={{ color: "var(--rk-warning)", fontWeight: 700, fontSize: 14 }}>
                      {switchModal.report?.degraded_nodes ?? 0}
                    </div>
                    <div style={{ color: "var(--rk-fg-muted)" }}>Ограничены</div>
                  </div>
                  <div style={{ ...cardStyle, padding: 8, textAlign: "center" }}>
                    <div style={{ color: "var(--rk-danger)", fontWeight: 700, fontSize: 14 }}>
                      {switchModal.report?.incompatible_nodes ?? 0}
                    </div>
                    <div style={{ color: "var(--rk-fg-muted)" }}>Несовместимы</div>
                  </div>
                </div>
              </div>

              {Array.isArray(switchModal.report?.warnings) && switchModal.report.warnings.length > 0 ? (
                <ul style={{ margin: 0, paddingLeft: 18, fontSize: "var(--rk-text-xs)", color: "var(--rk-warning)", lineHeight: 1.5 }}>
                  {switchModal.report.warnings.map((w, i) => (
                    <li key={`${w.slice(0, 16)}-${i}`}>{w}</li>
                  ))}
                </ul>
              ) : null}

              <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, paddingTop: 4 }}>
                <button type="button" onClick={() => setSwitchModal(null)} style={btnBase}>
                  Отмена
                </button>
                <button
                  type="button"
                  onClick={() => void handleConfirmEngineSwitch()}
                  disabled={busyAction === "engine"}
                  style={btnPrimary}
                >
                  {busyAction === "engine" ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
                  <span>Переключить</span>
                </button>
              </div>
            </>
          )}
        </Modal>
      ) : null}
    </div>
  );
}
