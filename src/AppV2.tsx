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
  Moon,
  Sun,
  Network,
  Plus,
  Gauge,
  ArrowUpRight,
  RefreshCw,
  Route,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Unplug,
  SlidersHorizontal,
  Terminal,
  Square,
  X,
} from "lucide-react";
import { type CSSProperties, type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Checkbox, Popover, PowerButton, SegmentedControl, Select, Switch, useToast } from "rootik";
import { useAppearance } from "./settings/AppearanceProvider";
import "./desktop.css";
import { type Drafts, ManualEditor, ManualSummary, manualEngines, useManualConfigs } from "./ManualEditor";
import type { Changes, ManualConfig } from "./manualDiff";
import { FlagSvg } from "./shell/Flag";
import { diffSnapshots } from "./snapshotSync";
import * as splash from "./splash";
import {
  type AdvancedEngineSettings,
  type AppMeta,
  type GpuMode,
  gpuReady,
  setGpuMode,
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
  pollSnapshot,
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
  patchManual,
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
type SettingsSubTab = "appearance" | "client" | "general" | "protection" | "advanced";
type AdvancedPage = "network" | "dns" | "qd" | "mihomo" | "miray" | "sing-box";
type SaveGroup = "general" | "protection" | "network" | "dns" | "qd";
type LogFilter = "ALL" | "DEBUG" | "INFO" | "WARN" | "ERROR";

const ENGINES: { id: EngineKind; label: string }[] = [
  { id: "mihomo", label: "Mihomo" },
  { id: "miray", label: "Miray" },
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

function extractFlagEmojiCode(text: string): string | null {
  const chars = Array.from(text);
  for (let i = 0; i + 1 < chars.length; i++) {
    const a = chars[i].codePointAt(0) ?? 0;
    const b = chars[i + 1].codePointAt(0) ?? 0;
    if (a >= 0x1f1e6 && a <= 0x1f1ff && b >= 0x1f1e6 && b <= 0x1f1ff) {
      return String.fromCharCode(65 + (a - 0x1f1e6), 65 + (b - 0x1f1e6));
    }
  }
  return null;
}

function stripLeadingFlagEmoji(text: string): string {
  return text.replace(/^[\s\u{1F1E6}-\u{1F1FF}]+/u, "").trim() || text;
}

function inferCountryCode(node: RedactedNodeView): string | null {
  if (node.country && /^[A-Za-z]{2}$/.test(node.country)) return node.country.toUpperCase();
  const rawName = `${node.name ?? ""} ${node.display_name ?? ""}`;
  const fromEmoji = extractFlagEmojiCode(rawName);
  if (fromEmoji) return fromEmoji;
  const text = rawName.toLowerCase();
  const pairs: [string, string][] = [
    ["germany", "DE"], ["frankfurt", "DE"], ["finland", "FI"], ["helsinki", "FI"],
    ["poland", "PL"], ["estonia", "EE"], ["sweden", "SE"], ["netherlands", "NL"],
    ["amsterdam", "NL"], ["serbia", "RS"], ["turkey", "TR"], ["norway", "NO"],
    ["denmark", "DK"], ["russia", "RU"], ["msk", "RU"], ["lte", "RU"],
    ["switzerland", "CH"], ["zurich", "CH"], ["canada", "CA"], ["toronto", "CA"],
    ["austria", "AT"], ["vienna", "AT"], ["spain", "ES"], ["italy", "IT"],
    ["czech", "CZ"], ["prague", "CZ"], ["ireland", "IE"], ["belgium", "BE"],
    ["france", "FR"], ["japan", "JP"], ["singapore", "SG"], ["united states", "US"],
    ["usa", "US"], ["london", "GB"], ["uk", "GB"], ["latvia", "LV"], ["lithuania", "LT"],
    ["hong kong", "HK"], ["korea", "KR"], ["australia", "AU"], ["uae", "AE"], ["dubai", "AE"],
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

const clockFormat = new Intl.DateTimeFormat("ru-RU", { timeStyle: "medium" });

function journalTime(entry: JournalEntry) {
  const raw = entry.timestamp ?? entry.ts;
  const ms = entry.timestamp_ms ?? (typeof raw === "number" ? raw * 1000 : Date.parse(raw ?? ""));
  const date = new Date(ms);
  return Number.isFinite(date.getTime()) ? clockFormat.format(date) : String(raw ?? "—");
}

function logLevel(entry: JournalEntry): Exclude<LogFilter, "ALL"> {
  const raw = String(entry.level ?? entry.severity ?? "INFO").toUpperCase();
  if (raw === "DEBUG") return "DEBUG";
  if (raw.includes("ERR") || raw.includes("CRIT") || raw.includes("FATAL")) return "ERROR";
  if (raw.includes("WARN")) return "WARN";
  return "INFO";
}

function logLevelColor(level: Exclude<LogFilter, "ALL">): string {
  if (level === "DEBUG") return "var(--rk-fg-muted)";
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
    <Switch className="um-setting" label={label} description={description}
      checked={checked} disabled={disabled} onCheckedChange={onChange} />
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

function NodeLatency({ name, ms, failed, pending, disabled, onMeasure }: {
  name: string;
  ms?: number | null;
  failed: boolean;
  pending: boolean;
  disabled: boolean;
  onMeasure: () => void;
}) {
  const measured = typeof ms === "number" && Number.isFinite(ms) && ms >= 0;
  const label = pending ? "Проверка…" : measured ? `${ms} мс` : failed ? "Нет ответа" : "Замерить";
  const level = !measured ? 0 : ms < 60 ? 4 : ms < 100 ? 3 : ms < 140 ? 2 : 1;
  return (
    <button
      type="button"
      className="um-latency um-num"
      title={`Замерить задержку TCP • ${name}`}
      aria-label={`Замерить задержку TCP • ${name}${measured || failed || pending ? ` • ${label}` : ""}`}
      aria-busy={pending}
      data-unmeasured={!measured && !failed}
      disabled={disabled}
      onClick={onMeasure}
      style={{ color: pending ? "var(--rk-primary)" : latencyTone(measured ? ms : null) }}
    >
      {pending ? <Loader2 className="animate-spin" size={14} /> : (
        <>
          <span>{label}</span>
          <span aria-hidden="true" className="um-signal">
            {[1, 2, 3, 4].map((step) => <i key={step} data-lit={step <= level} />)}
          </span>
        </>
      )}
    </button>
  );
}

function DesktopAppearance() {
  const { value, change } = useAppearance();
  return (
    <div className="um-appearance">
      <span>Оформление</span>
      <SegmentedControl<"dark" | "light">
        aria-label="Тема"
        value={value.mode}
        options={[
          { value: "dark", label: "Тёмная", icon: <Moon /> },
          { value: "light", label: "Светлая", icon: <Sun /> },
        ]}
        onValueChange={(mode) => change({ mode })}
      />
      <Checkbox
        label="Минимализм"
        checked={value.clarity === "minimal"}
        onCheckedChange={(minimal) => change({ clarity: minimal ? "minimal" : "rich" })}
      />
    </div>
  );
}

export default function AppV2() {
  const [tab, setTab] = useState<MainTab>("network");
  const [settingsTab, setSettingsTab] = useState<SettingsSubTab>("appearance");
  const [advancedPage, setAdvancedPage] = useState<AdvancedPage>("network");
  const [manualDrafts, setManualDrafts] = useState<Drafts>({});

  const [savedGpu, setSavedGpu] = useState<GpuMode | null>(null);
  const [savingGpu, setSavingGpu] = useState(false);
  const [meta, setMeta] = useState<AppMeta | null>(null);
  const [snapshot, setSnapshot] = useState<ServiceSnapshot | null>(null);
  const [nodes, setNodes] = useState<(RedactedNodeView & { pingFailed?: boolean })[]>([]);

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

  const [savedMode, setSavedMode] = useState(DEFAULT_VPN.intercept_mode);
  const [serviceOffline, setServiceOffline] = useState(false);
  const [vpnDraft, setVpnDraft] = useState<VpnSettings>(DEFAULT_VPN);
  const [protectionDraft, setProtectionDraft] = useState<ProtectionPolicy>(DEFAULT_PROTECTION);
  const [qdDraft, setQdDraft] = useState<QdSettings>(DEFAULT_QD);
  const [externalRevision, setExternalRevision] = useState<number>();
  const [advancedDraft, setAdvancedDraft] = useState<AdvancedEngineSettings>(DEFAULT_ADVANCED);

  const [pinging, setPinging] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const { toast } = useToast();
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
    const Icon = tone === "danger" ? AlertTriangle : tone === "success" ? CheckCircle2 : Info;
    toast({
      id: tone === "danger" ? "desktop-error" : "desktop-notice",
      tone,
      duration: tone === "danger" ? 8500 : 4200,
      title: (
        <span className="um-toast">
          <span className="um-toast-icon"><Icon size={18} aria-hidden="true" /></span>
          <span className="um-toast-text um-scroll selectable" tabIndex={text.length > 120 ? 0 : undefined}>{text}</span>
        </span>
      ),
    });
  }, [toast]);

  const applySnapshot = useCallback((next: ServiceSnapshot) => {
    setSnapshot(next);

    setPreviewEngine(normalizeEngine(next.active_engine));
  }, []);

  const refreshNodes = useCallback(async () => {
    const [list, srcs] = await Promise.all([
      listNodes(),
      listSources().catch(() => [] as RedactedSourceView[]),
    ]);
    setNodes(list);
    setSources(srcs);
  }, []);

  const refreshSettings = useCallback(async () => {
    const bundle = await getSettings();
    if (bundle.vpn) { setSavedMode(bundle.vpn.intercept_mode); setVpnDraft({ ...DEFAULT_VPN, ...bundle.vpn }); }
    if (bundle.qd) setQdDraft({ ...DEFAULT_QD, ...bundle.qd });
    if (bundle.advanced) setAdvancedDraft({ ...DEFAULT_ADVANCED, ...bundle.advanced });
    if (bundle.protection) setProtectionDraft({ ...DEFAULT_PROTECTION, ...bundle.protection });
  }, []);

  const routeRequest = useRef(0);
  const logRequest = useRef(0);
  const [logQuery, setLogQuery] = useState("");
  const [logTotal, setLogTotal] = useState(0);
  const refreshRoutes = useCallback(
    async (engineOverride?: EngineKind) => {
      const target = engineOverride ?? previewEngine;
      const request = ++routeRequest.current;
      setRoutesLoading(true);
      setRoutesCompat(null);
      setConfigText("");
      try {
        const [cfg, report] = await Promise.all([
          previewConfig(target),
          analyzeEngineSwitch(target).catch(() => null),
        ]);
        if (request !== routeRequest.current) return;
        setConfigText(cfg);
        setRoutesCompat(report);
      } catch (err) {
        if (request !== routeRequest.current) return;
        showNotice("danger", `Ошибка предпросмотра: ${formatError(err)}`);
      } finally {
        if (request === routeRequest.current) setRoutesLoading(false);
      }
    },
    [previewEngine, showNotice],
  );

  const refreshLogs = useCallback(
    async (limitOverride?: number) => {
      const request = ++logRequest.current;
      setLogsLoading(true);
      try {
        const page = await queryDiagnostics(limitOverride ?? logLimit);
        if (request !== logRequest.current) return;
        const entries = page.entries ?? page.events ?? [];
        setLogs(entries);
        setLogTotal(page.total_matched ?? page.total ?? entries.length);
      } catch (err) {
        if (request !== logRequest.current) return;
        showNotice("danger", `Ошибка журнала: ${formatError(err)}`);
      } finally {
        if (request === logRequest.current) setLogsLoading(false);
      }
    },
    [logLimit, showNotice],
  );

  // Снимаем маркер запуска после первого кадра, независимо от доступности службы.
  useEffect(() => {
    let frame = requestAnimationFrame(() => {
      frame = requestAnimationFrame(() => { void gpuReady().catch(console.error); });
    });
    return () => cancelAnimationFrame(frame);
  }, []);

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
        setServiceOffline(isTauriRuntime() && (!s || m?.service_connected === false));
        if (s) { applySnapshot(s); setProtectionDraft({ ...DEFAULT_PROTECTION, ...s.protection }); }
        setNodes(n);
        setSources(srcs);
        setEnginesStatus(engs);
        setLegacyInfo(leg);
        if (presetRes) {
          setPresets(presetRes.presets);
          setActivePresetId(presetRes.active_preset_id);
        }
        if (cfg) {
          if (cfg.vpn) { setSavedMode(cfg.vpn.intercept_mode); setVpnDraft({ ...DEFAULT_VPN, ...cfg.vpn }); }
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

  // Внешние изменения через CLI/MCP. При смене вкладки или начале записи
  // игнорируем ответ предыдущего запроса. Черновики настроек остаются локальными.
  useEffect(() => {
    if (busyAction || !isTauriRuntime()) return;
    let active = true;
    let pending = false;
    let warned = false;
    const sync = async () => {
      if (pending || document.hidden) return;
      pending = true;
      try {
        const next = await pollSnapshot();
        if (!active) return;
        if (serviceOffline) setServiceOffline(false);
        const diff = diffSnapshots(snapshot, next);
        if (!diff.changed) return;
        if (diff.revision) {
          if (tab === "settings") {
            // Старая ревизия защищает от перезаписи внешних изменений при сохранении.
            if (warned) return;
            warned = true;
            setExternalRevision(extractRevision(next.revision));
            showNotice("info", "Профиль изменён извне. Откройте вкладку «Сеть» для обновления настроек.");
            return;
          }
          const [list, srcs, routes, cfg] = await Promise.all([
            listNodes(), listSources(), listRoutePresets(), getSettings(),
          ]);
          if (!active) return;
          setNodes(list);
          setSources(srcs);
          setPresets(routes.presets);
          setActivePresetId(routes.active_preset_id);
          setSavedMode(cfg.vpn.intercept_mode);
          setVpnDraft({ ...DEFAULT_VPN, ...cfg.vpn });
          setQdDraft({ ...DEFAULT_QD, ...cfg.qd });
          setAdvancedDraft({ ...DEFAULT_ADVANCED, ...cfg.advanced });
          setProtectionDraft({ ...DEFAULT_PROTECTION, ...next.protection });
          if (tab === "routes") void refreshRoutes(next.active_engine);

          applySnapshot(next);
        } else {
          setSnapshot(next);
        }
      } catch {
        // При кратковременном сбое IPC сохраняем последний подтверждённый снимок.
      } finally {
        pending = false;
      }
    };
    const timer = window.setInterval(sync, 2000);
    document.addEventListener("visibilitychange", sync);
    return () => {
      active = false;
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", sync);
    };
  }, [snapshot, serviceOffline, busyAction, tab, applySnapshot, refreshRoutes, showNotice]);

  // Lazy load tab data when switching
  useEffect(() => {
    if (tab === "routes") {
      void refreshRoutes(previewEngine);
    } else if (tab === "monitor") {
      void refreshLogs(logLimit);
    }
  }, [tab, previewEngine, logLimit, refreshRoutes, refreshLogs]);

  const revision = extractRevision(snapshot?.revision);
  const outdated = externalRevision !== undefined && externalRevision > revision;
  const manual = useManualConfigs(tab === "settings" && settingsTab === "advanced", revision);
  const editorEngine = settingsTab === "advanced" ? manualEngines.find(id => id === advancedPage) : undefined;
  const saveGroup: SaveGroup | undefined = settingsTab === "general" || settingsTab === "protection"
    ? settingsTab : settingsTab === "advanced" && (advancedPage === "network" || advancedPage === "dns" || advancedPage === "qd")
      ? advancedPage : undefined;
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
          [n.name, n.protocol, n.transport, n.country, n.region, n.source_name, n.id]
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
    const query = logQuery.trim().toLowerCase();
    return logs.filter((entry) => (logFilter === "ALL" || logLevel(entry) === logFilter)
      && (!query || [entry.source, entry.subsystem, entry.component, entry.message, entry.msg,
        entry.route_action, entry.code, entry.domain].some(value => value?.toLowerCase().includes(query))));
  }, [logs, logFilter, logQuery]);

  const target = snapshot?.active_target;
  const selectedNodeId = target ? (target.kind === "node" ? target.node_id : null) : snapshot?.active_node_id;
  const activeNode = useMemo(
    () => nodes.find((n) => n.id === selectedNodeId) ?? null,
    [nodes, selectedNodeId],
  );

  const handleSelectTarget = async (target: RuleAction | null) => {
    setBusyAction("target");
    try {
      const next = await selectTarget(revision, target);
      applySnapshot(next);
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
        : await connectVpn(savedMode === "tun", false);
      applySnapshot(next);
    } catch (err) {
      showNotice("danger", `Ошибка переключения: ${formatError(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const handleToggleKillSwitch = async () => {
    const nextPolicy: ProtectionPolicy = {
      ...DEFAULT_PROTECTION,
      ...snapshot?.protection,
      kill_switch_enabled: !killSwitchOn,
    };
    setBusyAction("kill_switch");
    try {
      const next = await updateProtection(revision, nextPolicy);
      applySnapshot(next);
      setProtectionDraft(draft => ({ ...draft, kill_switch_enabled: next.protection.kill_switch_enabled }));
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
    if (!switchModal?.report?.compatible) return;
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

  const handlePingNodes = async (nodeId?: string) => {
    if (pinging !== null) return;
    setPinging(nodeId ?? "*");
    const requested = new Set(nodes);
    try {
      const res = await pingNodes(nodeId ? [nodeId] : null, 1500);
      const results = new Map(res.results.map((r) => [r.node_id, r]));
      if (nodeId && (res.throttled || !results.has(nodeId))) {
        showNotice("info", "Замер не выполнен. Повторите попытку позже.");
        return;
      }
      // A subscription refresh can replace a node while its TCP check is in flight.
      setNodes((prev) => prev.map((node) => {
        const result = results.get(node.id);
        if (!result || !requested.has(node)) return node;
        return { ...node, latency_ms: result.latency_ms, pingFailed: result.latency_ms === null };
      }));
      if (nodeId) return;
      const okCount = res.results.filter((r) => r.latency_ms !== null).length;
      showNotice(
        "info",
        `Пинг завершён: ответили ${okCount}/${res.results.length}${res.throttled > 0 ? ` (ограничено: ${res.throttled})` : ""}`,
      );
    } catch (err) {
      showNotice("danger", `Ошибка пинга: ${formatError(err)}`);
    } finally {
      setPinging(null);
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

  const saveManual = async (config: ManualConfig, changes: Changes) => {
    if (busyAction || config.revision !== revision) return;
    setBusyAction("manual");
    try {
      const next = await patchManual(config, changes);
      applySnapshot(next);
      setManualDrafts(prev => ({ ...prev, [config.engine]: undefined }));
      showNotice("success", "Ручные изменения сохранены");
    } catch (error) {
      showNotice("danger", formatError(error));
    } finally {
      setBusyAction(null);
    }
  };

  const handleSaveSettings = async (section: SaveGroup) => {
    setBusyAction(`save-${section}`);
    try {
      let next: ServiceSnapshot;
      if (section === "general" || section === "network") {
        // Both views edit VpnSettings. Save only the fields visible on this page.
        const { vpn } = await getSettings();
        const fields = section === "general"
          ? ["intercept_mode", "ipv6", "routing_enabled", "adblock_enabled"] as const
          : ["strict_route", "sniffer_enabled", "dns_hijack", "mixed_port", "tun_mtu", "log_level"] as const;
        const patch = Object.fromEntries(fields.map(key => [key, vpnDraft[key]]));
        next = await updateVpnSettings(revision, { ...vpn, ...patch });
      } else if (section === "protection") {
        next = await updateProtection(revision, protectionDraft);
      } else if (section === "qd") {
        next = await updateQdSettings(revision, qdDraft);
      } else {
        next = await updateAdvancedSettings(revision, advancedDraft);
      }
      applySnapshot(next);
      if (section === "general") setSavedMode(vpnDraft.intercept_mode);
      if (section === "protection") setProtectionDraft(next.protection);
      showNotice("success", "Настройки сохранены");
    } catch (err) {
      showNotice("danger", `Ошибка сохранения: ${formatError(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const activeCountry = activeNode && inferCountryCode(activeNode);
  const destination = activeNode?.name ?? (target?.kind === "direct" ? "DIRECT"
    : target?.kind === "group" ? target.group_id : target?.kind === "block" ? "BLOCK"
    : selectedNodeId ? "Узел недоступен" : "AUTO");
  const navigation = [
    { id: "network", label: "Сеть", icon: Globe },
    { id: "routes", label: "Маршруты", icon: Route },
    { id: "monitor", label: "Монитор", icon: Activity },
    { id: "settings", label: "Настройки", icon: SlidersHorizontal },
  ] as const;

  return (
    <div
      className="um-desktop"
      style={{
        display: "flex",
        flexDirection: "column",
        height: "100%",
        width: "100%",
        color: "var(--rk-fg-primary)",
        overflow: "hidden",
      }}
    >
      <div className="um-mast" data-connected={connected}>
        <header className="um-title" data-tauri-drag-region>
          <div className="um-brand" data-tauri-drag-region>
            <img src="/ray-mark.svg" width="22" height="22" draggable={false} alt="" />
            umiray
          </div>
          <span className="um-divider" />
          <Popover side="bottom" align="start" offset={5} hasPopup="dialog" trigger={(props) => (
            <button {...props} type="button" className="um-feature um-mcp" data-enabled={mcpOn}
              title={mcpOn ? "Локальный MCP включён" : "Локальный MCP выключен"} aria-label={mcpOn ? "MCP включён" : "MCP выключен"}>
              <Unplug size={15} />
              <span aria-hidden="true">MCP</span>
            </button>
          )}>
            <div className="um-access">
              <Switch label="Локальный MCP" checked={mcpOn} disabled={!snapshot || !!busyAction} onCheckedChange={() => void handleToggleMcp()} />
              <p>Разрешить AI-клиентам менять настройки и маршруты через локальную службу.</p>
              <small>rev {revision}</small>
            </div>
          </Popover>
          <button type="button" className="um-feature um-kill" data-enabled={killSwitchOn}
            aria-label="Kill Switch" aria-pressed={killSwitchOn}
            title={killSwitchOn ? "Выключить Kill Switch" : "Включить Kill Switch"}
            disabled={!!busyAction || !snapshot?.protection} onClick={() => void handleToggleKillSwitch()}>
            {killSwitchOn ? <ShieldCheck size={16} /> : <Shield size={16} />}
            <span aria-hidden="true">Kill Switch</span>
          </button>
          <button type="button" onClick={() => setImportOpen(true)} title="Импорт подписки" aria-label="Импорт подписки"><Plus size={16} /></button>
          <span className="um-divider" />
          <button type="button" onClick={() => void windowMinimize()} title="Свернуть" aria-label="Свернуть"><Minus size={13} /></button>
          <button type="button" onClick={() => void windowToggleMaximize()} title="Развернуть" aria-label="Развернуть"><Square size={11} /></button>
          <button type="button" onClick={() => void windowClose()} title="Закрыть" aria-label="Закрыть окно"><X size={14} /></button>
        </header>
        <section className="um-connection" aria-label="Подключение">
          <PowerButton variant="tile" state={busyAction === "power" ? "pending" : connected ? "on" : "off"}
            disabled={!!busyAction} onClick={() => void handleTogglePower()}
            aria-label={connected ? "Отключиться" : "Подключиться"} />
          <div className="um-summary" role="status" title={`rev ${revision}`}>
            <div className="um-state"><strong>{serviceOffline ? "Служба недоступна" :
              busyAction === "power" ? connected ? "Отключение…" : "Подключение…" : connected ? "Подключено" : "Отключено"}</strong>
              {!serviceOffline && <small>{{"tun":"TUN", "local-proxy":"Локальный прокси", "system-proxy":"Системный прокси"}[savedMode]}</small>}
            </div>
            <div>
              {activeCountry ? <FlagSvg code={activeCountry} /> : <Globe size={13} />}
              <span>{stripLeadingFlagEmoji(destination)}</span>
              {activeNode && <small>{activeNode.protocol}</small>}
              {typeof activeNode?.latency_ms === "number" && <small style={{color: latencyTone(activeNode.latency_ms)}}>{activeNode.latency_ms} мс</small>}
            </div>
          </div>
          <div className="um-engine">
            <Cpu size={15} />
            <Select size="sm" variant="ghost" popup="custom" fitContent aria-label="Выбор ядра"
              value={activeEngine} disabled={!!busyAction}
              onChange={(event) => void handleOpenEngineSwitch(event.target.value as EngineKind)}>
              {activeEngine === "qd" && <option value="qd">QD</option>}
              {ENGINES.map((engine) => <option key={engine.id} value={engine.id}>{engine.label}</option>)}
            </Select>
          </div>
        </section>
      </div>

      {/* Main Content */}
      <main className="um-content" key={tab} style={{ padding: "12px 20px", display: "flex", flexDirection: "column" }}>
        {tab === "network" ? (
          <div className="um-directory-layout" style={{ gap: 12 }}>
            <div className="um-tools">
              <div className="um-views">
                <button type="button" aria-pressed={networkSubTab === "nodes"} onClick={() => setNetworkSubTab("nodes")}>Узлы <span>{nodes.length}</span></button>
                <button type="button" aria-pressed={networkSubTab === "sources"} onClick={() => setNetworkSubTab("sources")}>Источники <span>{sources.length}</span></button>
              </div>
              {networkSubTab === "nodes" && <>
                <label className="um-search">
                  <Search size={14} />
                  <input type="search" value={search} onChange={(e) => setSearch(e.target.value)}
                    aria-label="Поиск узлов" placeholder="Поиск…" />
                </label>
                <button type="button" onClick={() => void handlePingNodes()} disabled={!!busyAction || pinging !== null || !nodes.length}
                  title="Замерить задержку узлов" aria-label="Замерить задержку узлов">
                  {pinging === "*" ? <Loader2 size={16} className="animate-spin" /> : <Gauge size={16} />}
                </button>
              </>}
              <button type="button" onClick={() => setPrivacyHidden(!privacyHidden)}
                title={privacyHidden ? "Показать адреса" : "Скрыть адреса"}
                aria-label={privacyHidden ? "Показать адреса" : "Скрыть адреса"}>
                {privacyHidden ? <EyeOff size={16} /> : <Eye size={16} />}
              </button>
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
            <div className="um-targets" role="group" aria-label="Выход">
              <button type="button" aria-pressed={!target && !selectedNodeId} disabled={!!busyAction} onClick={() => void handleSelectTarget(null)}>
                <Globe size={14} /> AUTO
              </button>
              <button type="button" aria-pressed={target?.kind === "direct"} disabled={!!busyAction} onClick={() => void handleSelectTarget({ kind: "direct" })}>
                <ArrowUpRight size={15} /> DIRECT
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
                <div className="um-servers">
                  {filteredNodes.map((node) => {
                    const selected = node.id === selectedNodeId;
                    const supported = node.supported !== false && node.compatible !== false;
                    const country = inferCountryCode(node);
                    const name = stripLeadingFlagEmoji(node.name || node.display_name || node.id);
                    const details = [
                      node.protocol.toUpperCase(),
                      node.transport?.toUpperCase(),
                      !privacyHidden && (node.endpoint || node.port),
                    ].filter(Boolean).join(" · ");
                    return (
                      <div key={node.id} className="um-server" data-selected={selected}>
                        <button
                          className="um-choose"
                          type="button"
                          aria-pressed={selected}
                          disabled={!!busyAction || !supported}
                          title={supported ? name : "Узел несовместим с текущим ядром"}
                          onClick={() => void handleSelectTarget({ kind: "node", node_id: node.id })}
                        >
                          {country ? <FlagSvg code={country} className="um-flag" /> : <Globe size={20} />}
                          <span className="um-host">
                            <span>{name}</span>
                            <small>{details}</small>
                          </span>
                          {selected && <Check size={16} color="var(--rk-primary)" />}
                          {!supported && <AlertTriangle size={14} color="var(--rk-warning)" />}
                        </button>
                        <NodeLatency
                          name={name}
                          ms={node.latency_ms}
                          failed={node.pingFailed === true}
                          pending={pinging === node.id}
                          disabled={!!busyAction || pinging !== null}
                          onMeasure={() => void handlePingNodes(node.id)}
                        />
                      </div>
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
          <section className="um-page" aria-label="Маршруты">
            <div className="um-page-tools">
              <div className="um-views" role="group" aria-label="Ядро предпросмотра">
                {ENGINES.map((eng) => (
                  <button key={eng.id} type="button" aria-pressed={previewEngine === eng.id}
                    onClick={() => setPreviewEngine(eng.id)}>{eng.label}</button>
                ))}
              </div>
              <button type="button" className="um-refresh" disabled={routesLoading}
                onClick={() => void refreshRoutes(previewEngine)}>
                <RefreshCw size={14} className={routesLoading ? "animate-spin" : ""} /> Обновить
              </button>
            </div>
            {routesCompat ? (
              <div className="um-compat um-scroll">
                <div className="um-facts">
                  {routesCompat.compatible ? <CheckCircle2 size={16} color="var(--rk-success)" />
                    : <AlertTriangle size={16} color="var(--rk-warning)" />}
                  <strong>{routesCompat.compatible ? "Совместимо" : "Есть ограничения"}</strong>
                  <span>Подходящих узлов · {routesCompat.compatible_nodes ?? "—"}</span>
                  {!!routesCompat.degraded_groups_count && <span>Изменено групп · {routesCompat.degraded_groups_count}</span>}
                  {!!routesCompat.incompatible_nodes && <span>Несовместимо · {routesCompat.incompatible_nodes}</span>}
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

            <div className="um-preview">
              <div className="um-facts">
                <Lock size={13} />
                <strong>Предпросмотр конфигурации</strong>
                <span>Секреты скрыты</span>
                <span className="um-engine-name">{previewEngine}</span>
              </div>
              <pre className="um-mono um-scroll selectable">
                {routesLoading ? "Подготовка…" : configText || "Конфигурация недоступна."}
              </pre>
            </div>
          </section>
        ) : null}

        {tab === "monitor" ? (
          <section className="um-page" aria-label="Монитор">
            <div className="um-page-tools">
              <div className="um-views" role="group" aria-label="Уровень журнала">
                {(["ALL", "DEBUG", "INFO", "WARN", "ERROR"] as const).map((lvl) => (
                  <button key={lvl} type="button" aria-pressed={logFilter === lvl}
                    onClick={() => setLogFilter(lvl)}>{lvl === "ALL" ? "Все" : lvl}</button>
                ))}
              </div>
              <Select size="sm" variant="ghost" fitContent aria-label="Лимит записей"
                value={logLimit} onChange={(e) => setLogLimit(Number(e.target.value))}>
                {[50, 100, 200].map(limit => <option key={limit} value={limit}>{limit} строк</option>)}
              </Select>
              <button type="button" className="um-refresh" disabled={logsLoading}
                onClick={() => void refreshLogs(logLimit)}>
                <RefreshCw size={14} className={logsLoading ? "animate-spin" : ""} /> Обновить
              </button>
            </div>
            <div className="um-page-tools">
              <label className="um-search">
                <Search size={14} />
                <input type="search" value={logQuery} aria-label="Поиск по журналу"
                  placeholder="Поиск по журналу…" onChange={event => setLogQuery(event.target.value)} />
              </label>
              <small role="status">Показано {filteredLogs.length} из {logs.length}{logTotal > logs.length && ` · всего ${logTotal}`}</small>
            </div>
            <div className="um-journal um-scroll selectable">
              {filteredLogs.length === 0 ? (
                <div style={{ padding: 24, textAlign: "center", fontSize: "var(--rk-text-xs)", color: "var(--rk-fg-muted)" }}>
                  {logsLoading ? "Загрузка журнала..." : "Записей не найдено"}
                </div>
              ) : (
                <div className="um-mono" style={{ display: "flex", flexDirection: "column" }}>
                  {filteredLogs.map((entry, idx) => {
                    const lvl = logLevel(entry);
                    const sub = entry.subsystem ?? entry.component ?? entry.source ?? "core";
                    return (
                      <div className="um-event" key={entry.id ?? idx}>
                        <span className="um-num">{journalTime(entry)}</span>
                        <strong style={{ color: logLevelColor(lvl) }}>{lvl}</strong>
                        <div>
                          <div>{entry.message ?? entry.msg ?? entry.code ?? "—"}</div>
                          <small>{[sub, entry.route_action, entry.domain].filter(Boolean).join(" · ")}</small>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </section>
        ) : null}

        {tab === "settings" ? (
          <div style={{ display: "flex", flexDirection: "column", gap: 10, height: "100%", minHeight: 0 }}>
            <div className="um-page-tools">
              <div className="um-views" role="group" aria-label="Раздел настроек">
                {([
                  ["appearance", "Оформление"], ["client", "Клиент"], ["general", "Подключение"],
                  ["protection", "Защита"], ["advanced", "Расширенные"],
                ] as const).map(([id, label]) => (
                  <button key={id} type="button" aria-pressed={settingsTab === id}
                    onClick={() => setSettingsTab(id)}>{label}</button>
                ))}
              </div>
              {saveGroup && <button type="button" disabled={!!busyAction || !snapshot || outdated} style={btnPrimary}
                onClick={() => void handleSaveSettings(saveGroup)}>
                {busyAction === `save-${saveGroup}` ? <Loader2 size={14} className="animate-spin" /> : <Check size={14} />}
                Сохранить
              </button>}
            </div>
            {outdated && !editorEngine && <small className="um-hint">Профиль изменён извне. Перейдите в «Сеть» для обновления настроек.</small>}
            {settingsTab === "advanced" && (
              <div className="um-advanced-nav" role="group" aria-label="Расширенные настройки">
                {([["network", "Сеть"], ["dns", "DNS"], ["qd", "QD"],
                  ["mihomo", "Mihomo"], ["miray", "Miray"], ["sing-box", "sing-box"]] as const).map(([id, label], index) => (
                  <button type="button" key={id} aria-pressed={advancedPage === id} disabled={busyAction === "manual"}
                    onClick={() => setAdvancedPage(id)}>{index >= 3 && <Terminal size={13} />}{label}</button>
                ))}
              </div>
            )}
            {editorEngine ? (
              <ManualEditor engine={editorEngine} loaded={manual} revision={outdated ? externalRevision : revision}
                draft={manualDrafts[editorEngine]} live={connected ? activeEngine : null}
                change={draft => setManualDrafts(prev => ({ ...prev, [editorEngine]: draft }))}
                apply={saveManual} busy={!!busyAction} />
            ) : (
            <div key={settingsTab + advancedPage} className="um-preferences um-scroll">
              {settingsTab !== "client" && <div className="um-fields">
                {settingsTab === "appearance" ? (
                  <>
                    <DesktopAppearance />
                    {meta?.gpu && (
                      <label style={{ display: "grid", gap: 4, fontSize: 11, color: "var(--rk-fg-secondary)" }}>
                        Аппаратное ускорение
                        <select
                          aria-label="Аппаратное ускорение"
                          value={savedGpu ?? meta.gpu.mode}
                          disabled={savingGpu}
                          style={inputStyle}
                          onChange={async (event) => {
                            const mode = event.currentTarget.value as GpuMode;
                            setSavingGpu(true);
                            try {
                              await setGpuMode(mode);
                              setSavedGpu(mode);
                            } catch (err) {
                              showNotice("danger", `Не удалось сохранить режим ускорения: ${formatError(err)}`);
                            } finally {
                              setSavingGpu(false);
                            }
                          }}
                        >
                          <option value="auto">Авто</option>
                          <option value="on">Включено</option>
                          <option value="off">Выключено</option>
                        </select>
                        <span role="status">
                          {meta.gpu.software && "Сейчас используется программная отрисовка. "}
                          {savedGpu && savedGpu !== meta.gpu.mode
                            ? "Сохранено. Перезапустите интерфейс, чтобы применить настройку."
                            : "В режиме «Авто» после сбоя запуска следующий старт пройдёт без ускорения."}
                        </span>
                      </label>
                    )}
                    <small className="um-hint">Оформление применяется сразу на этом устройстве. Минимализм отключает градиенты и анимацию переходов.</small>
                  </>
                ) : null}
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
                        <option value="local-proxy">Локальный прокси</option>
                        <option value="system-proxy">Системный прокси</option>
                        <option value="tun">Туннель TUN</option>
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
                        Маршруты · применяются сразу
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
                  </>
                ) : null}
                {settingsTab === "advanced" && advancedPage === "network" ? (
                  <>
                    <ToggleRow
                      label="Строгая маршрутизация"
                      description="Отключается, когда файрволом управляет Kill Switch в режиме SingleOwner"
                      checked={vpnDraft.strict_route}
                      onChange={(v) => setVpnDraft((s) => ({ ...s, strict_route: v }))}
                    />
                    <ToggleRow
                      label="Определять домены"
                      description="Распознавать целевые домены по SNI/HTTP"
                      checked={vpnDraft.sniffer_enabled}
                      onChange={(v) => setVpnDraft((s) => ({ ...s, sniffer_enabled: v }))}
                    />
                    <ToggleRow
                      label="Перехватывать DNS"
                      description="Перехватывать DNS-запросы внутри туннеля"
                      checked={vpnDraft.dns_hijack}
                      onChange={(v) => setVpnDraft((s) => ({ ...s, dns_hijack: v }))}
                    />
                    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 10 }}>
                      <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11, color: "var(--rk-fg-secondary)" }}>
                        Порт прокси
                        <input
                          type="number"
                          value={vpnDraft.mixed_port}
                          onChange={(e) =>
                            setVpnDraft((s) => ({ ...s, mixed_port: Number(e.target.value) || DEFAULT_VPN.mixed_port }))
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
                        Уровень журнала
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

                {settingsTab === "advanced" && advancedPage === "qd" ? (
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

                {settingsTab === "advanced" && advancedPage === "dns" ? (
                  <>
                    <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11, color: "var(--rk-fg-secondary)" }}>
                      Режим DNS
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
                    <small className="um-hint">Общая настройка для Mihomo, Miray и sing-box. DNS для QD настраивается отдельно.</small>
                  </>
                ) : null}
              </div>}
              {settingsTab === "advanced" && (
                <ManualSummary loaded={manual} open={setAdvancedPage} drafts={manualDrafts} />
              )}
              {settingsTab === "client" && <>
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
                  disabled={!snapshot || !!busyAction}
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
              </>}
            </div>
            )}
          </div>
        ) : null}
      </main>

      <nav className="um-dock" aria-label="Навигация">
        <div>
          <span aria-hidden="true" style={{transform: `translateX(${navigation.findIndex(item => item.id === tab) * 100}%)`}} />
          {navigation.map(({id, label, icon: Icon}) => (
            <button key={id} type="button" onClick={() => setTab(id)} aria-current={tab === id ? "page" : undefined}>
              <Icon size={16} />{label}
            </button>
          ))}
        </div>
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
                      {switchModal.report?.degraded_groups_count ?? 0}
                    </div>
                    <div style={{ color: "var(--rk-fg-muted)" }}>Изменено групп</div>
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
                  disabled={!switchModal.report?.compatible || busyAction === "engine"}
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
