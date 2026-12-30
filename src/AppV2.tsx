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
import { type CSSProperties, type KeyboardEvent, memo, type ReactNode, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Checkbox, Popover, PowerButton, SegmentedControl, Select, Switch, useToast } from "rootik";
import { t } from "./i18n";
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
  JOURNAL_LIMIT_OPTIONS,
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
  previewDesktopClipboardImport,
  type RedactedNodeView,
  type RedactedSourceView,
  refreshAllSubscriptions,
  refreshSubscription,
  readClipboard,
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
import { clipboardPayloadHash, detectClipboardPayload } from "./sources/clipboardDetect";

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
          <button type="button" onClick={onClose} style={iconBtn} aria-label={t("Close", undefined, "ru")}>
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
  const label = pending ? t("Checking…", undefined, "ru") : measured ? t("{n} ms", { n: ms }, "ru") : failed ? t("No response", undefined, "ru") : t("Measure", undefined, "ru");
  const level = !measured ? 0 : ms < 60 ? 4 : ms < 100 ? 3 : ms < 140 ? 2 : 1;
  return (
    <button
      type="button"
      className="um-latency um-num"
      title={t("Measure TCP latency • {name}", { name }, "ru")}
      aria-label={t("Measure TCP latency • {name}{suffix}", { name, suffix: measured || failed || pending ? ` • ${label}` : "" }, "ru")}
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

const MAX_LOG_LIMIT = JOURNAL_LIMIT_OPTIONS[JOURNAL_LIMIT_OPTIONS.length - 1];
const LOG_LEVEL_FILTERS: readonly LogFilter[] = ["ALL", "DEBUG", "INFO", "WARN", "ERROR"];
const MAIN_TAB_IDS: readonly MainTab[] = ["network", "routes", "monitor", "settings"];
const NETWORK_SUB_TABS = ["nodes", "sources"] as const;
const ENGINE_TAB_IDS: readonly EngineKind[] = ENGINES.map((eng) => eng.id);
const SETTINGS_SUB_TABS: readonly SettingsSubTab[] = ["appearance", "client", "general", "protection", "advanced"];
const ADVANCED_PAGE_IDS: readonly AdvancedPage[] = ["network", "dns", "qd", "mihomo", "miray", "sing-box"];

function handleTabKeyDown<T extends string>(
  event: KeyboardEvent<HTMLButtonElement>,
  items: readonly T[],
  current: T,
  onSelect: (next: T) => void,
) {
  const idx = items.indexOf(current);
  if (idx < 0 || items.length === 0) return;
  let nextIdx: number | null = null;
  if (event.key === "ArrowRight") nextIdx = (idx + 1) % items.length;
  else if (event.key === "ArrowLeft") nextIdx = (idx - 1 + items.length) % items.length;
  else if (event.key === "Home") nextIdx = 0;
  else if (event.key === "End") nextIdx = items.length - 1;
  if (nextIdx === null) return;
  event.preventDefault();
  onSelect(items[nextIdx]);
  const tablist = event.currentTarget.closest('[role="tablist"]');
  const tabs = tablist?.querySelectorAll<HTMLButtonElement>('[role="tab"]');
  tabs?.[nextIdx]?.focus();
}

function journalEntryKey(entry: JournalEntry, idx: number): string {
  if (entry.id !== undefined) return `id-${entry.id}`;
  if (entry.seq !== undefined) return `seq-${entry.seq}`;
  return `row-${entry.timestamp_ms ?? entry.timestamp ?? entry.ts ?? "na"}-${idx}`;
}

function isSameJournalEntry(a: JournalEntry, b: JournalEntry): boolean {
  return a.id === b.id
    && a.seq === b.seq
    && a.timestamp === b.timestamp
    && a.timestamp_ms === b.timestamp_ms
    && a.level === b.level
    && a.severity === b.severity
    && a.message === b.message
    && a.msg === b.msg
    && a.code === b.code
    && a.source === b.source
    && a.subsystem === b.subsystem
    && a.component === b.component
    && a.route_action === b.route_action
    && a.domain === b.domain;
}

const JournalRow = memo(function JournalRow({ entry }: { entry: JournalEntry }) {
  const lvl = logLevel(entry);
  const sub = entry.subsystem ?? entry.component ?? entry.source ?? "core";
  return (
    <div className="um-event">
      <span className="um-num">{journalTime(entry)}</span>
      <strong style={{ color: logLevelColor(lvl) }}>{lvl}</strong>
      <div>
        <div>{entry.message ?? entry.msg ?? entry.code ?? "—"}</div>
        <small>{[sub, entry.route_action, entry.domain].filter(Boolean).join(" · ")}</small>
      </div>
    </div>
  );
});

function DesktopAppearance() {
  const { value, change } = useAppearance();
  return (
    <div className="um-appearance">
      <span>{t("Appearance", undefined, "ru")}</span>
      <SegmentedControl<"dark" | "light">
        aria-label={t("Theme", undefined, "ru")}
        value={value.mode}
        options={[
          { value: "dark", label: t("Dark", undefined, "ru"), icon: <Moon /> },
          { value: "light", label: t("Light", undefined, "ru"), icon: <Sun /> },
        ]}
        onValueChange={(mode) => change({ mode })}
      />
      <Checkbox
        label={t("Minimalism", undefined, "ru")}
        checked={value.clarity === "minimal"}
        onCheckedChange={(minimal) => change({ clarity: minimal ? "minimal" : "rich" })}
      />
    </div>
  );
}

const clipboardNodePlurals = new Intl.PluralRules("ru");

function clipboardConfigBadge(type: string, count: number): string {
  const values = { type, count };
  switch (clipboardNodePlurals.select(count)) {
    case "one":
      return t("Pasted from clipboard: {type} · {count} node", values, "ru");
    case "few":
      return t("Pasted from clipboard: {type} · {count} nodes (few)", values, "ru");
    default:
      return t("Pasted from clipboard: {type} · {count} nodes", values, "ru");
  }
}

function importErrorMessage(error: unknown): string {
  switch (error) {
    case "revision_conflict":
    case "subscription_import_conflict":
      return t("Import conflict", undefined, "ru");
    case "subscription_fetch_failed":
      return t("Could not load subscription", undefined, "ru");
    default:
      return t("Could not import subscription", undefined, "ru");
  }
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
  const privacyHiddenRef = useRef(privacyHidden);
  useLayoutEffect(() => {
    privacyHiddenRef.current = privacyHidden;
  }, [privacyHidden]);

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
  const [busyAction, setBusyActionState] = useState<string | null>(null);
  const busyActionRef = useRef<string | null>(null);
  const setBusyAction = useCallback((action: string | null) => {
    busyActionRef.current = action;
    setBusyActionState(action);
  }, []);
  const { toast } = useToast();
  // Import modal
  const [importOpen, setImportOpen] = useState(false);
  const [importName, setImportName] = useState("");
  const [importUrl, setImportUrl] = useState("");
  const [importPayload, setImportPayload] = useState("");
  const [importPrefillBadge, setImportPrefillBadge] = useState("");
  const lastAutoConsumedClipboardHash = useRef<string | null>(null);
  const clipboardImportInFlightRef = useRef(false);
  const importOpenRequest = useRef(0);
  const importOpenRef = useRef(false);
  const importFieldsEmptyRef = useRef(true);
  const importSubmitRef = useRef<HTMLButtonElement>(null);
  const setImportModalOpen = useCallback((open: boolean) => {
    importOpenRef.current = open;
    setImportOpen(open);
  }, []);

  useLayoutEffect(() => {
    importFieldsEmptyRef.current = !(importName || importUrl || importPayload);
  }, [importName, importUrl, importPayload]);

  useLayoutEffect(() => {
    if (importOpen && importPrefillBadge) importSubmitRef.current?.focus();
  }, [importOpen, importPrefillBadge]);

  useEffect(() => () => {
    ++importOpenRequest.current;
  }, []);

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
  const journalRef = useRef<HTMLDivElement | null>(null);
  const pendingScrollTopRef = useRef<number | null>(null);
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
        showNotice("danger", t("Preview error: {error}", { error: formatError(err) }, "ru"));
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
        setLogs((prev) => {
          if (prev.length === 0) return entries;
          const prevById = new Map<string | number, JournalEntry>();
          for (const item of prev) {
            if (item.id !== undefined) prevById.set(item.id, item);
          }
          let changed = prev.length !== entries.length;
          const merged = entries.map((item, idx) => {
            const match = item.id !== undefined ? prevById.get(item.id) : prev[idx];
            if (match && isSameJournalEntry(match, item)) return match;
            changed = true;
            return item;
          });
          return changed ? merged : prev;
        });
        setLogTotal(page.total_matched ?? page.total ?? entries.length);
      } catch (err) {
        if (request !== logRequest.current) return;
        showNotice("danger", t("Log error: {error}", { error: formatError(err) }, "ru"));
      } finally {
        if (request === logRequest.current) setLogsLoading(false);
      }
    },
    [logLimit, showNotice],
  );

  useEffect(() => {
    if (pendingScrollTopRef.current !== null && journalRef.current) {
      journalRef.current.scrollTop = pendingScrollTopRef.current;
      pendingScrollTopRef.current = null;
    }
  }, [logs]);

  const nextLogLimit = JOURNAL_LIMIT_OPTIONS.find((limit) => limit > logLimit);
  const handleLoadMoreLogs = () => {
    if (!nextLogLimit || logsLoading) return;
    pendingScrollTopRef.current = journalRef.current?.scrollTop ?? 0;
    setLogLimit(nextLogLimit);
  };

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
    splash.step(t("connecting to umiray-service", undefined, "ru"));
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
            showNotice("info", t("Profile changed externally. Open the Network tab to refresh settings.", undefined, "ru"));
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
  const revisionRef = useRef(revision);
  useLayoutEffect(() => {
    revisionRef.current = revision;
  }, [revision]);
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
      showNotice("danger", t("Exit selection error: {error}", { error: formatError(err) }, "ru"));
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
        t("Migrated from 1.x: sources +{sources}, nodes +{nodes}, rules +{rules}", { sources: report.sources_imported, nodes: report.nodes_added, rules: report.rules_added }, "ru"),
      );
    } catch (err) {
      showNotice("danger", t("1.x migration error: {error}", { error: formatError(err) }, "ru"));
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
      showNotice("danger", t("Toggle error: {error}", { error: formatError(err) }, "ru"));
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
      showNotice("danger", t("Failed to change Kill Switch: {error}", { error: formatError(err) }, "ru"));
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
      showNotice("danger", t("MCP error: {error}", { error: formatError(err) }, "ru"));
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
      showNotice("success", t("Engine switched to {target}", { target }, "ru"));
      if (tab === "routes") void refreshRoutes(target);
    } catch (err) {
      showNotice("danger", t("Engine switch error: {error}", { error: formatError(err) }, "ru"));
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
        showNotice("info", t("Measurement failed. Please try again later.", undefined, "ru"));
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
        t("Ping finished: {ok}/{total}{throttled}", { ok: okCount, total: res.results.length, throttled: res.throttled > 0 ? t(" (throttled: {count})", { count: res.throttled }, "ru") : "" }, "ru"),
      );
    } catch (err) {
      showNotice("danger", t("Ping error: {error}", { error: formatError(err) }, "ru"));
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
          ? t("Subscription is up to date (304, {transport})", { transport: res.transport }, "ru")
          : t("Updated ({transport}): +{added} / ~{updated} / -{removed}", { transport: res.transport, added: res.added, updated: res.updated, removed: res.removed }, "ru"),
      );
    } catch (err) {
      showNotice("danger", t("Refresh error: {error}", { error: formatError(err) }, "ru"));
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
        showNotice("danger", t("Updated: {refreshed}, 304: {notModified}, errors: {failed}", { refreshed: res.refreshed, notModified: res.not_modified, failed: res.failed.length }, "ru"));
      } else {
        showNotice("success", t("Subscriptions checked: {refreshed} updated, {notModified} up to date", { refreshed: res.refreshed, notModified: res.not_modified }, "ru"));
      }
    } catch (err) {
      showNotice("danger", t("Subscription refresh error: {error}", { error: formatError(err) }, "ru"));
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
      showNotice("success", t("Core {engine} {version} installed (SHA-256 OK)", { engine, version: installed.version }, "ru"));
    } catch (err) {
      showNotice("danger", t("Install error for {engine}: {error}", { engine, error: formatError(err) }, "ru"));
    } finally {
      setBusyAction(null);
    }
  };

  const handleExportBackup = async () => {
    if (backupPassword.length < 4) {
      showNotice("danger", t("Enter a password for .umiray-backup (at least 4 characters)", undefined, "ru"));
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
      showNotice("success", t("Encrypted .umiray-backup saved (Argon2id + XChaCha20Poly1305)", undefined, "ru"));
    } catch (err) {
      showNotice("danger", t("Backup export error: {error}", { error: formatError(err) }, "ru"));
    } finally {
      setBusyAction(null);
    }
  };

  const handleImportBackupFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    if (backupPassword.length < 4) {
      showNotice("danger", t("Enter the .umiray-backup password first", undefined, "ru"));
      return;
    }
    setBusyAction("backup-import");
    try {
      const text = await file.text();
      const next = await importEncryptedBackup(revision, backupPassword, text);
      applySnapshot(next);
      await refreshNodes();
      await refreshSettings();
      showNotice("success", t("Profile restored from .umiray-backup", undefined, "ru"));
    } catch (err) {
      showNotice("danger", t("Backup import error: {error}", { error: formatError(err) }, "ru"));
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
      showNotice("info", t("Source deleted", undefined, "ru"));
    } catch (err) {
      showNotice("danger", t("Delete error: {error}", { error: formatError(err) }, "ru"));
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
      showNotice("success", t("Routing preset applied", undefined, "ru"));
    } catch (err) {
      showNotice("danger", t("Preset error: {error}", { error: formatError(err) }, "ru"));
    } finally {
      setBusyAction(null);
    }
  };

  const openImportModal = () => {
    const request = ++importOpenRequest.current;
    setImportModalOpen(true);
    setImportPrefillBadge("");
    const canPrefill = () => request === importOpenRequest.current
      && importOpenRef.current && importFieldsEmptyRef.current;
    if (!canPrefill()) return;
    void (async () => {
      try {
        const text = await readClipboard({ automatic: true });
        if (!canPrefill()) return;
        const detected = detectClipboardPayload(text);
        if (!detected) {
          lastAutoConsumedClipboardHash.current = null;
          return;
        }
        const hash = await clipboardPayloadHash(text);
        if (!canPrefill() || hash === lastAutoConsumedClipboardHash.current) return;
        lastAutoConsumedClipboardHash.current = hash;
        const preview = await previewDesktopClipboardImport(text.trim());
        if (!canPrefill()) return;
        if (preview.kind === "invalid" || preview.new_count <= 0) return;
        setImportName(detected.suggestedName);
        if (detected.kind === "url") setImportUrl(text.trim());
        else setImportPayload(text.trim());
        setImportPrefillBadge(detected.kind === "url"
          ? t("Pasted from clipboard", undefined, "ru")
          : clipboardConfigBadge(detected.configType ?? "VPN", preview.new_count));
      } catch {
        // Clipboard read errors can include platform details; keep the empty form quiet.
      }
    })();
  };

  const clearImportDraft = () => {
    setImportName("");
    setImportUrl("");
    setImportPayload("");
    setImportPrefillBadge("");
  };

  const closeImportModal = () => {
    ++importOpenRequest.current;
    if (importPrefillBadge) clearImportDraft();
    setImportModalOpen(false);
  };

  const editImportField = (setValue: (value: string) => void, value: string) => {
    ++importOpenRequest.current;
    setImportPrefillBadge("");
    setValue(value);
  };

  const showImportResult = useCallback((result: {
    added: number;
    skippedExisting?: number;
    conflict?: boolean;
    subscription?: { name: string; transport: string };
  }) => {
    const { added, skippedExisting, conflict, subscription } = result;
    if (conflict) {
      showNotice("danger", t("Import conflict", undefined, "ru"));
    } else if (added === 0) {
      showNotice("info", skippedExisting
        ? t("Already added earlier", undefined, "ru")
        : t("Added nodes: +{count}", { count: added }, "ru"));
    } else if (privacyHiddenRef.current) {
      showNotice("success", t("Added nodes: +{count}", { count: added }, "ru"));
    } else if (subscription) {
      showNotice("success", t("Subscription \"{name}\" loaded ({transport}): +{added} nodes", {
        ...subscription, added,
      }, "ru"));
    } else {
      showNotice("success", t("Added nodes: +{count} ({existing} already existed)", {
        count: added, existing: skippedExisting ?? 0,
      }, "ru"));
    }
  }, [showNotice]);

  const writeSubscriptionImport = useCallback(async (url: string, payload: string, name: string) => {
    const sourceId = `src-${Date.now().toString(36)}`;
    if (!payload) {
      const result = await fetchSubscriptionUrl(revisionRef.current, sourceId, name, url);
      applySnapshot(result.snapshot);
      await refreshNodes().catch(() => undefined);
      showImportResult({ added: result.added, subscription: { name, transport: result.transport } });
    } else {
      const result = await importSubscription({
        expectedRevision: revisionRef.current,
        sourceId,
        sourceName: name,
        sourceUrl: url || null,
        rawPayload: payload,
        deduplicateExistingNodes: !url && detectClipboardPayload(payload) !== null,
      });
      applySnapshot(result);
      await refreshNodes().catch(() => undefined);
      showImportResult({
        added: result.added ?? 0,
        skippedExisting: result.skipped_existing,
        conflict: result.conflict,
      });
      return !result.conflict;
    }
    return true;
  }, [applySnapshot, refreshNodes, showImportResult]);

  useEffect(() => {
    let timer: number | undefined;
    let disposed = false;
    const cancelFallback = () => {
      window.clearTimeout(timer);
      timer = undefined;
    };
    const isEditable = (target: EventTarget | null) =>
      target instanceof Element && (
        (target instanceof HTMLElement && target.isContentEditable)
        || !!target.closest('input, textarea, select, [contenteditable=""], [contenteditable="true"], [contenteditable="plaintext-only"], [data-manual-editor]')
      );
    const canImport = (target: EventTarget | null) =>
      !disposed && document.hasFocus() && !importOpenRef.current && !busyActionRef.current
      && !isEditable(target) && !isEditable(document.activeElement);

    const processGlobalClipboard = async (target: EventTarget | null, eventText?: string) => {
      if (!canImport(target) || clipboardImportInFlightRef.current) return;
      clipboardImportInFlightRef.current = true;
      let ownsBusyAction = false;
      let retryUrl = "";
      let sourceName = "";
      try {
        const text = eventText ?? await readClipboard({ automatic: true });
        if (!canImport(target)) return;
        const detected = detectClipboardPayload(text);
        if (!detected) {
          lastAutoConsumedClipboardHash.current = null;
          return;
        }
        const hash = await clipboardPayloadHash(text);
        if (!canImport(target)) return;
        lastAutoConsumedClipboardHash.current = hash;
        const raw = text.trim();
        const preview = await previewDesktopClipboardImport(raw);
        if (!canImport(target)) return;
        if (preview.kind === "invalid") return;
        if (preview.new_count <= 0) {
          showNotice("info", t("Already added earlier", undefined, "ru"));
          return;
        }
        retryUrl = detected.kind === "url" ? raw : "";
        sourceName = detected.suggestedName || t("Subscription", undefined, "ru");
        ownsBusyAction = true;
        setBusyAction("import");
        await writeSubscriptionImport(retryUrl, retryUrl ? "" : raw, sourceName);
      } catch (error) {
        if (disposed || !ownsBusyAction) return;
        if (error === "duplicate_subscription_url") {
          showNotice("info", t("Already added earlier", undefined, "ru"));
        } else if (retryUrl && (error === "subscription_fetch_failed" || error === "import_failed")) {
          toast({
            id: "clipboard-url-import-error",
            tone: "danger",
            duration: 8500,
            title: <span className="um-toast">
              <span className="um-toast-icon"><AlertTriangle size={18} aria-hidden="true" /></span>
              <span className="um-toast-text">{importErrorMessage(error)}</span>
              <button type="button" className="um-toast-action" onClick={() => {
                if (importOpenRef.current || busyActionRef.current) return;
                ++importOpenRequest.current;
                if (importFieldsEmptyRef.current) {
                  setImportName(sourceName);
                  setImportUrl(retryUrl);
                  setImportPrefillBadge(t("Pasted from clipboard", undefined, "ru"));
                }
                setImportModalOpen(true);
              }}>{t("Open form", undefined, "ru")}</button>
            </span>,
          });
        } else {
          showNotice("danger", importErrorMessage(error));
        }
      } finally {
        if (ownsBusyAction && busyActionRef.current === "import") setBusyAction(null);
        clipboardImportInFlightRef.current = false;
      }
    };

    const onPaste = (event: ClipboardEvent) => {
      cancelFallback();
      if (event.defaultPrevented) return;
      void processGlobalClipboard(event.target, event.clipboardData?.getData("text/plain"));
    };
    const onKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.defaultPrevented || event.repeat || !(event.ctrlKey || event.metaKey)
        || event.key.toLowerCase() !== "v" || !canImport(event.target)
        || clipboardImportInFlightRef.current) return;
      cancelFallback();
      timer = window.setTimeout(() => {
        timer = undefined;
        void processGlobalClipboard(event.target);
      }, 60);
    };
    window.addEventListener("paste", onPaste);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      disposed = true;
      cancelFallback();
      window.removeEventListener("paste", onPaste);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [setBusyAction, setImportModalOpen, showNotice, toast, writeSubscriptionImport]);

  const handleImportSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (busyActionRef.current) return;
    const trimmedUrl = importUrl.trim();
    const trimmedPayload = importPayload.trim();
    if (!trimmedPayload && !trimmedUrl) {
      showNotice("danger", t("Enter an HTTPS subscription URL or paste links manually", undefined, "ru"));
      return;
    }
    const request = ++importOpenRequest.current;
    const name = importName.trim() || t("Subscription", undefined, "ru");
    setBusyAction("import");
    try {
      const imported = await writeSubscriptionImport(trimmedUrl, trimmedPayload, name);
      if (imported && request === importOpenRequest.current) {
        setImportModalOpen(false);
        clearImportDraft();
      }
    } catch (error) {
      if (error === "duplicate_subscription_url") {
        showNotice("info", t("Already added earlier", undefined, "ru"));
      } else {
        showNotice("danger", importErrorMessage(error));
      }
    } finally {
      if (busyActionRef.current === "import") setBusyAction(null);
    }
  };

  const saveManual = async (config: ManualConfig, changes: Changes) => {
    if (busyAction || config.revision !== revision) return;
    setBusyAction("manual");
    try {
      const next = await patchManual(config, changes);
      applySnapshot(next);
      setManualDrafts(prev => ({ ...prev, [config.engine]: undefined }));
      showNotice("success", t("Manual overrides saved", undefined, "ru"));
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
      showNotice("success", t("Settings saved", undefined, "ru"));
    } catch (err) {
      showNotice("danger", t("Save error: {error}", { error: formatError(err) }, "ru"));
    } finally {
      setBusyAction(null);
    }
  };

  const activeCountry = activeNode && inferCountryCode(activeNode);
  const destination = activeNode?.name ?? (target?.kind === "direct" ? "DIRECT"
    : target?.kind === "group" ? target.group_id : target?.kind === "block" ? "BLOCK"
    : selectedNodeId ? t("Node unavailable", undefined, "ru") : "AUTO");
  const navigation = [
    { id: "network", label: t("Network", undefined, "ru"), icon: Globe },
    { id: "routes", label: t("Routes", undefined, "ru"), icon: Route },
    { id: "monitor", label: t("Monitor", undefined, "ru"), icon: Activity },
    { id: "settings", label: t("Settings", undefined, "ru"), icon: SlidersHorizontal },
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
              title={mcpOn ? t("Local MCP enabled", undefined, "ru") : t("Local MCP disabled", undefined, "ru")} aria-label={mcpOn ? t("MCP enabled", undefined, "ru") : t("MCP disabled", undefined, "ru")}>
              <Unplug size={15} />
              <span aria-hidden="true">MCP</span>
            </button>
          )}>
            <div className="um-access">
              <Switch label={t("Local MCP", undefined, "ru")} checked={mcpOn} disabled={!snapshot || !!busyAction} onCheckedChange={() => void handleToggleMcp()} />
              <p>{t("Allow AI clients to modify settings and routes via the local service.", undefined, "ru")}</p>
              <small>rev {revision}</small>
            </div>
          </Popover>
          <button type="button" className="um-feature um-kill" data-enabled={killSwitchOn}
            aria-label="Kill Switch" aria-pressed={killSwitchOn}
            title={killSwitchOn ? t("Turn off Kill Switch", undefined, "ru") : t("Enable Kill Switch", undefined, "ru")}
            disabled={!!busyAction || !snapshot?.protection} onClick={() => void handleToggleKillSwitch()}>
            {killSwitchOn ? <ShieldCheck size={16} /> : <Shield size={16} />}
            <span aria-hidden="true">Kill Switch</span>
          </button>
          <button type="button" onClick={openImportModal} title={t("Import subscription", undefined, "ru")} aria-label={t("Import subscription", undefined, "ru")}><Plus size={16} /></button>
          <span className="um-divider" />
          <button type="button" onClick={() => void windowMinimize()} title={t("Minimize", undefined, "ru")} aria-label={t("Minimize", undefined, "ru")}><Minus size={13} /></button>
          <button type="button" onClick={() => void windowToggleMaximize()} title={t("Maximize", undefined, "ru")} aria-label={t("Maximize", undefined, "ru")}><Square size={11} /></button>
          <button type="button" onClick={() => void windowClose()} title={t("Close", undefined, "ru")} aria-label={t("Close window", undefined, "ru")}><X size={14} /></button>
        </header>
        <section className="um-connection" aria-label={t("Connection", undefined, "ru")}>
          <PowerButton variant="tile" state={busyAction === "power" ? "pending" : connected ? "on" : "off"}
            disabled={!!busyAction} onClick={() => void handleTogglePower()}
            aria-label={connected ? t("Disconnect now", undefined, "ru") : t("Connect", undefined, "ru")} />
          <div className="um-summary" role="status" title={`rev ${revision}`}>
            <div className="um-state"><strong>{serviceOffline ? t("Service unavailable", undefined, "ru") :
              busyAction === "power" ? connected ? t("Disconnecting…", undefined, "ru") : t("Connecting…", undefined, "ru") : connected ? t("Connected status", undefined, "ru") : t("Disabled", undefined, "ru")}</strong>
              {!serviceOffline && <small>{{"tun":"TUN", "local-proxy":t("Local proxy", undefined, "ru"), "system-proxy":t("System proxy", undefined, "ru")}[savedMode]}</small>}
            </div>
            <div>
              {activeCountry ? <FlagSvg code={activeCountry} /> : <Globe size={13} />}
              <span>{stripLeadingFlagEmoji(destination)}</span>
              {activeNode && <small>{activeNode.protocol}</small>}
              {typeof activeNode?.latency_ms === "number" && <small style={{color: latencyTone(activeNode.latency_ms)}}>{activeNode.latency_ms} {t("ms", undefined, "ru")}</small>}
            </div>
          </div>
          <div className="um-engine">
            <Cpu size={15} />
            <Select size="sm" variant="ghost" popup="custom" fitContent aria-label={t("Select core", undefined, "ru")}
              value={activeEngine} disabled={!!busyAction}
              onChange={(event) => void handleOpenEngineSwitch(event.target.value as EngineKind)}>
              {activeEngine === "qd" && <option value="qd">QD</option>}
              {ENGINES.map((engine) => <option key={engine.id} value={engine.id}>{engine.label}</option>)}
            </Select>
          </div>
        </section>
      </div>

      {/* Main Content */}
      <main className="um-content" key={tab} style={{ padding: "12px 20px", display: "flex", flexDirection: "column", minWidth: 0, overflowX: "hidden" }}>
        {tab === "network" ? (
          <div className="um-directory-layout" style={{ gap: 12, minWidth: 0 }}>
            <div className="um-tools">
              <div className="um-views" role="tablist" aria-label={t("Network", undefined, "ru")}>
                <button type="button" role="tab" aria-selected={networkSubTab === "nodes"} tabIndex={networkSubTab === "nodes" ? 0 : -1}
                  onKeyDown={(e) => handleTabKeyDown(e, NETWORK_SUB_TABS, networkSubTab, setNetworkSubTab)}
                  onClick={() => setNetworkSubTab("nodes")}>{t("Nodes", undefined, "ru")} <span>{nodes.length}</span></button>
                <button type="button" role="tab" aria-selected={networkSubTab === "sources"} tabIndex={networkSubTab === "sources" ? 0 : -1}
                  onKeyDown={(e) => handleTabKeyDown(e, NETWORK_SUB_TABS, networkSubTab, setNetworkSubTab)}
                  onClick={() => setNetworkSubTab("sources")}>{t("Sources", undefined, "ru")} <span>{sources.length}</span></button>
              </div>
              {networkSubTab === "nodes" && <>
                <label className="um-search">
                  <Search size={14} />
                  <input type="search" value={search} onChange={(e) => setSearch(e.target.value)}
                    aria-label={t("Node search", undefined, "ru")} placeholder={t("Search...", undefined, "ru")} />
                </label>
                <button type="button" onClick={() => void handlePingNodes()} disabled={!!busyAction || pinging !== null || !nodes.length}
                  title={t("Measure node latency", undefined, "ru")} aria-label={t("Measure node latency", undefined, "ru")}>
                  {pinging === "*" ? <Loader2 size={16} className="animate-spin" /> : <Gauge size={16} />}
                </button>
              </>}
              <button type="button" onClick={() => {
                  privacyHiddenRef.current = !privacyHiddenRef.current;
                  setPrivacyHidden(privacyHiddenRef.current);
                }}
                title={privacyHidden ? t("Show addresses", undefined, "ru") : t("Hide addresses", undefined, "ru")}
                aria-label={privacyHidden ? t("Show addresses", undefined, "ru") : t("Hide addresses", undefined, "ru")}>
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
                  <span>{t("Refresh all", undefined, "ru")}</span>
                </button>
              ) : null}
            </div>

            {networkSubTab === "sources" ? (
              <div className="um-directory" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {sources.length === 0 ? (
                  <div style={{ ...cardStyle, padding: 24, textAlign: "center", fontSize: "var(--rk-text-xs)", color: "var(--rk-fg-secondary)" }}>
                    {t("No subscription sources yet. Click \"+\" or Import to add an HTTPS URL or links.", undefined, "ru")}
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
                      <div style={{ minWidth: 0, overflowWrap: "anywhere" }}>
                        <div style={{ fontSize: "var(--rk-text-xs)", fontWeight: 600 }}>
                          {maskText(src.name, privacyHidden)}
                        </div>
                        <div style={{ fontSize: 11, color: "var(--rk-fg-muted)" }}>
                          {src.nodes_count} {t("nodes ·", undefined, "ru")} {src.has_url ? t("HTTPS subscription", undefined, "ru") : t("local", undefined, "ru")}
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
                            <span>{t("Refresh", undefined, "ru")}</span>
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
            <div className="um-targets" role="group" aria-label={t("Exit", undefined, "ru")}>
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
                    {nodes.length === 0 ? t("Node list is empty", undefined, "ru") : t("Nothing found", undefined, "ru")}
                  </div>
                  {nodes.length === 0 ? (
                    <div style={{ display: "flex", gap: 8, flexWrap: "wrap", justifyContent: "center" }}>
                      <button type="button" onClick={openImportModal} style={btnPrimary}>
                        <Plus size={14} />
                        {t("Import a subscription", undefined, "ru")}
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
                          {t("Migrate from 1.x (", undefined, "ru")}{legacyInfo.sources.length} {t("src.)", undefined, "ru")}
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
                          title={supported ? name : t("Node incompatible with the current core", undefined, "ru")}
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
          <section className="um-page" aria-label={t("Routes", undefined, "ru")}>
            <div className="um-page-tools">
              <div className="um-views" role="tablist" aria-label={t("Preview core", undefined, "ru")}>
                {ENGINES.map((eng) => (
                  <button key={eng.id} type="button" role="tab" aria-selected={previewEngine === eng.id}
                    tabIndex={previewEngine === eng.id ? 0 : -1}
                    onKeyDown={(e) => handleTabKeyDown(e, ENGINE_TAB_IDS, previewEngine, setPreviewEngine)}
                    onClick={() => setPreviewEngine(eng.id)}>{eng.label}</button>
                ))}
              </div>
              <button type="button" className="um-refresh" disabled={routesLoading}
                onClick={() => void refreshRoutes(previewEngine)}>
                <RefreshCw size={14} className={routesLoading ? "animate-spin" : ""} /> {t("Refresh", undefined, "ru")}
              </button>
            </div>
            {routesCompat ? (
              <div className="um-compat um-scroll">
                <div className="um-facts">
                  {routesCompat.compatible ? <CheckCircle2 size={16} color="var(--rk-success)" />
                    : <AlertTriangle size={16} color="var(--rk-warning)" />}
                  <strong>{routesCompat.compatible ? t("Compatible", undefined, "ru") : t("Has limitations", undefined, "ru")}</strong>
                  <span>{t("Compatible nodes ·", undefined, "ru")} {routesCompat.compatible_nodes ?? "—"}</span>
                  {!!routesCompat.degraded_groups_count && <span>{t("Groups changed ·", undefined, "ru")} {routesCompat.degraded_groups_count}</span>}
                  {!!routesCompat.incompatible_nodes && <span>{t("Incompatible ·", undefined, "ru")} {routesCompat.incompatible_nodes}</span>}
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
                <strong>{t("Configuration preview", undefined, "ru")}</strong>
                <span>{t("Secrets hidden", undefined, "ru")}</span>
                <span className="um-engine-name">{previewEngine}</span>
              </div>
              <pre className="um-mono um-scroll selectable">
                {routesLoading ? t("Preparing…", undefined, "ru") : configText || t("Configuration unavailable.", undefined, "ru")}
              </pre>
            </div>
          </section>
        ) : null}

        {tab === "monitor" ? (
          <section className="um-page" aria-label={t("Monitor", undefined, "ru")}>
            <div className="um-page-tools">
              <div className="um-views" role="tablist" aria-label={t("Log level", undefined, "ru")}>
                {LOG_LEVEL_FILTERS.map((lvl) => (
                  <button key={lvl} type="button" role="tab" aria-selected={logFilter === lvl}
                    tabIndex={logFilter === lvl ? 0 : -1}
                    onKeyDown={(e) => handleTabKeyDown(e, LOG_LEVEL_FILTERS, logFilter, setLogFilter)}
                    onClick={() => setLogFilter(lvl)}>{lvl === "ALL" ? t("All", undefined, "ru") : lvl}</button>
                ))}
              </div>
              <Select size="sm" variant="ghost" fitContent aria-label={t("Entry limit", undefined, "ru")}
                value={logLimit} onChange={(e) => {
                  pendingScrollTopRef.current = journalRef.current?.scrollTop ?? 0;
                  setLogLimit(Number(e.target.value));
                }}>
                {JOURNAL_LIMIT_OPTIONS.map(limit => <option key={limit} value={limit}>{limit} {t("lines", undefined, "ru")}</option>)}
              </Select>
              <button type="button" className="um-refresh" disabled={logsLoading}
                onClick={() => void refreshLogs(logLimit)}>
                <RefreshCw size={14} className={logsLoading ? "animate-spin" : ""} /> {t("Refresh", undefined, "ru")}
              </button>
            </div>
            <div className="um-page-tools">
              <label className="um-search">
                <Search size={14} />
                <input type="search" value={logQuery} aria-label={t("Search log", undefined, "ru")}
                  placeholder={t("Search log…", undefined, "ru")} onChange={event => setLogQuery(event.target.value)} />
              </label>
              <small role="status">{t("Shown", undefined, "ru")} {filteredLogs.length} {t("of", undefined, "ru")} {logs.length}{logTotal > logs.length && t(" · total {total}", { total: logTotal }, "ru")}</small>
            </div>
            <div ref={journalRef} className="um-journal um-scroll selectable">
              {filteredLogs.length === 0 ? (
                <div style={{ padding: 24, textAlign: "center", fontSize: "var(--rk-text-xs)", color: "var(--rk-fg-muted)" }}>
                  {logsLoading ? t("Loading log...", undefined, "ru") : t("No entries found", undefined, "ru")}
                </div>
              ) : (
                <div className="um-mono" style={{ display: "flex", flexDirection: "column", minWidth: 0 }}>
                  {filteredLogs.map((entry, idx) => (
                    <JournalRow key={journalEntryKey(entry, idx)} entry={entry} />
                  ))}
                  {logTotal > logs.length && (
                    <div className="um-journal-more">
                      {nextLogLimit ? (
                        <button type="button" disabled={logsLoading} onClick={handleLoadMoreLogs}>
                          {logsLoading && <Loader2 size={12} className="animate-spin" />}
                          {t("Show more", undefined, "ru")}
                        </button>
                      ) : (
                        <span>{t("Showing up to {max} entries. Use search or level filters to narrow results.", { max: MAX_LOG_LIMIT }, "ru")}</span>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          </section>
        ) : null}

        {tab === "settings" ? (
          <div style={{ display: "flex", flexDirection: "column", gap: 10, height: "100%", minHeight: 0, minWidth: 0 }}>
            <div className="um-page-tools">
              <div className="um-views" role="tablist" aria-label={t("Settings section", undefined, "ru")}>
                {([
                  ["appearance", t("Appearance", undefined, "ru")], ["client", t("Client", undefined, "ru")], ["general", t("Connection", undefined, "ru")],
                  ["protection", t("Protection", undefined, "ru")], ["advanced", t("Advanced", undefined, "ru")],
                ] as const).map(([id, label]) => (
                  <button key={id} type="button" role="tab" aria-selected={settingsTab === id}
                    tabIndex={settingsTab === id ? 0 : -1}
                    onKeyDown={(e) => handleTabKeyDown(e, SETTINGS_SUB_TABS, settingsTab, setSettingsTab)}
                    onClick={() => setSettingsTab(id)}>{label}</button>
                ))}
              </div>
              {saveGroup && <button type="button" disabled={!!busyAction || !snapshot || outdated} style={btnPrimary}
                onClick={() => void handleSaveSettings(saveGroup)}>
                {busyAction === `save-${saveGroup}` ? <Loader2 size={14} className="animate-spin" /> : <Check size={14} />}
                {t("Save", undefined, "ru")}
              </button>}
            </div>
            {outdated && !editorEngine && <small className="um-hint">{t("Profile changed externally. Go to Network to refresh settings.", undefined, "ru")}</small>}
            {settingsTab === "advanced" && (
              <div className="um-advanced-nav" role="tablist" aria-label={t("Advanced settings", undefined, "ru")}>
                {([["network", t("Network", undefined, "ru")], ["dns", "DNS"], ["qd", "QD"],
                  ["mihomo", "Mihomo"], ["miray", "Miray"], ["sing-box", "sing-box"]] as const).map(([id, label], index) => (
                  <button type="button" role="tab" key={id} aria-selected={advancedPage === id}
                    tabIndex={advancedPage === id ? 0 : -1} disabled={busyAction === "manual"}
                    onKeyDown={(e) => handleTabKeyDown(e, ADVANCED_PAGE_IDS, advancedPage, setAdvancedPage)}
                    onClick={() => setAdvancedPage(id)}>{index >= 3 && <Terminal size={13} />}{label}</button>
                ))}
              </div>
            )}
            {editorEngine ? (
              <div data-manual-editor style={{ display: "contents" }}>
                <ManualEditor engine={editorEngine} loaded={manual} revision={outdated ? externalRevision : revision}
                  draft={manualDrafts[editorEngine]} live={connected ? activeEngine : null}
                  change={draft => setManualDrafts(prev => ({ ...prev, [editorEngine]: draft }))}
                  apply={saveManual} busy={!!busyAction} />
              </div>
            ) : (
            <div key={settingsTab + advancedPage} className="um-preferences um-scroll">
              {settingsTab !== "client" && <div className="um-fields">
                {settingsTab === "appearance" ? (
                  <>
                    <DesktopAppearance />
                    {meta?.gpu && (
                      <label style={{ display: "grid", gap: 4, fontSize: 11, color: "var(--rk-fg-secondary)" }}>
                        {t("GPU hardware acceleration", undefined, "ru")}
                        <select
                          aria-label={t("GPU hardware acceleration", undefined, "ru")}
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
                              showNotice("danger", t("Failed to save acceleration mode: {error}", { error: formatError(err) }, "ru"));
                            } finally {
                              setSavingGpu(false);
                            }
                          }}
                        >
                          <option value="auto">{t("Auto", undefined, "ru")}</option>
                          <option value="on">{t("Enabled", undefined, "ru")}</option>
                          <option value="off">{t("Off", undefined, "ru")}</option>
                        </select>
                        <span role="status">
                          {meta.gpu.software && t("Software rendering is currently active. ", undefined, "ru")}
                          {savedGpu && savedGpu !== meta.gpu.mode
                            ? t("Saved. Restart the interface to apply this setting.", undefined, "ru")
                            : t("In Auto mode, after a startup crash the next launch runs without acceleration.", undefined, "ru")}
                        </span>
                      </label>
                    )}
                    <small className="um-hint">{t("Appearance applies immediately on this device. Minimalism disables gradients and transition animations.", undefined, "ru")}</small>
                  </>
                ) : null}
                {settingsTab === "general" ? (
                  <>
                    <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11, color: "var(--rk-fg-secondary)" }}>
                      {t("Intercept mode", undefined, "ru")}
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
                        <option value="local-proxy">{t("Local proxy", undefined, "ru")}</option>
                        <option value="system-proxy">{t("System proxy", undefined, "ru")}</option>
                        <option value="tun">{t("TUN tunnel", undefined, "ru")}</option>
                      </select>
                    </label>
                    <ToggleRow
                      label={t("Rule-based routing", undefined, "ru")}
                      description={t("When off, all traffic goes straight to the selected exit", undefined, "ru")}
                      checked={vpnDraft.routing_enabled}
                      onChange={(v) => setVpnDraft((s) => ({ ...s, routing_enabled: v }))}
                    />
                    <ToggleRow
                      label={t("Ad blocking (AdBlock)", undefined, "ru")}
                      description={t("Enable built-in ad blocking rules in the preset", undefined, "ru")}
                      checked={vpnDraft.adblock_enabled}
                      onChange={(v) => setVpnDraft((s) => ({ ...s, adblock_enabled: v }))}
                    />
                    {presets.length > 0 ? (
                      <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11, color: "var(--rk-fg-secondary)" }}>
                        {t("Routes · applied immediately", undefined, "ru")}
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
                      description={t("Allow IPv6 traffic routing", undefined, "ru")}
                      checked={vpnDraft.ipv6}
                      onChange={(v) => setVpnDraft((s) => ({ ...s, ipv6: v }))}
                    />
                  </>
                ) : null}
                {settingsTab === "advanced" && advancedPage === "network" ? (
                  <>
                    <ToggleRow
                      label={t("Strict routing", undefined, "ru")}
                      description={t("Disabled while Kill Switch manages the firewall in SingleOwner mode", undefined, "ru")}
                      checked={vpnDraft.strict_route}
                      onChange={(v) => setVpnDraft((s) => ({ ...s, strict_route: v }))}
                    />
                    <ToggleRow
                      label={t("Sniff domains", undefined, "ru")}
                      description={t("Detect target domains from SNI/HTTP", undefined, "ru")}
                      checked={vpnDraft.sniffer_enabled}
                      onChange={(v) => setVpnDraft((s) => ({ ...s, sniffer_enabled: v }))}
                    />
                    <ToggleRow
                      label={t("Intercept DNS", undefined, "ru")}
                      description={t("Intercept DNS queries inside the tunnel", undefined, "ru")}
                      checked={vpnDraft.dns_hijack}
                      onChange={(v) => setVpnDraft((s) => ({ ...s, dns_hijack: v }))}
                    />
                    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 10 }}>
                      <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11, color: "var(--rk-fg-secondary)" }}>
                        {t("Proxy port", undefined, "ru")}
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
                          placeholder={t("auto", undefined, "ru")}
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
                        {t("Log level", undefined, "ru")}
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
                      label={t("Persistent Kill Switch", undefined, "ru")}
                      description={t("Prevent leaks if the tunnel drops (explicit DIRECT allowed, D-014)", undefined, "ru")}
                      checked={protectionDraft.kill_switch_enabled}
                      onChange={(v) => setProtectionDraft((s) => ({ ...s, kill_switch_enabled: v }))}
                    />
                    <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11, color: "var(--rk-fg-secondary)" }}>
                      {t("Firewall ownership mode", undefined, "ru")}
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
                        <option value="single-owner">{t("Single owner (SingleOwner, default)", undefined, "ru")}</option>
                        <option value="experimental-fallback-guard">
                          {t("Fallback Guard + strict-route [Experimental]", undefined, "ru")}
                        </option>
                      </select>
                    </label>
                    <ToggleRow
                      label={t("Allow local network (LAN)", undefined, "ru")}
                      description={t("Do not block local subnets while Kill Switch is active", undefined, "ru")}
                      checked={protectionDraft.allow_lan}
                      onChange={(v) => setProtectionDraft((s) => ({ ...s, allow_lan: v }))}
                    />
                    <ToggleRow
                      label={t("Service traffic (Service Network)", undefined, "ru")}
                      description={t("Core downloads, subscription updates, and service connections", undefined, "ru")}
                      checked={protectionDraft.allow_service_network}
                      onChange={(v) =>
                        setProtectionDraft((s) => ({ ...s, allow_service_network: v }))
                      }
                    />
                    <ToggleRow
                      label="Bootstrap DNS"
                      description={t("Allow VPN server and source domains without self-blocking", undefined, "ru")}
                      checked={protectionDraft.allow_bootstrap_dns}
                      onChange={(v) => setProtectionDraft((s) => ({ ...s, allow_bootstrap_dns: v }))}
                    />
                  </>
                ) : null}

                {settingsTab === "advanced" && advancedPage === "qd" ? (
                  <>
                    <ToggleRow
                      label={t("DNS on TUN (QD)", undefined, "ru")}
                      description={t("Pass the -dns flag to qd-client (MIT, separate client.db)", undefined, "ru")}
                      checked={qdDraft.dns_enabled}
                      onChange={(v) => setQdDraft((s) => ({ ...s, dns_enabled: v }))}
                    />
                    <ToggleRow
                      label={t("Manage external qd-client.service", undefined, "ru")}
                      description={t("Pause the system service while running and restore it on exit", undefined, "ru")}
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
                      {t("DNS mode label", undefined, "ru")}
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
                        <option value="fake-ip">{t("Fake-IP (default)", undefined, "ru")}</option>
                        <option value="real-ip">Real-IP</option>
                      </select>
                    </label>
                    <small className="um-hint">{t("Shared setting for Mihomo, Miray, and sing-box. DNS for QD is configured separately.", undefined, "ru")}</small>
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
                    <span>{t("Local MCP", undefined, "ru")}</span>
                  </div>
                  <span style={{ fontSize: 11, color: mcpOn ? "var(--rk-success)" : "var(--rk-fg-muted)" }}>
                    {mcpOn ? t("Active", undefined, "ru") : t("Disabled", undefined, "ru")}
                  </span>
                </div>
                <ToggleRow
                  label={t("Allow control via MCP", undefined, "ru")}
                  description={meta?.service_socket ? `IPC: ${meta.service_socket}` : t("Local umiray-service socket", undefined, "ru")}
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
                    <span>{t("Cores (SHA-256) and 1.x migration", undefined, "ru")}</span>
                  </div>
                  {legacyInfo?.db_exists ? (
                    <button
                      type="button"
                      onClick={() => void handleImportLegacy()}
                      disabled={busyAction === "legacy-import"}
                      style={{ ...btnBase, height: 26, padding: "0 10px", fontSize: 11 }}
                    >
                      {busyAction === "legacy-import" ? <Loader2 size={12} className="animate-spin" /> : <ArrowRightLeft size={12} />}
                      <span>{t("Migrate from 1.x (read-only)", undefined, "ru")}</span>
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
                          {busyAction === `install-${eng.engine}` ? "..." : t("Download", undefined, "ru")}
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
                  <span>{t("Backup (.umiray-backup · Argon2id)", undefined, "ru")}</span>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                  <input
                    type="password"
                    value={backupPassword}
                    onChange={(e) => setBackupPassword(e.target.value)}
                    placeholder={t("Password for encryption / decryption", undefined, "ru")}
                    style={{ ...inputStyle, flex: 1, minWidth: 180 }}
                  />
                  <button
                    type="button"
                    onClick={() => void handleExportBackup()}
                    disabled={busyAction === "backup-export"}
                    style={{ ...btnPrimary, height: 32 }}
                  >
                    {t("Export", undefined, "ru")}
                  </button>
                  <label style={{ ...btnBase, height: 32, cursor: "pointer" }}>
                    {t("Import", undefined, "ru")}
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

      <nav className="um-dock" aria-label={t("Navigation", undefined, "ru")}>
        <div role="tablist" aria-label={t("Navigation", undefined, "ru")}>
          <span aria-hidden="true" style={{transform: `translateX(${navigation.findIndex(item => item.id === tab) * 100}%)`}} />
          {navigation.map(({id, label, icon: Icon}) => (
            <button key={id} type="button" role="tab" aria-selected={tab === id}
              tabIndex={tab === id ? 0 : -1}
              onKeyDown={(e) => handleTabKeyDown(e, MAIN_TAB_IDS, tab, setTab)}
              onClick={() => setTab(id)}>
              <Icon size={16} />{label}
            </button>
          ))}
        </div>
      </nav>

      {/* Import Subscription Modal */}
      {importOpen ? (
        <Modal
          title={t("Import subscription", undefined, "ru")}
          icon={<Plus size={15} color="var(--rk-primary)" />}
          onClose={closeImportModal}
        >
          <form onSubmit={(e) => void handleImportSubmit(e)} style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {importPrefillBadge && <small className="um-hint" role="status">{importPrefillBadge}</small>}
            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11, color: "var(--rk-fg-secondary)" }}>
              {t("Source name", undefined, "ru")}
              <input
                type="text"
                value={importName}
                onChange={(e) => editImportField(setImportName, e.target.value)}
                placeholder={t("For example, Main subscription", undefined, "ru")}
                style={inputStyle}
              />
            </label>
            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11, color: "var(--rk-fg-secondary)" }}>
              {t("Subscription URL (optional)", undefined, "ru")}
              <input
                type="url"
                value={importUrl}
                onChange={(e) => editImportField(setImportUrl, e.target.value)}
                placeholder="https://example.com/sub"
                style={inputStyle}
              />
            </label>
            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11, color: "var(--rk-fg-secondary)" }}>
              {t("Content (YAML / JSON / links)", undefined, "ru")}
              <textarea
                value={importPayload}
                onChange={(e) => editImportField(setImportPayload, e.target.value)}
                placeholder={t("vless://... or config", undefined, "ru")}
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
              <button type="button" onClick={closeImportModal} style={btnBase}>
                {t("Cancel", undefined, "ru")}
              </button>
              <button ref={importSubmitRef} type="submit" disabled={!!busyAction} style={btnPrimary}>
                {busyAction === "import" ? <Loader2 size={13} className="animate-spin" /> : <Plus size={13} />}
                <span>{t("Import now", undefined, "ru")}</span>
              </button>
            </div>
          </form>
        </Modal>
      ) : null}

      {/* Engine Switch Compatibility Modal */}
      {switchModal ? (
        <Modal
          title={t("Switching to {target}", { target: switchModal.target }, "ru")}
          icon={<ArrowRightLeft size={15} color="var(--rk-primary)" />}
          onClose={() => setSwitchModal(null)}
        >
          {switchModal.loading ? (
            <div style={{ display: "flex", alignItems: "center", gap: 8, padding: "12px 0", fontSize: "var(--rk-text-xs)", color: "var(--rk-fg-secondary)" }}>
              <Loader2 size={16} className="animate-spin" />
              {t("Analyzing profile compatibility...", undefined, "ru")}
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
                      t("Switching from {from} to {to}", { from: activeEngine, to: switchModal.target }, "ru")}
                  </span>
                </div>
                <div style={{ display: "grid", gridTemplateColumns: "repeat(3, minmax(0, 1fr))", gap: 8, fontSize: 11 }} className="um-num">
                  <div style={{ ...cardStyle, padding: 8, textAlign: "center" }}>
                    <div style={{ color: "var(--rk-success)", fontWeight: 700, fontSize: 14 }}>
                      {switchModal.report?.compatible_nodes ?? "—"}
                    </div>
                    <div style={{ color: "var(--rk-fg-muted)" }}>{t("Compatible nodes", undefined, "ru")}</div>
                  </div>
                  <div style={{ ...cardStyle, padding: 8, textAlign: "center" }}>
                    <div style={{ color: "var(--rk-warning)", fontWeight: 700, fontSize: 14 }}>
                      {switchModal.report?.degraded_groups_count ?? 0}
                    </div>
                    <div style={{ color: "var(--rk-fg-muted)" }}>{t("Groups changed", undefined, "ru")}</div>
                  </div>
                  <div style={{ ...cardStyle, padding: 8, textAlign: "center" }}>
                    <div style={{ color: "var(--rk-danger)", fontWeight: 700, fontSize: 14 }}>
                      {switchModal.report?.incompatible_nodes ?? 0}
                    </div>
                    <div style={{ color: "var(--rk-fg-muted)" }}>{t("Incompatible", undefined, "ru")}</div>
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
                  {t("Cancel", undefined, "ru")}
                </button>
                <button
                  type="button"
                  onClick={() => void handleConfirmEngineSwitch()}
                  disabled={!switchModal.report?.compatible || busyAction === "engine"}
                  style={btnPrimary}
                >
                  {busyAction === "engine" ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
                  <span>{t("Switch", undefined, "ru")}</span>
                </button>
              </div>
            </>
          )}
        </Modal>
      ) : null}
    </div>
  );
}
