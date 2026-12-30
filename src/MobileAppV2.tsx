import AndroidXrayRoutes from "./AndroidXrayRoutes";
import {
  ArrowLeft,
  ArrowLeftRight,
  BarChart3,
  Check,
  ChevronRight,
  Clipboard,
  Compass,
  Copy,
  Cpu,
  CreditCard,
  FileText,
  Gamepad2,
  Globe,
  KeyRound,
  Layers,
  Link2,
  MessageCircle,
  Plus,
  RefreshCw,
  Route,
  RouteOff,
  ScanQrCode,
  Search,
  ShieldCheck,
  ShieldOff,
  ShoppingBag,
  SlidersHorizontal,
  Smartphone,
  Sparkles,
  Trash2,
  Tv,
  X,
  Zap,
} from "lucide-react";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useToast } from "rootik";
import AndroidSystemSettings from "./AndroidSystemSettings";
import { t } from "./i18n";
import { serviceIconOf } from "./serviceIcons";
import {
  type AppCategoryId,
  groupAppsForPicker,
} from "./mobileAppCategories";
import {
  aggregateServerStats,
  formatBytesRu,
  formatDurationStats,
  formatRelativeAge,
  formatSessionClock,
  type ReserveOrderState,
  restoreSmartPoolView,
  stabilizeReserveOrder,
} from "./mobileSmartRestore";
import { FlagSvg } from "./shell/Flag";
import {
  clipboardPayloadHash,
  detectClipboardPayload,
  detectSubscriptionInput,
  stripLeadingFlag,
} from "./sources/clipboardDetect";
import * as splash from "./splash";
import {
  type AdvancedEngineSettings,
  appMeta,
  cancelConnectVpn,
  checkMobileRulesetsOta,
  clearAppLogs,
  connectVpn,
  copyToClipboard,
  DEFAULT_MOBILE_LTE_KEYWORDS,
  DEFAULT_MOBILE_SMART_SETTINGS,
  deleteSource,
  disconnectVpn,
  EMPTY_MOBILE_DNS_STATE,
  EMPTY_SMART_POOL_CACHE,
  EMPTY_VPN_STATS,
  extractRevision,
  fetchSubscriptionUrl,
  flushStatsCheckpoint,
  getAppLogs,
  getDeviceIdentity,
  getDnsState,
  getExcludedApps,
  getMobileRouting,
  getMobileRulesetsOtaStatus,
  getSettings,
  getSmartPoolCache,
  getSmartSettings,
  getSmartState,
  getTrafficStats,
  getVpnStats,
  importClipboardNodes,
  importSubscription,
  type ImportCommandError,
  type ImportCompatibility,
  initialSnapshot,
  type InstalledAppInfo,
  isSnapshotConnected,
  listInstalledApps,
  listNodes,
  listSources,
  type MobileAppLogs,
  type MobileDeviceIdentity,
  type MobileDnsState,
  type MobileLteNodeFilter,
  type MobileLteNodeOverride,
  type MobileLteNodePolicy,
  type MobileRoutingState,
  type MobileRulesetsOtaStatus,
  type MobileSmartSettings,
  mobileSetNodeLteOverride,
  normalizeMobileLteFilter,
  type PendingImport,
  pickImportFile,
  pickQrImage,
  probeDns,
  previewClipboardImport,
  readClipboard,
  type RedactedNodeView,
  type RedactedSourceView,
  refreshAllSubscriptions,
  type RefreshAllResult,
  resetVpnStats,
  runSmartSelection as runNativeSmartSelection,
  scanQrCode,
  takePendingImport,
  selectTarget,
  type ServiceSnapshot,
  setCustomHwid,
  setExcludedApps,
  setMobileRouting,
  setSmartManualMode,
  setSmartSettings,
  type SiteExclusionAction,
  type SiteExclusionMatchType,
  type SiteExclusionRule,
  type SmartCheckDepth,
  type SmartPoolCache,
  smartProbePing,
  type SmartStateView,
  switchActiveProxy,
  type TrafficStatsSnapshot,
  ACTIVE_NODE_REMOVED,
  updateAdvancedSettings,
  updateVpnSettings,
  type VpnServiceState,
  type VpnSettings,
  type VpnStatsSnapshot,
} from "./v2Api";
import { SmartComparison } from "./SmartComparison";
import { formatProbeRate } from "./smartSurvey";

type BottomTab = "network" | "routes" | "settings";
type ConnectMode = "smart" | "manual";
type ServiceTransition = "recovering" | "connecting" | "syncing" | null;
const MAX_SYNC_RETRIES = 5;
const VPN_SERVICE_STATES = new Set<VpnServiceState>([
  "disconnected",
  "connecting",
  "connected",
  "recovering",
]);

const CHECK_DEPTH_META: Record<
  SmartCheckDepth,
  { label: string; hint: string }
> = {
  auto: {
    label: t("Auto", undefined, "ru"),
    hint: t("Uses strict checks on mobile data and standard checks on Wi-Fi and Ethernet.", undefined, "ru"),
  },
  always: {
    label: t("Strict", undefined, "ru"),
    hint: t("Additionally checks selected services and downloads 256 KiB through the best server.", undefined, "ru"),
  },
  off: {
    label: t("Standard", undefined, "ru"),
    hint: t("Ranks by latency and a 64 KiB download. Selected services are checked on the best servers.", undefined, "ru"),
  },
};

function networkKindLabel(kind: SmartStateView["network_kind"]): string {
  switch (kind) {
    case "cellular":
      return t("Mobile network", undefined, "ru");
    case "wifi":
      return "Wi-Fi";
    case "ethernet":
      return "Ethernet";
    case "none":
      return t("No network", undefined, "ru");
    default:
      return t("Network", undefined, "ru");
  }
}

function statsReasonLabel(reason: string): string {
  switch (reason) {
    case "auto":
      return "Smart";
    case "manual":
      return t("manual", undefined, "ru");
    default:
      return t("start", undefined, "ru");
  }
}

function renderAppCategoryIcon(id: AppCategoryId) {
  switch (id) {
    case "messengers":
      return <MessageCircle size={14} />;
    case "ai":
      return <Sparkles size={14} />;
    case "media":
      return <Tv size={14} />;
    case "banks":
      return <CreditCard size={14} />;
    case "ru_services":
      return <ShoppingBag size={14} />;
    case "google":
      return <Globe size={14} />;
    case "browsers":
      return <Compass size={14} />;
    case "games":
      return <Gamepad2 size={14} />;
    case "system":
      return <Cpu size={14} />;
    default:
      return <Layers size={14} />;
  }
}

function PowerUMark() {
  return (
    <svg className="umm-power-u-svg" width="43" height="43" viewBox="0 0 256 256" aria-hidden="true">
      <rect className="umm-pu-stem" x="112" y="34" width="32" height="114" rx="16" />
      <path
        className="umm-pu-u"
        d="M48 104a20 20 0 0 1 40 0v34a40 40 0 0 0 80 0v-18l40-34v52a80 80 0 0 1-160 0Z"
      />
      <path className="umm-pu-u" d="m168 82 40-34v24l-40 34Z" />
    </svg>
  );
}

type OkServiceId = "telegram" | "youtube" | "instagram" | "openai" | "cloudflare" | "cloudflare-download";

const OK_SERVICE_LABELS: Record<Exclude<OkServiceId, "cloudflare-download">, string> = {
  telegram: "Telegram",
  youtube: "YouTube",
  instagram: "Instagram",
  openai: "OpenAI",
  cloudflare: "Cloudflare",
};

function areServiceChecksPending(
  settings: MobileSmartSettings,
  checks: {
    tgOk: boolean | null;
    ytOk: boolean | null;
    igOk: boolean | null;
    openaiOk: boolean | null;
    cfOk: boolean | null;
    cfDownloadOk?: boolean;
  },
  phase: string | null | undefined,
): boolean {
  if (phase !== "enhanced_checks") return false;
  const enabledCount =
    Number(settings.check_telegram) +
    Number(settings.check_youtube) +
    Number(settings.check_instagram) +
    Number(settings.check_openai) +
    Number(settings.check_cloudflare);
  if (enabledCount === 0) return false;
  const resolvedCount =
    Number(settings.check_telegram && checks.tgOk !== null) +
    Number(settings.check_youtube && checks.ytOk !== null) +
    Number(settings.check_instagram && checks.igOk !== null) +
    Number(settings.check_openai && checks.openaiOk !== null) +
    Number(settings.check_cloudflare && (checks.cfOk !== null || checks.cfDownloadOk === true));
  return resolvedCount < enabledCount;
}

function getFreshOkServices(
  settings: MobileSmartSettings,
  checks: {
    tgOk: boolean | null;
    ytOk: boolean | null;
    igOk: boolean | null;
    openaiOk: boolean | null;
    cfOk: boolean | null;
    cfDownloadOk?: boolean;
  },
): OkServiceId[] {
  const out: OkServiceId[] = [];
  if (settings.check_telegram && checks.tgOk === true) out.push("telegram");
  if (settings.check_youtube && checks.ytOk === true) out.push("youtube");
  if (settings.check_instagram && checks.igOk === true) out.push("instagram");
  if (settings.check_openai && checks.openaiOk === true) out.push("openai");
  if (settings.check_cloudflare) {
    if (checks.cfDownloadOk) out.push("cloudflare-download");
    else if (checks.cfOk === true) out.push("cloudflare");
  }
  return out;
}

function ServiceMiniBadges({ services }: { services: OkServiceId[] }) {
  if (services.length === 0) return null;
  return (
    <span className="umm-svc-icons" aria-label={t("Available services", undefined, "ru")}>
      {services.map((id) => {
        const label = id === "cloudflare-download"
          ? t("Cloudflare · download", undefined, "ru")
          : t("{service} · probe passed", { service: OK_SERVICE_LABELS[id] }, "ru");
        return (
          <span key={id} className="umm-svc-ic is-ok" title={label} role="img" aria-label={label}>
            {id === "telegram" && (
              <svg width="13.5" height="13.5" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                <path d="M21.9 4.6 18.6 20c-.25 1.1-.9 1.38-1.83.86l-5.05-3.72-2.44 2.35c-.27.27-.5.5-1.02.5l.36-5.15 9.38-8.48c.4-.36-.09-.56-.63-.2L5.78 13.45.8 11.9c-1.08-.34-1.1-1.08.23-1.6L20.5 2.8c.9-.34 1.7.2 1.4 1.8Z" />
              </svg>
            )}
            {id === "youtube" && (
              <svg width="14.5" height="14.5" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                <path d="M23.5 6.2a3 3 0 0 0-2.1-2.1C19.5 3.6 12 3.6 12 3.6s-7.5 0-9.4.5A3 3 0 0 0 .5 6.2 31.4 31.4 0 0 0 0 12a31.4 31.4 0 0 0 .5 5.8 3 3 0 0 0 2.1 2.1c1.9.5 9.4.5 9.4.5s7.5 0 9.4-.5a3 3 0 0 0 2.1-2.1c.5-1.9.5-5.8.5-5.8s0-3.9-.5-5.8ZM9.6 15.6V8.4l6.3 3.6-6.3 3.6Z" />
              </svg>
            )}
            {id === "instagram" && (
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <rect width="20" height="20" x="2" y="2" rx="5" ry="5" />
                <path d="M16 11.37A4 4 0 1 1 12.63 8 4 4 0 0 1 16 11.37z" />
                <line x1="17.5" x2="17.51" y1="6.5" y2="6.5" />
              </svg>
            )}
            {id === "openai" && (
              <svg width="13.5" height="13.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <path d="M12 3a4.5 4.5 0 0 1 3.9 2.25l3.1 5.37a4.5 4.5 0 0 1 0 4.5L15.9 20.5A4.5 4.5 0 0 1 12 22.75a4.5 4.5 0 0 1-3.9-2.25L5 15.12a4.5 4.5 0 0 1 0-4.5L8.1 5.25A4.5 4.5 0 0 1 12 3Z" />
                <circle cx="12" cy="12.8" r="2.6" />
              </svg>
            )}
            {(id === "cloudflare" || id === "cloudflare-download") && (
              <svg width="14.5" height="14.5" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                <path d="M19.35 10.04A7.49 7.49 0 0 0 12 4C9.11 4 6.6 5.64 5.35 8.04A5.994 5.994 0 0 0 0 14c0 3.31 2.69 6 6 6h13c2.76 0 5-2.24 5-5 0-2.64-2.05-4.78-4.65-4.96Z" />
              </svg>
            )}
          </span>
        );
      })}
    </span>
  );
}

function lteClassificationReason(node: RedactedNodeView): string {
  switch (node.lte_source) {
    case "manual_lte":
    case "manual_regular":
      return t("Manually", undefined, "ru");
    case "keyword":
      return node.lte_matched_keyword
        ? t("by keyword \"{keyword}\"", { keyword: node.lte_matched_keyword }, "ru")
        : t("by keyword", undefined, "ru");
    case "source_keyword":
      return node.lte_matched_keyword
        ? t("by subscription \"{keyword}\"", { keyword: node.lte_matched_keyword }, "ru")
        : t("by subscription name", undefined, "ru");
    case "dialer":
      return node.lte_via_node_name
        ? t("via \"{name}\"", { name: node.lte_via_node_name }, "ru")
        : t("via chain", undefined, "ru");
    default:
      return "";
  }
}

const ROW_H_TWO = 4.125; // em
const ROW_GAP = 0.375; // em
const WINNER_DIVIDER_GAP = 0.625; // em

function pingToneClass(ms: number): "is-good" | "is-mid" | "is-slow" {
  if (ms < 300) return "is-good";
  if (ms < 550) return "is-mid";
  return "is-slow";
}

type RouteCatIcon =
  | "ai"
  | "streaming"
  | "messengers"
  | "social"
  | "games"
  | "geoblock"
  | "dev"
  | "work"
  | "finance"
  | "shopping"
  | "travel";

const ROUTE_CATEGORIES: ReadonlyArray<{
  id: RouteCatIcon;
  title: string;
  desc: string;
  services: ReadonlyArray<{ id: string; name: string }>;
  more: number;
}> = [
  {
    id: "ai",
    title: t("AI", undefined, "ru"),
    desc: t("OpenAI, Claude, Gemini, Copilot and 22 more", undefined, "ru"),
    services: [
      { id: "openai", name: "OpenAI" },
      { id: "anthropic", name: "Claude" },
      { id: "gemini", name: "Gemini" },
      { id: "copilot", name: "Copilot" },
      { id: "grok", name: "Grok" },
      { id: "deepseek", name: "DeepSeek" },
    ],
    more: 20,
  },
  {
    id: "streaming",
    title: t("Streaming", undefined, "ru"),
    desc: t("YouTube, Twitch, Netflix, Spotify, Kick and 18 more", undefined, "ru"),
    services: [
      { id: "youtube", name: "YouTube" },
      { id: "twitch", name: "Twitch" },
      { id: "netflix", name: "Netflix" },
      { id: "spotify", name: "Spotify" },
      { id: "kick", name: "Kick" },
      { id: "soundcloud", name: "SoundCloud" },
    ],
    more: 17,
  },
  {
    id: "messengers",
    title: t("Messengers", undefined, "ru"),
    desc: t("Telegram, Discord, WhatsApp, Signal, Viber and 2 more", undefined, "ru"),
    services: [
      { id: "telegram", name: "Telegram" },
      { id: "discord", name: "Discord" },
      { id: "whatsapp", name: "WhatsApp" },
      { id: "signal", name: "Signal" },
      { id: "viber", name: "Viber" },
      { id: "line", name: "LINE" },
    ],
    more: 1,
  },
  {
    id: "social",
    title: t("Social", undefined, "ru"),
    desc: t("Instagram, Facebook, X, TikTok, Reddit, LinkedIn and 11 more", undefined, "ru"),
    services: [
      { id: "meta", name: "Instagram & Facebook" },
      { id: "x", name: "X" },
      { id: "tiktok", name: "TikTok" },
      { id: "reddit", name: "Reddit" },
      { id: "linkedin", name: "LinkedIn" },
      { id: "pinterest", name: "Pinterest" },
    ],
    more: 10,
  },
  {
    id: "games",
    title: t("Games", undefined, "ru"),
    desc: t("Steam, Epic Games, Battle.net, EA, Riot and 22 more", undefined, "ru"),
    services: [
      { id: "steam", name: "Steam" },
      { id: "epicgames", name: "Epic Games" },
      { id: "activision-blizzard", name: "Battle.net" },
      { id: "ea", name: "EA" },
      { id: "riot", name: "Riot Games" },
      { id: "roblox", name: "Roblox" },
    ],
    more: 21,
  },
  {
    id: "geoblock",
    title: t("Blocked in Russia", undefined, "ru"),
    desc: "Notion, Canva, JetBrains, Adobe, Netflix, Spotify",
    services: [
      { id: "notion", name: "Notion" },
      { id: "canva", name: "Canva" },
      { id: "jetbrains", name: "JetBrains" },
      { id: "adobe", name: "Adobe" },
      { id: "netflix", name: "Netflix" },
      { id: "spotify", name: "Spotify" },
    ],
    more: 0,
  },
  {
    id: "dev",
    title: t("Development", undefined, "ru"),
    desc: t("npm, GitHub, GitLab, Cursor, Windsurf and 27 more", undefined, "ru"),
    services: [
      { id: "npmjs", name: "npm" },
      { id: "github", name: "GitHub" },
      { id: "gitlab", name: "GitLab" },
      { id: "cursor", name: "Cursor" },
      { id: "windsurf", name: "Windsurf" },
      { id: "jetbrains", name: "JetBrains" },
    ],
    more: 26,
  },
  {
    id: "work",
    title: t("Work", undefined, "ru"),
    desc: t("Notion, Slack, Zoom, Google Meet, Figma and 23 more", undefined, "ru"),
    services: [
      { id: "notion", name: "Notion" },
      { id: "slack", name: "Slack" },
      { id: "zoom", name: "Zoom" },
      { id: "google-meet", name: "Google Meet" },
      { id: "figma", name: "Figma" },
      { id: "canva", name: "Canva" },
    ],
    more: 22,
  },
  {
    id: "finance",
    title: t("Finance", undefined, "ru"),
    desc: "PayPal, Wise, Revolut, Stripe, Payoneer",
    services: [
      { id: "paypal", name: "PayPal" },
      { id: "wise", name: "Wise" },
      { id: "revolut", name: "Revolut" },
      { id: "stripe", name: "Stripe" },
      { id: "payoneer", name: "Payoneer" },
    ],
    more: 0,
  },
  {
    id: "shopping",
    title: t("Shopping", undefined, "ru"),
    desc: t("Amazon, eBay, Etsy, IKEA, Nike and 6 more", undefined, "ru"),
    services: [
      { id: "amazon", name: "Amazon" },
      { id: "ebay", name: "eBay" },
      { id: "etsy", name: "Etsy" },
      { id: "ikea", name: "IKEA" },
      { id: "nike", name: "Nike" },
      { id: "adidas", name: "Adidas" },
    ],
    more: 5,
  },
  {
    id: "travel",
    title: t("Travel", undefined, "ru"),
    desc: "Booking, Airbnb, Expedia, Tripadvisor, Skyscanner",
    services: [
      { id: "booking", name: "Booking" },
      { id: "airbnb", name: "Airbnb" },
      { id: "expedia", name: "Expedia" },
      { id: "tripadvisor", name: "Tripadvisor" },
      { id: "skyscanner", name: "Skyscanner" },
      { id: "uber", name: "Uber" },
    ],
    more: 0,
  },
];

function renderCategoryServiceStack(
  services: ReadonlyArray<{ id: string; name: string }>,
  more: number,
  desc: string,
) {
  return (
    <span className="umm-service-stack" aria-label={desc} title={desc}>
      {services.map((svc, idx) => {
        const icon = serviceIconOf(svc.id);
        const src = icon ? (icon.night ?? icon.src) : undefined;
        return (
          <span
            key={svc.id}
            className={`umm-service-stack-ico${icon?.mono ? " is-mono" : ""}`}
            title={svc.name}
            style={{ zIndex: services.length - idx }}
          >
            {src ? <img src={src} alt={svc.name} decoding="async" /> : svc.name[0]}
          </span>
        );
      })}
      {more > 0 && <span className="umm-service-stack-more">+{more}</span>}
    </span>
  );
}

function extractFlagCode(name: string): string | null {
  const chars = Array.from(name);
  for (let i = 0; i + 1 < chars.length; i++) {
    const a = chars[i].codePointAt(0) ?? 0;
    const b = chars[i + 1].codePointAt(0) ?? 0;
    if (a >= 0x1f1e6 && a <= 0x1f1ff && b >= 0x1f1e6 && b <= 0x1f1ff) {
      return String.fromCharCode(65 + (a - 0x1f1e6), 65 + (b - 0x1f1e6));
    }
  }
  const low = name.toLowerCase();
  if (low.includes("finland") || low.includes("helsinki")) return "FI";
  if (low.includes("germany") || low.includes("berlin") || low.includes("frankfurt")) return "DE";
  if (low.includes("netherlands") || low.includes("amsterdam")) return "NL";
  if (low.includes("poland") || low.includes("warsaw")) return "PL";
  if (low.includes("sweden") || low.includes("stockholm")) return "SE";
  if (low.includes("estonia") || low.includes("tallinn")) return "EE";
  if (low.includes("norway") || low.includes("oslo")) return "NO";
  if (low.includes("turkey") || low.includes("istanbul")) return "TR";
  if (low.includes("serbia") || low.includes("belgrade")) return "RS";
  if (low.includes("denmark") || low.includes("copenhagen")) return "DK";
  if (low.includes("united kingdom") || low.includes("london") || low.includes("britain") || /\buk\b/.test(low)) return "GB";
  if (low.includes("united states") || low.includes("new york") || low.includes("los angeles") || low.includes("miami") || low.includes("chicago") || /\busa?\b/.test(low)) return "US";
  if (low.includes("france") || low.includes("paris")) return "FR";
  if (low.includes("switzerland") || low.includes("zurich") || low.includes("geneva")) return "CH";
  if (low.includes("japan") || low.includes("tokyo") || low.includes("osaka")) return "JP";
  if (low.includes("singapore")) return "SG";
  if (low.includes("canada") || low.includes("toronto") || low.includes("montreal")) return "CA";
  if (low.includes("latvia") || low.includes("riga")) return "LV";
  if (low.includes("lithuania") || low.includes("vilnius")) return "LT";
  if (low.includes("austria") || low.includes("vienna")) return "AT";
  if (low.includes("czech") || low.includes("prague")) return "CZ";
  if (low.includes("italy") || low.includes("milan") || low.includes("rome")) return "IT";
  if (low.includes("spain") || low.includes("madrid") || low.includes("barcelona")) return "ES";
  if (low.includes("lte") || low.includes("msk") || low.includes("russia") || low.includes("рф")) return "RU";
  return null;
}

function getNodeProtocol(node: RedactedNodeView): string {
  const p = node.protocol as unknown;
  if (typeof p === "string") return p;
  if (p && typeof p === "object" && "protocol" in p) {
    return String((p as { protocol: string }).protocol);
  }
  return "proxy";
}

function importErrorMessage(error: unknown): string {
  const details = typeof error === "object" && error !== null ? error as ImportCommandError : null;
  switch (typeof error === "string" ? error : details?.code) {
    case "duplicate":
      return t("This subscription or its servers are already added", undefined, "ru");
    case ACTIVE_NODE_REMOVED:
      return t("The active server is missing from this subscription. Choose another server before updating.", undefined, "ru");
    case "device_limit":
      return t("Subscription device limit reached. Free a slot with your provider.", undefined, "ru");
    case "network":
      return t("Could not load the subscription. Check your connection and try again.", undefined, "ru");
    case "unsupported_format":
      return t("The profile contains no supported keys or configurations", undefined, "ru");
    case "payload_too_large":
      return t("The imported data exceeds the size limit", undefined, "ru");
    case "http_status":
      return typeof details?.http_status === "number"
        ? t("Subscription server returned HTTP {status}", { status: details.http_status }, "ru")
        : t("The subscription server returned an error", undefined, "ru");
    case "qr_not_found":
      return t("No QR code found in the photo", undefined, "ru");
    case "qr_image_unreadable":
      return t("Could not open the QR photo", undefined, "ru");
    case "import_read_failed":
      return t("Could not read the file", undefined, "ru");
    default:
      return t("Could not add the profile", undefined, "ru");
  }
}

function shouldRetrySubscriptionRefresh(result: RefreshAllResult): boolean {
  return result.failed.some((_, index) => result.failure_codes?.[index] !== ACTIVE_NODE_REMOVED);
}

function incompatibleImportMessage(reasons?: string[]): string {
  if (reasons?.length) {
    return t("No servers compatible with Xray: {reasons}", { reasons: reasons.join(" · ") }, "ru");
  }
  return t(
    "The imported servers use protocols or settings unsupported by Xray on Android. Choose a compatible server from your provider.",
    undefined,
    "ru",
  );
}

function isStaleSubscription(source: RedactedSourceView, now: number, maxAge: number): boolean {
  const lastChecked = source.last_checked_at ?? source.updated_at;
  return !lastChecked || now - lastChecked >= maxAge;
}

function unsupportedXrayReason(node: RedactedNodeView): string | null {
  return node.incompatibility_reason ?? null;
}

function formatRate(bytesPerSec: number): string {
  if (bytesPerSec <= 10) return t("0 B/s", undefined, "ru");
  const mbps = (bytesPerSec * 8) / 1_000_000;
  if (mbps >= 1) return t("{rate} Mbps", { rate: mbps.toFixed(1).replace(".", ",") }, "ru");
  const kbps = bytesPerSec / 1024;
  if (kbps >= 1) return t("{rate} KB/s", { rate: kbps.toFixed(0) }, "ru");
  return t("{rate} B/s", { rate: Math.round(bytesPerSec) }, "ru");
}

function buildWavePath(points: number[]): { line: string; area: string } {
  const w = 336;
  const h = 48;
  const max = Math.max(0.5, ...points);
  const dx = w / Math.max(1, points.length - 1);
  const pts = points.map((v, i) => [i * dx, h - 4 - (v / max) * (h - 10)]);
  let d = `M ${pts[0][0].toFixed(1)} ${pts[0][1].toFixed(1)}`;
  for (let i = 1; i < pts.length; i++) {
    const mx = ((pts[i - 1][0] + pts[i][0]) / 2).toFixed(1);
    const my = ((pts[i - 1][1] + pts[i][1]) / 2).toFixed(1);
    d += ` Q ${pts[i - 1][0].toFixed(1)} ${pts[i - 1][1].toFixed(1)}, ${mx} ${my}`;
  }
  const last = pts[pts.length - 1];
  d += ` T ${last[0].toFixed(1)} ${last[1].toFixed(1)}`;
  return { line: d, area: `${d} L ${w} ${h} L 0 ${h} Z` };
}

// Android WebView увеличивает глифы независимо от размеров CSS-сетки.
// Измеряем масштаб один раз на список, без опроса и измерений каждой строки.
function ServerTextScale() {
  const marker = useRef<HTMLSpanElement>(null);
  useEffect(() => {
    const el = marker.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const update = () => {
      const scale = Math.min(1, 100 / (el.offsetHeight || 100));
      el.parentElement?.style.setProperty("--umm-row-zoom", String(scale));
    };
    update();
    const observer = new ResizeObserver(update);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);
  return <span aria-hidden="true" ref={marker} className="umm-scale-marker">0</span>;
}

function PowerButton({ label, onToggle }: { label: string; onToggle: () => void }) {
  const [powerWave, setPowerWave] = useState<{ id: number; x: number; y: number } | null>(null);
  const press = (event: React.MouseEvent<HTMLButtonElement>) => {
    const rect = event.currentTarget.getBoundingClientRect();
    if (rect.width > 0) {
      const scale = event.currentTarget.offsetWidth / rect.width;
      setPowerWave({
        id: event.timeStamp,
        x: (event.clientX > 0 ? event.clientX - rect.left : rect.width / 2) * scale,
        y: (event.clientY > 0 ? event.clientY - rect.top : rect.height / 2) * scale,
      });
    }
    onToggle();
  };
  return (
    <button
      type="button"
      className="umm-power-row"
      onClick={press}
      aria-label={label}
    >
      <span className="umm-orb-aura umm-orb-aura-idle" aria-hidden="true" />
      <span className="umm-orb-aura umm-orb-aura-conn" aria-hidden="true" />
      <span className="umm-orb-aura umm-orb-aura-on" aria-hidden="true" />

      {powerWave && (
        <span className="umm-power-wave-clip" aria-hidden="true">
          <span
            key={powerWave.id}
            className="umm-power-wave"
            onAnimationEnd={() => setPowerWave(null)}
            style={{ left: powerWave.x, top: powerWave.y }}
          />
        </span>
      )}

      <span className="umm-orb-shell" aria-hidden="true">
        <span className="umm-orb-ring-layer umm-orb-ring-idle" />
        <span className="umm-orb-ring-layer umm-orb-ring-conn" />
        <span className="umm-orb-ring-layer umm-orb-ring-on" />
        <span className="umm-orb-core">
          <span className="umm-orb-core-layer umm-orb-core-idle" />
          <span className="umm-orb-core-layer umm-orb-core-conn" />
          <span className="umm-orb-core-layer umm-orb-core-on" />
          <PowerUMark />
        </span>
      </span>
    </button>
  );
}

function parseIpv4ToUint32(value: string): number | null {
  const parts = value.split(".");
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith("0")) return null;
    const num = Number(part);
    if (num < 0 || num > 255) return null;
    result = ((result << 8) | num) >>> 0;
  }
  return result;
}

function isValidIpv4(value: string): boolean {
  return parseIpv4ToUint32(value) !== null;
}

function parseIpv6ToBigInt(value: string): bigint | null {
  if (!value.includes(":") || /[\s%[\]]/.test(value)) return null;
  const dbl = value.split("::");
  if (dbl.length > 2) return null;

  const parseSide = (side: string, allowIpv4Tail: boolean): number[] | null => {
    if (!side) return [];
    const parts = side.split(":");
    const groups: number[] = [];
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      if (!part) return null;
      if (allowIpv4Tail && i === parts.length - 1 && part.includes(".")) {
        const v4 = parseIpv4ToUint32(part);
        if (v4 === null) return null;
        groups.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      } else if (/^[0-9a-f]{1,4}$/i.test(part)) {
        groups.push(parseInt(part, 16));
      } else {
        return null;
      }
    }
    return groups;
  };

  let groups: number[];
  if (dbl.length === 2) {
    const left = parseSide(dbl[0], false);
    const right = parseSide(dbl[1], true);
    if (!left || !right || left.length + right.length >= 8) return null;
    groups = [...left, ...new Array<number>(8 - left.length - right.length).fill(0), ...right];
  } else {
    const total = parseSide(value, true);
    if (!total || total.length !== 8) return null;
    groups = total;
  }

  let acc = 0n;
  for (const g of groups) {
    acc = (acc << 16n) | BigInt(g);
  }
  return acc;
}

function isValidIpv6(value: string): boolean {
  return parseIpv6ToBigInt(value) !== null;
}

function formatIpv4(bits: number): string {
  return [
    (bits >>> 24) & 0xff,
    (bits >>> 16) & 0xff,
    (bits >>> 8) & 0xff,
    bits & 0xff,
  ].join(".");
}

function formatIpv6(bits: bigint): string {
  const groups: number[] = [];
  for (let i = 7; i >= 0; i--) {
    groups.push(Number((bits >> BigInt(i * 16)) & 0xffffn));
  }
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) {
        curStart = i;
        curLen = 1;
      } else {
        curLen += 1;
      }
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) {
    return groups.map((g) => g.toString(16)).join(":");
  }
  const left = groups.slice(0, bestStart).map((g) => g.toString(16)).join(":");
  const right = groups.slice(bestStart + bestLen).map((g) => g.toString(16)).join(":");
  return `${left}::${right}`;
}

function normalizeSiteCidr(value: string): string | null {
  const trimmed = value.trim().toLowerCase();
  const slashParts = trimmed.split("/");
  if (slashParts.length > 2) return null;
  const addr = slashParts[0];
  const v4 = parseIpv4ToUint32(addr);
  const v6 = v4 === null ? parseIpv6ToBigInt(addr) : null;
  if (v4 === null && v6 === null) return null;
  const width = v4 !== null ? 32 : 128;
  let prefix = width;
  if (slashParts.length === 2) {
    const prefixRaw = slashParts[1];
    if (!/^\d{1,3}$/.test(prefixRaw)) return null;
    prefix = Number(prefixRaw);
    if (prefix < 0 || prefix > width) return null;
  }
  if (v4 !== null) {
    const hostBits = 32 - prefix;
    const masked = hostBits === 32 ? 0 : (v4 & ((0xffffffff << hostBits) >>> 0)) >>> 0;
    return `${formatIpv4(masked)}/${prefix}`;
  }
  const hostBits = 128 - prefix;
  const fullMask = (1n << 128n) - 1n;
  const mask = hostBits === 128 ? 0n : (fullMask << BigInt(hostBits)) & fullMask;
  return `${formatIpv6(v6! & mask)}/${prefix}`;
}

function isValidIpOrCidr(value: string): boolean {
  return normalizeSiteCidr(value) !== null;
}

function normalizeSiteDomain(raw: string, suffix: boolean): string | null {
  let candidate = raw.trim();
  if (!candidate) return null;
  if (suffix) {
    if (candidate.startsWith("*.")) candidate = candidate.slice(2);
    else if (candidate.startsWith(".")) candidate = candidate.slice(1);
  }
  if (!candidate) return null;
  let isAscii = true;
  for (const ch of candidate) {
    if (/\s/.test(ch)) return null;
    const code = ch.codePointAt(0) ?? 0;
    if (code >= 0x80) {
      isAscii = false;
    } else if (!/[a-zA-Z0-9.-]/.test(ch)) {
      return null;
    }
  }
  let ascii: string;
  if (isAscii) {
    ascii = candidate.toLowerCase();
  } else {
    try {
      ascii = new URL(`http://${candidate}`).hostname.toLowerCase();
    } catch {
      return null;
    }
  }
  const domain = ascii.endsWith(".") ? ascii.slice(0, -1) : ascii;
  if (!domain || domain.length > 253) return null;
  if (isValidIpv4(domain) || isValidIpv6(domain)) return null;
  const labels = domain.split(".");
  if (labels.length < 2) return null;
  if (/^\d+$/.test(labels[labels.length - 1])) return null;
  if (!labels.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
    return null;
  }
  return domain;
}

function normalizeSiteRuleKey(pattern: string, matchType: SiteExclusionMatchType): string {
  if (matchType === "cidr") {
    return normalizeSiteCidr(pattern) ?? pattern.trim().toLowerCase();
  }
  return normalizeSiteDomain(pattern, matchType === "domain_suffix") ?? pattern.trim().toLowerCase();
}

function normalizeMobileRouting(next: MobileRoutingState): MobileRoutingState {
  return {
    ...next,
    default_direct: Boolean(next.default_direct),
    categories: next.categories ?? {},
    site_rules: Array.isArray(next.site_rules) ? next.site_rules : [],
  };
}

function validateSiteExclusionInput(
  raw: string,
  matchType: SiteExclusionMatchType,
): { ok: true; pattern: string } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: false, error: t("Enter a domain, IP address, or CIDR", undefined, "ru") };
  }
  if (matchType === "cidr") {
    const normalizedCidr = normalizeSiteCidr(trimmed);
    if (!normalizedCidr) {
      return {
        ok: false,
        error: t("Enter a valid IP address or CIDR, e.g. 1.2.3.0/24", undefined, "ru"),
      };
    }
    return { ok: true, pattern: normalizedCidr };
  }
  const normalizedDomain = normalizeSiteDomain(trimmed, matchType === "domain_suffix");
  if (!normalizedDomain) {
    return {
      ok: false,
      error: t("Enter a valid domain (not an IP address or CIDR), e.g. example.com", undefined, "ru"),
    };
  }
  return { ok: true, pattern: normalizedDomain };
}

function siteActionLabel(action: SiteExclusionAction): string {
  switch (action) {
    case "direct":
      return t("Direct", undefined, "ru");
    case "proxy":
      return "VPN";
    case "block":
      return t("Deny", undefined, "ru");
  }
}

function siteMatchLabel(matchType: SiteExclusionMatchType): string {
  switch (matchType) {
    case "domain_suffix":
      return t("Suffix", undefined, "ru");
    case "domain_exact":
      return t("Exact", undefined, "ru");
    case "cidr":
      return "CIDR";
  }
}

function rulesetsOtaNotice(status: string) {
  switch (status) {
    case "updated":
      return {
        tone: "success",
        title: t("Rulesets updated. New rules will apply on the next VPN connection or reload.", undefined, "ru"),
      };
    case "up_to_date":
      return { tone: "success", title: t("Rulesets are up to date", undefined, "ru") };
    case "vpn_required":
      return { tone: "warning", title: t("Connect to VPN to check for rule updates. Downloads use the VPN tunnel.", undefined, "ru") };
    case "wifi_required":
      return { tone: "warning", title: t("Connect to an unmetered Wi-Fi network to check for rule updates.", undefined, "ru") };
    case "in_progress":
    case "checking":
      return { tone: "warning", title: t("Checking for rule updates…", undefined, "ru") };
    case "throttled":
      return { tone: "warning", title: t("Rulesets were checked recently", undefined, "ru") };
    case "signature_untrusted":
    case "signature_missing":
    case "signature_invalid":
      return { tone: "danger", title: t("Could not verify the rule update signature", undefined, "ru") };
    case "download_failed":
    case "deadline_exceeded":
    case "http_error":
    case "proxy_error":
      return { tone: "danger", title: t("Could not download rule updates", undefined, "ru") };
    default:
      return { tone: "danger", title: t("Could not check for rule updates", undefined, "ru") };
  }
}

export default function MobileAppV2() {
  const { toast } = useToast();
  const notifyOk = useCallback((title: string) => { toast({ title, tone: "success" }); }, [toast]);
  const notifyWarn = useCallback((title: string) => { toast({ title, tone: "warning" }); }, [toast]);
  const notifyErr = useCallback((title: string) => { toast({ title, tone: "danger" }); }, [toast]);

  const [tab, setTab] = useState<BottomTab>("network");
  const [mode, setMode] = useState<ConnectMode>("smart");
  const modePending = useRef(false);
  const smartRequest = useRef(0);
  const actionEpochRef = useRef(0);
  const bgSyncSeqRef = useRef(0);
  const bumpActionEpoch = useCallback(() => {
    ++bgSyncSeqRef.current;
    return ++actionEpochRef.current;
  }, []);
  const mountedRef = useRef(true);
  const smartPolls = useRef(new Set<number>());
  useEffect(() => {
    mountedRef.current = true;
    const polls = smartPolls.current;
    return () => {
      mountedRef.current = false;
      ++smartRequest.current;
      bumpActionEpoch();
      for (const id of polls) window.clearInterval(id);
      polls.clear();
    };
  }, [bumpActionEpoch]);
  const [rulesetsOtaStatus, setRulesetsOtaStatus] = useState<MobileRulesetsOtaStatus | null>(null);
  const [rulesetsOtaChecking, setRulesetsOtaChecking] = useState(false);
  const [rulesetsOtaPollFailed, setRulesetsOtaPollFailed] = useState(false);
  const rulesetsOtaCheckRef = useRef({ pending: false, sequence: 0 });
  const rulesetsOtaNativeBusy = rulesetsOtaStatus?.in_progress === true && !rulesetsOtaPollFailed;

  const refreshRulesetsOtaStatus = useCallback(async () => {
    const check = rulesetsOtaCheckRef.current;
    if (check.pending) return null;
    const sequence = ++check.sequence;
    try {
      const status = await getMobileRulesetsOtaStatus();
      if (!mountedRef.current || sequence !== check.sequence || check.pending) return null;
      if (status) {
        setRulesetsOtaStatus(status);
        setRulesetsOtaPollFailed(false);
      } else {
        setRulesetsOtaStatus(null);
      }
      return status ?? null;
    } catch {
      return null;
    }
  }, []);

  useEffect(() => {
    if (tab !== "routes") return;
    void refreshRulesetsOtaStatus();
  }, [tab, refreshRulesetsOtaStatus]);

  useEffect(() => {
    if (tab !== "routes") return;
    let followupTimer: number | null = null;
    const onResume = () => {
      void refreshRulesetsOtaStatus().then((status) => {
        if (!mountedRef.current || status?.in_progress) return;
        if (followupTimer !== null) window.clearTimeout(followupTimer);
        followupTimer = window.setTimeout(() => {
          followupTimer = null;
          if (mountedRef.current) void refreshRulesetsOtaStatus();
        }, 1500);
      });
    };
    window.addEventListener("umiray:android-resume", onResume);
    return () => {
      window.removeEventListener("umiray:android-resume", onResume);
      if (followupTimer !== null) window.clearTimeout(followupTimer);
    };
  }, [tab, refreshRulesetsOtaStatus]);

  useEffect(() => {
    if (tab !== "routes" || !rulesetsOtaNativeBusy || rulesetsOtaChecking) return;
    let active = true;
    let timer: number;
    let failures = 0;
    const MAX_POLL_FAILURES = 3;
    const poll = async () => {
      const check = rulesetsOtaCheckRef.current;
      const sequence = ++check.sequence;
      try {
        const status = await getMobileRulesetsOtaStatus();
        if (!active || !mountedRef.current || sequence !== check.sequence || check.pending) return;
        if (status) {
          failures = 0;
          setRulesetsOtaStatus(status);
          setRulesetsOtaPollFailed(false);
          if (!status.in_progress) return;
        } else {
          failures += 1;
        }
      } catch {
        if (!active || !mountedRef.current || sequence !== check.sequence || check.pending) return;
        failures += 1;
      }
      if (failures >= MAX_POLL_FAILURES) {
        if (active && mountedRef.current) setRulesetsOtaPollFailed(true);
        return;
      }
      if (active) timer = window.setTimeout(poll, 2000);
    };
    timer = window.setTimeout(poll, 2000);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [tab, rulesetsOtaNativeBusy, rulesetsOtaChecking]);

  const checkRulesetsOta = async () => {
    const check = rulesetsOtaCheckRef.current;
    if (check.pending || rulesetsOtaNativeBusy) return;
    check.pending = true;
    ++check.sequence;
    setRulesetsOtaPollFailed(false);
    setRulesetsOtaChecking(true);
    try {
      const result = await checkMobileRulesetsOta(true);
      if (!mountedRef.current) return;
      setRulesetsOtaStatus(result);
      const notice = rulesetsOtaNotice(result.status);
      if (notice.tone === "success") notifyOk(notice.title);
      else if (notice.tone === "warning") notifyWarn(notice.title);
      else notifyErr(notice.title);
    } catch {
      if (mountedRef.current) notifyErr(t("Could not check for rule updates", undefined, "ru"));
    } finally {
      check.pending = false;
      if (mountedRef.current) setRulesetsOtaChecking(false);
    }
  };

  const [version, setVersion] = useState("2.0");

  const [snapshot, setSnapshot] = useState<ServiceSnapshot | null>(null);
  const [nodes, setNodes] = useState<RedactedNodeView[]>([]);
  const [sources, setSources] = useState<RedactedSourceView[]>([]);
  const [routing, setRouting] = useState<MobileRoutingState>({
    adblock: false,
    ru_direct: true,
    lan_direct: true,
    default_direct: false,
    categories: { ai: null, streaming: null },
    site_rules: [],
  });
  const [routingLoaded, setRoutingLoaded] = useState(false);
  const routingLoadedRef = useRef(false);
  const [routingLoadError, setRoutingLoadError] = useState(false);
  const routingSeqRef = useRef(0);
  const setRoutingLoadedSync = useCallback((loaded: boolean) => {
    routingLoadedRef.current = loaded;
    setRoutingLoaded(loaded);
  }, []);
  const [sitePatternDraft, setSitePatternDraft] = useState("");
  const [siteMatchType, setSiteMatchType] = useState<SiteExclusionMatchType>("domain_suffix");
  const siteMatchTypeTouchedRef = useRef(false);
  const [siteAutoDetectedCidr, setSiteAutoDetectedCidr] = useState(false);
  const [siteAction, setSiteAction] = useState<SiteExclusionAction>("direct");
  const [siteRuleError, setSiteRuleError] = useState<string | null>(null);
  const [busySiteRule, setBusySiteRule] = useState(false);
  const busySiteRuleRef = useRef(false);
  const [vpnSettings, setVpnSettings] = useState<VpnSettings | null>(null);
  const [advancedSettings, setAdvancedSettings] = useState<AdvancedEngineSettings | null>(null);
  const [excludedApps, setExcludedAppsState] = useState<string[]>([]);
  const [vpnApps, setVpnAppsState] = useState<string[]>([]);
  const [smartSettings, setSmartSettingsState] = useState<MobileSmartSettings>({
    ...DEFAULT_MOBILE_SMART_SETTINGS,
  });
  const smartSettingsRef = useRef<MobileSmartSettings>({
    ...DEFAULT_MOBILE_SMART_SETTINGS,
  });
  const smartSettingsLoadedRef = useRef(false);
  const smartSettingsQueueRef = useRef<Promise<void>>(Promise.resolve());
  const setSmartSettingsSync = useCallback((next: MobileSmartSettings) => {
    smartSettingsRef.current = next;
    setSmartSettingsState(next);
  }, []);
  const [dnsState, setDnsState] = useState<MobileDnsState>({ ...EMPTY_MOBILE_DNS_STATE });
  const [busyProbeDirectDns, setBusyProbeDirectDns] = useState(false);
  const [busyProbeProxyDns, setBusyProbeProxyDns] = useState(false);
  const [dnsSpoilerOpen, setDnsSpoilerOpen] = useState(false);
  const [deviceIdentity, setDeviceIdentity] = useState<MobileDeviceIdentity | null>(null);
  const [hwidDraft, setHwidDraft] = useState("");
  const [busySaveHwid, setBusySaveHwid] = useState(false);
  const [highlightDefaultTraffic, setHighlightDefaultTraffic] = useState(false);
  const defaultTrafficRef = useRef<HTMLDivElement | null>(null);
  const [highlightLteFilter, setHighlightLteFilter] = useState(false);
  const lteFilterRef = useRef<HTMLDivElement | null>(null);
  const [lteKeywordDraft, setLteKeywordDraft] = useState("");
  const [sheetLteNodesOpen, setSheetLteNodesOpen] = useState(false);
  const [lteSearch, setLteSearch] = useState("");
  const [busyLteNodeId, setBusyLteNodeId] = useState<string | null>(null);
  const autoUpdatedSubsOnceRef = useRef(false);
  const pendingStaleSubRefreshRef = useRef(false);
  const refreshSubsAndReloadNodesRef = useRef<
    ((onlyIfStale: boolean, request?: number) => Promise<RedactedNodeView[]>) | null
  >(null);

  const [manualPing, setManualPing] = useState<{ generation: number; values: Record<string, number | null> } | null>(null);
  const [smartState, setSmartState] = useState<SmartStateView | null>(null);
  const [poolCache, setPoolCache] = useState<SmartPoolCache>({ ...EMPTY_SMART_POOL_CACHE });
  const [showStatsPanel, setShowStatsPanel] = useState(false);
  const [statsRecentView, setStatsRecentView] = useState(false);
  const [expandedStatKey, setExpandedStatKey] = useState<string | null>(null);
  const [vpnStats, setVpnStats] = useState<VpnStatsSnapshot>({ ...EMPTY_VPN_STATS });
  const [confirmResetStats, setConfirmResetStats] = useState(false);
  const [smartPhase, setSmartPhase] = useState<string | null>(null);
  const [connecting, setConnecting] = useState(false);
  const connectingRef = useRef(false);
  const setConnectingSync = useCallback((next: boolean) => {
    connectingRef.current = next;
    setConnecting(next);
  }, []);
  const [disconnecting, setDisconnecting] = useState(false);
  const disconnectingRef = useRef(false);
  const setDisconnectingSync = useCallback((next: boolean) => {
    disconnectingRef.current = next;
    setDisconnecting(next);
  }, []);
  const [serviceTransition, setServiceTransition] = useState<ServiceTransition>(null);
  const serviceTransitionRef = useRef<ServiceTransition>(null);
  const syncRetryCountRef = useRef(0);
  const syncDisconnectFallbackRef = useRef(false);
  const pendingVpnStateDuringStopRef = useRef<VpnServiceState | null>(null);
  const setTransition = useCallback((next: ServiceTransition) => {
    if (next !== "syncing") {
      syncRetryCountRef.current = 0;
      syncDisconnectFallbackRef.current = false;
    }
    serviceTransitionRef.current = next;
    setServiceTransition(next);
  }, []);
  const recovering = serviceTransition === "recovering";
  const externalConnecting = serviceTransition === "connecting";
  const isVisibleTransition = recovering || externalConnecting;
  const isVisibleTransitionActive = useCallback(
    () =>
      serviceTransitionRef.current === "recovering" ||
      serviceTransitionRef.current === "connecting",
    [],
  );
  const scheduleSyncRetry = useCallback(
    (options?: { forceSyncing?: boolean; disconnectFallback?: boolean }) => {
      if (
        !options?.forceSyncing &&
        (serviceTransitionRef.current === "recovering" ||
          serviceTransitionRef.current === "connecting")
      ) {
        return;
      }
      if (options?.disconnectFallback) {
        syncDisconnectFallbackRef.current = true;
      }
      if (serviceTransitionRef.current !== "syncing") {
        syncRetryCountRef.current = 0;
        setTransition("syncing");
        return;
      }
      syncRetryCountRef.current += 1;
      if (syncRetryCountRef.current >= MAX_SYNC_RETRIES) {
        const shouldMarkDisconnected = syncDisconnectFallbackRef.current;
        syncRetryCountRef.current = 0;
        setTransition(null);
        if (shouldMarkDisconnected) {
          setSnapshot((prev) =>
            prev && isSnapshotConnected(prev)
              ? { ...prev, connection: { state: "disconnected" } }
              : prev,
          );
        }
      }
    },
    [setTransition],
  );
  const isBgFresh = useCallback(
    (seq: number, actEpoch: number) =>
      seq === bgSyncSeqRef.current &&
      actEpoch === actionEpochRef.current &&
      !disconnectingRef.current,
    [],
  );
  const [manualProbing, setManualProbing] = useState(false);
  const [busyRefreshSubs, setBusyRefreshSubs] = useState(false);
  const [confirmDeleteSource, setConfirmDeleteSource] = useState<string | null>(null);
  const [deletingSource, setDeletingSource] = useState<string | null>(null);
  const [collapsedSubs, setCollapsedSubs] = useState<Record<string, boolean>>({});
  const [lastError, setLastError] = useState<string | null>(null);

  // Bottom sheets
  const [sheetAddOpen, setSheetAddOpen] = useState(false);
  const [sheetHelpOpen, setSheetHelpOpen] = useState(false);
  const [subName, setSubName] = useState("");
  const [subInput, setSubInput] = useState("");
  const addInputRequest = useRef(0);
  const lastAutoConsumedClipboardHash = useRef<string | null>(null);
  const autoInput = useRef(false);
  const autoName = useRef(false);
  const [busyImport, setBusyImport] = useState(false);
  const [pendingImport, setPendingImport] = useState<PendingImport | null>(null);
  const pendingImportRead = useRef(false);
  const recheckPendingImport = useRef(false);
  const canTakePendingImport = useRef(false);

  const [activeCatSheet, setActiveCatSheet] = useState<string | null>(null);
  const [sheetAppsOpen, setSheetAppsOpen] = useState(false);
  const [installedApps, setInstalledApps] = useState<InstalledAppInfo[]>([]);
  const [appsSearch, setAppsSearch] = useState("");
  const [appsLoading, setAppsLoading] = useState(false);
  const [showSystemApps, setShowSystemApps] = useState(false);
  const [systemAppsLoaded, setSystemAppsLoaded] = useState(false);
  const [onlySelectedApps, setOnlySelectedApps] = useState(false);
  const [collapsedAppGroups, setCollapsedAppGroups] = useState<Record<string, boolean>>({});

  const [sheetLogsOpen, setSheetLogsOpen] = useState(false);
  const [logsData, setLogsData] = useState<MobileAppLogs>({ app_logs: [], core_logs: [] });
  const [logFilter, setLogFilter] = useState<"all" | "smart" | "core" | "error">("all");
  const [logsLoading, setLogsLoading] = useState(false);

  // Zero-rerender live telemetry refs (timer + sparkline + session traffic)
  const timerRef = useRef<HTMLSpanElement | null>(null);
  const statsClockRef = useRef<HTMLDivElement | null>(null);
  const statsVolumeRef = useRef<HTMLDivElement | null>(null);
  const spdDownRef = useRef<HTMLSpanElement | null>(null);
  const spdUpRef = useRef<HTMLSpanElement | null>(null);
  const sessionBytesRef = useRef<HTMLSpanElement | null>(null);
  const waveLineRef = useRef<SVGPathElement | null>(null);
  const waveAreaRef = useRef<SVGPathElement | null>(null);
  const waveHistoryRef = useRef<number[]>(new Array(24).fill(0));
  const lastStatsRef = useRef<{ rx: number; tx: number; ts: number } | null>(null);
  const connectedSinceRef = useRef<number>(0);
  const connectedRef = useRef<boolean>(false);
  const showStatsPanelRef = useRef<boolean>(false);

  // Swipe tracking
  const swipeStartXRef = useRef<number | null>(null);
  const swipeStartYRef = useRef<number | null>(null);

  const nodeMetaHelpers = useMemo(
    () => ({
      stripFlag: stripLeadingFlag,
      extractFlag: extractFlagCode,
      getProto: getNodeProtocol,
    }),
    [],
  );

  const reconcileServiceSnapshot = useCallback(
    async (
      snap: ServiceSnapshot | null,
      traffic: TrafficStatsSnapshot | null,
      seq: number,
      actEpoch: number,
      options?: { preserveOnMissingSnap?: boolean; smartStateFetched?: boolean },
    ) => {
      if (!isBgFresh(seq, actEpoch)) return;
      const state = traffic?.service_state;

      if (state === "recovering") {
        if (snap) setSnapshot(snap);
        setTransition("recovering");
        setLastError(null);
        return;
      }

      if (state === "connecting") {
        if (snap) setSnapshot(snap);
        if (!connectingRef.current) {
          setTransition("connecting");
          setLastError(null);
        }
        return;
      }

      if (state === "connected" || (state === undefined && traffic?.is_running === true)) {
        if (snap && isSnapshotConnected(snap)) {
          setSnapshot(snap);
          setTransition(null);
          setLastError(null);
          return;
        }
        const fresh = await initialSnapshot().catch(() => null);
        if (!isBgFresh(seq, actEpoch)) return;
        if (fresh && isSnapshotConnected(fresh)) {
          setSnapshot(fresh);
          setTransition(null);
          setLastError(null);
        } else {
          if (fresh) setSnapshot(fresh);
          else if (snap && !options?.preserveOnMissingSnap) setSnapshot(snap);
          if (
            serviceTransitionRef.current !== "recovering" &&
            serviceTransitionRef.current !== "connecting"
          ) {
            scheduleSyncRetry();
          }
          setLastError(null);
        }
        return;
      }

      if (state === "disconnected") {
        const wasActive =
          connectedRef.current ||
          serviceTransitionRef.current !== null ||
          Boolean(snap && isSnapshotConnected(snap));
        let expectedEpoch = actEpoch;
        if (wasActive) {
          // Инвалидируем начатые ранее действия (маршрутизация/Smart) синхронно ДО await initialSnapshot().
          expectedEpoch = ++actionEpochRef.current;
          ++smartRequest.current;
          setSmartPhase(null);
          setConnectingSync(false);
        }
        const refreshSmartAfterDisconnect = () => {
          if (options?.smartStateFetched) return;
          void getSmartState()
            .then((st) => {
              if (st && isBgFresh(seq, expectedEpoch) && !modePending.current) {
                setSmartState(st);
              }
            })
            .catch(() => {});
        };
        if (snap && !isSnapshotConnected(snap)) {
          setSnapshot(snap);
          setTransition(null);
          setLastError(snap.connection?.state === "error" ? snap.connection.message : null);
          refreshSmartAfterDisconnect();
          return;
        }
        const fresh = await initialSnapshot().catch(() => null);
        if (!isBgFresh(seq, expectedEpoch)) return;
        if (fresh && !isSnapshotConnected(fresh)) {
          setSnapshot(fresh);
          setTransition(null);
          setLastError(fresh.connection?.state === "error" ? fresh.connection.message : null);
          refreshSmartAfterDisconnect();
          return;
        }
        // Не принимаем противоречащий connected-снимок как финальный и не держим "recovering"/"connecting".
        refreshSmartAfterDisconnect();
        scheduleSyncRetry({
          forceSyncing: true,
          disconnectFallback: true,
        });
        return;
      }

      if (snap) {
        setSnapshot(snap);
        setLastError(snap.connection?.state === "error" ? snap.connection.message : null);
        if (serviceTransitionRef.current === "syncing") scheduleSyncRetry();
      } else {
        scheduleSyncRetry();
      }
    },
    [isBgFresh, scheduleSyncRetry, setConnectingSync, setTransition],
  );

  const syncServiceState = useCallback(
    async (options?: { hint?: VpnServiceState; includeExtras?: boolean }) => {
      if (disconnectingRef.current || document.visibilityState !== "visible") return;
      const actEpoch = actionEpochRef.current;
      const seq = ++bgSyncSeqRef.current;
      const hint = options?.hint;

      if (hint === "recovering" && isBgFresh(seq, actEpoch)) {
        setTransition("recovering");
        setLastError(null);
      } else if (hint === "connecting" && !connectingRef.current && isBgFresh(seq, actEpoch)) {
        setTransition("connecting");
        setLastError(null);
      }

      const fetchSmart = Boolean(options?.includeExtras || hint === "disconnected");
      const [snap, traffic, smartSt, cachedPool, stats] = await Promise.all([
        initialSnapshot().catch(() => null),
        getTrafficStats().catch(() => null),
        fetchSmart ? getSmartState().catch(() => null) : Promise.resolve(null),
        options?.includeExtras ? getSmartPoolCache().catch(() => null) : Promise.resolve(null),
        options?.includeExtras && showStatsPanelRef.current
          ? getVpnStats().catch(() => null)
          : Promise.resolve(null),
      ]);
      if (!isBgFresh(seq, actEpoch)) return;
      if (fetchSmart && smartSt && !modePending.current) setSmartState(smartSt);
      if (options?.includeExtras) {
        if (cachedPool) setPoolCache(cachedPool);
        if (stats) setVpnStats(stats);
      }
      const effectiveTraffic =
        traffic ??
        (hint
          ? {
              rx_bytes: 0,
              tx_bytes: 0,
              connected_since_ms: 0,
              is_running: hint === "connected",
              service_state: hint,
            }
          : null);
      if (snap === null && effectiveTraffic === null) {
        scheduleSyncRetry();
        return;
      }
      await reconcileServiceSnapshot(snap, effectiveTraffic, seq, actEpoch, {
        smartStateFetched: fetchSmart,
      });
    },
    [isBgFresh, reconcileServiceSnapshot, scheduleSyncRetry, setTransition],
  );

  const applySubSnapshot = useCallback(
    (nextSnap: ServiceSnapshot, subEpoch: number, subSeq: number) => {
      if (subEpoch !== actionEpochRef.current || disconnectingRef.current) return;
      if (subSeq === bgSyncSeqRef.current) {
        setSnapshot(nextSnap);
      } else {
        setSnapshot((prev) => (prev ? { ...nextSnap, connection: prev.connection } : nextSnap));
      }
    },
    [],
  );

  const loadAll = useCallback(async () => {
    const actEpoch = actionEpochRef.current;
    const loadSeq = ++bgSyncSeqRef.current;
    const loadRoutingSeq = routingSeqRef.current;
    try {
      const [
        meta,
        snap,
        nodeList,
        srcList,
        mobRouting,
        settingsBundle,
        excl,
        vpnOnly,
        smartCfg,
        dnsCfg,
        devId,
        smartSt,
        cachedPool,
        statsSnap,
      ] = await Promise.all([
        appMeta(),
        initialSnapshot().catch(() => null),
        listNodes().catch(() => [] as RedactedNodeView[]),
        listSources().catch(() => [] as RedactedSourceView[]),
        getMobileRouting().catch(() => null),
        getSettings().catch(() => null),
        getExcludedApps("direct").catch(() => [] as string[]),
        getExcludedApps("vpn").catch(() => [] as string[]),
        getSmartSettings().catch(() => null),
        getDnsState().catch(() => ({ ...EMPTY_MOBILE_DNS_STATE })),
        getDeviceIdentity().catch(() => null),
        getSmartState().catch(() => null),
        getSmartPoolCache().catch(() => ({ ...EMPTY_SMART_POOL_CACHE })),
        getVpnStats().catch(() => ({ ...EMPTY_VPN_STATS })),
      ]);
      setVersion(meta.version || "2.0");
      const loadFresh = isBgFresh(loadSeq, actEpoch);
      if (loadFresh && snap) {
        setSnapshot(snap);
      }
      setNodes(nodeList);
      setSources(srcList);
      if (mobRouting) {
        if (mountedRef.current && loadRoutingSeq === routingSeqRef.current) {
          setRouting(normalizeMobileRouting(mobRouting));
          setRoutingLoadedSync(true);
          setRoutingLoadError(false);
        }
      } else if (!routingLoadedRef.current && mountedRef.current) {
        setRoutingLoadError(true);
      }
      setExcludedAppsState(excl);
      setVpnAppsState(vpnOnly);
      if (smartCfg && mountedRef.current) {
        setSmartSettingsSync(smartCfg);
        smartSettingsLoadedRef.current = true;
      }
      setDnsState(dnsCfg);
      setPoolCache(cachedPool);
      setVpnStats(statsSnap);
      if (smartSt && !modePending.current) {
        setSmartState(smartSt);
        setMode(smartSt.manual_mode ? "manual" : "smart");
      }
      if (devId) {
        setDeviceIdentity(devId);
        setHwidDraft(devId.custom_hwid ?? "");
      }
      if (settingsBundle) {
        setVpnSettings(settingsBundle.vpn);
        setAdvancedSettings(settingsBundle.advanced);
      }
      if (loadFresh) {
        if (!snap) {
          if (document.visibilityState === "visible") {
            scheduleSyncRetry();
          }
        } else {
          setLastError(
            snap.connection && snap.connection.state === "error" ? snap.connection.message : null,
          );
          if (!isSnapshotConnected(snap)) {
            if (document.visibilityState === "visible") {
              void getTrafficStats()
                .then((traffic) => {
                  if (!isBgFresh(loadSeq, actEpoch) || !traffic.service_state) return;
                  return reconcileServiceSnapshot(snap, traffic, loadSeq, actEpoch);
                })
                .catch(() => {
                  if (isBgFresh(loadSeq, actEpoch) && document.visibilityState === "visible") {
                    scheduleSyncRetry();
                  }
                });
            }
          } else {
            setTransition(null);
          }
        }
      }
      // Если автообновление включено и подписки протухли (например, телефон был выключен > N часов) —
      // тихо обновляем в фоне один раз при старте.
      if (snap && smartCfg && !autoUpdatedSubsOnceRef.current && smartCfg.sub_auto_update_enabled) {
        autoUpdatedSubsOnceRef.current = true;
        if (smartSt && smartSt.phase !== "idle") {
          pendingStaleSubRefreshRef.current = true;
        } else {
        const maxAgeSec = Math.max(1, smartCfg.sub_auto_update_hours) * 3600;
        const nowSec = Math.floor(Date.now() / 1000);
        const hasStale = srcList.some(
          (s) => s.has_url && s.enabled && isStaleSubscription(s, nowSec, maxAgeSec),
        );
        if (hasStale) {
          const subEpoch = actionEpochRef.current;
          const subSeq = bgSyncSeqRef.current;
          void (async () => {
            try {
              const res = await refreshAllSubscriptions(extractRevision(snap.revision));
              applySubSnapshot(res.snapshot, subEpoch, subSeq);
              if (shouldRetrySubscriptionRefresh(res)) {
                const freshDns = await probeDns(true, false).catch(() => null);
                if (freshDns) setDnsState(freshDns);
                const latest = await initialSnapshot();
                const retry = await refreshAllSubscriptions(extractRevision(latest.revision));
                applySubSnapshot(retry.snapshot, subEpoch, subSeq);
              }
              const [refNodes, refSrcs] = await Promise.all([listNodes(), listSources()]);
              setNodes(refNodes);
              setSources(refSrcs);
            } catch {
              // Фолбэк: ретест Direct DNS и повтор
              try {
                const freshDns = await probeDns(true, false);
                setDnsState(freshDns);
                const latest = await initialSnapshot();
                const retry = await refreshAllSubscriptions(extractRevision(latest.revision));
                applySubSnapshot(retry.snapshot, subEpoch, subSeq);
                const [refNodes, refSrcs] = await Promise.all([listNodes(), listSources()]);
                setNodes(refNodes);
                setSources(refSrcs);
              } catch {
                // Не шумим при фоновом запуске без сети
              }
            }
          })();
        }
        }
      }
    } catch (e) {
      setLastError(String(e));
      if (isBgFresh(loadSeq, actEpoch) && document.visibilityState === "visible") {
        scheduleSyncRetry();
      }
    } finally {
      splash.done();
    }
  }, [applySubSnapshot, isBgFresh, reconcileServiceSnapshot, scheduleSyncRetry, setRoutingLoadedSync, setTransition]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  useEffect(() => {
    showStatsPanelRef.current = showStatsPanel;
  }, [showStatsPanel]);

  // Sync when returning to foreground + lightweight checkpoint on hide (zero background polling)
  useEffect(() => {
    const onVis = () => {
      if (document.visibilityState === "visible") {
        void syncServiceState({ includeExtras: true });
      } else if (document.visibilityState === "hidden") {
        ++bgSyncSeqRef.current;
        if (connectedRef.current) {
          void flushStatsCheckpoint().catch(() => {});
        }
      }
    };
    const onVpnState = (event: Event) => {
      const detail = (event as CustomEvent<unknown>).detail;
      if (typeof detail !== "string" || !VPN_SERVICE_STATES.has(detail as VpnServiceState)) return;
      const nextState = detail as VpnServiceState;
      if (disconnectingRef.current) {
        pendingVpnStateDuringStopRef.current = nextState;
        return;
      }
      void syncServiceState({ hint: nextState });
    };
    document.addEventListener("visibilitychange", onVis);
    window.addEventListener("umiray:vpn-state", onVpnState);
    return () => {
      document.removeEventListener("visibilitychange", onVis);
      window.removeEventListener("umiray:vpn-state", onVpnState);
    };
  }, [syncServiceState]);

  const connected = snapshot ? isSnapshotConnected(snapshot) : false;
  useEffect(() => {
    connectedRef.current = connected;
    if (!connected) pendingStaleSubRefreshRef.current = false;
  }, [connected]);
  const rev = snapshot ? extractRevision(snapshot.revision) : 1;
  const visualState: "disconnected" | "connecting" | "connected" = disconnecting
    ? "disconnected"
    : connecting || isVisibleTransition
      ? "connecting"
      : connected
        ? "connected"
        : "disconnected";

  // Live traffic & timer ticker via direct DOM refs (0 React re-renders per second!)
  useEffect(() => {
    const paintWave = (pts: number[]) => {
      const { line, area } = buildWavePath(pts);
      waveLineRef.current?.setAttribute("d", line);
      waveAreaRef.current?.setAttribute("d", area);
    };

    if (!connected || disconnecting || serviceTransition === "recovering") {
      waveHistoryRef.current = new Array(24).fill(0);
      lastStatsRef.current = null;
      connectedSinceRef.current = 0;
      paintWave(waveHistoryRef.current);
      if (spdDownRef.current) spdDownRef.current.textContent = t("↓ 0 B/s", undefined, "ru");
      if (spdUpRef.current) spdUpRef.current.textContent = t("↑ 0 B/s", undefined, "ru");
      if (sessionBytesRef.current) sessionBytesRef.current.textContent = "";
      if (timerRef.current) timerRef.current.textContent = "";
      return;
    }

    if (serviceTransition !== null || tab !== "network") return;
    paintWave(waveHistoryRef.current);
    let active = true;
    let inFlight = false;
    const pollOnce = async () => {
      if (
        !active ||
        inFlight ||
        disconnectingRef.current ||
        serviceTransitionRef.current !== null ||
        document.visibilityState !== "visible"
      ) {
        return;
      }
      const actEpoch = actionEpochRef.current;
      const seq = ++bgSyncSeqRef.current;
      inFlight = true;
      try {
        const st = await getTrafficStats();
        if (!active || !isBgFresh(seq, actEpoch)) return;
        if (st.service_state === "recovering" || st.service_state === "connecting") {
          const fresh = await initialSnapshot().catch(() => null);
          if (!active || !isBgFresh(seq, actEpoch)) return;
          await reconcileServiceSnapshot(fresh, st, seq, actEpoch);
          return;
        }
        if (st.service_state === "disconnected") {
          await reconcileServiceSnapshot(null, st, seq, actEpoch);
          return;
        }
        if (st.is_running === false) {
          const fresh = await initialSnapshot().catch(() => null);
          if (!active || !isBgFresh(seq, actEpoch)) return;
          if (fresh && !isSnapshotConnected(fresh)) {
            await reconcileServiceSnapshot(fresh, { ...st, service_state: "disconnected" }, seq, actEpoch);
          } else if (fresh) {
            setSnapshot(fresh);
          }
          return;
        }
        const now = Date.now();
        if (st.connected_since_ms > 0) {
          connectedSinceRef.current = st.connected_since_ms;
        }
        const durMs =
          typeof st.session_duration_ms === "number" && st.session_duration_ms > 0
            ? st.session_duration_ms
            : connectedSinceRef.current > 0
              ? Math.max(0, now - connectedSinceRef.current)
              : 0;
        const clockText = formatSessionClock(durMs);
        if (timerRef.current) {
          timerRef.current.textContent = clockText;
        }
        if (statsClockRef.current) {
          statsClockRef.current.textContent = clockText;
        }
        const totalSess = (st.session_rx_bytes ?? 0) + (st.session_tx_bytes ?? 0);
        if (sessionBytesRef.current) {
          sessionBytesRef.current.textContent = totalSess > 0 ? formatBytesRu(totalSess) : "";
        }
        if (statsVolumeRef.current && totalSess > 0) {
          statsVolumeRef.current.textContent = formatBytesRu(totalSess);
        }
        const prev = lastStatsRef.current;
        if (prev && now > prev.ts) {
          const dt = (now - prev.ts) / 1000;
          const drx = Math.max(0, st.rx_bytes - prev.rx) / dt;
          const dtx = Math.max(0, st.tx_bytes - prev.tx) / dt;
          if (spdDownRef.current) spdDownRef.current.textContent = `↓ ${formatRate(drx)}`;
          if (spdUpRef.current) spdUpRef.current.textContent = `↑ ${formatRate(dtx)}`;
          const mbpsVal = (drx * 8) / 1_000_000;
          waveHistoryRef.current.shift();
          waveHistoryRef.current.push(mbpsVal);
          paintWave(waveHistoryRef.current);
        }
        lastStatsRef.current = { rx: st.rx_bytes, tx: st.tx_bytes, ts: now };
      } catch {
        // Ignore transient poll errors
      } finally {
        inFlight = false;
      }
    };
    void pollOnce();
    const id = window.setInterval(() => {
      void pollOnce();
    }, 1000);
    return () => {
      active = false;
      window.clearInterval(id);
    };
  }, [connected, disconnecting, serviceTransition, tab, showStatsPanel, isBgFresh, reconcileServiceSnapshot]);

  // Lightweight polling every 2s strictly while background VPN transition (recovering/connecting) is active and screen is visible.
  useEffect(() => {
    if (serviceTransition === null || disconnecting) return;
    let active = true;
    let inFlight = false;
    let timerId: number | null = null;

    const stopTimer = () => {
      if (timerId !== null) {
        window.clearInterval(timerId);
        timerId = null;
      }
    };

    const pollTransition = async () => {
      if (
        !active ||
        inFlight ||
        disconnectingRef.current ||
        serviceTransitionRef.current === null ||
        document.visibilityState !== "visible"
      ) {
        return;
      }
      const actEpoch = actionEpochRef.current;
      const seq = ++bgSyncSeqRef.current;
      inFlight = true;
      try {
        const st = await getTrafficStats();
        if (!active || !isBgFresh(seq, actEpoch)) return;
        await reconcileServiceSnapshot(null, st, seq, actEpoch, { preserveOnMissingSnap: true });
      } catch {
        if (active && isBgFresh(seq, actEpoch) && serviceTransitionRef.current === "syncing") {
          scheduleSyncRetry();
        }
      } finally {
        inFlight = false;
      }
    };

    const startTimerIfVisible = () => {
      if (document.visibilityState === "visible") {
        if (timerId === null) {
          timerId = window.setInterval(() => {
            void pollTransition();
          }, 2000);
        }
      } else {
        stopTimer();
      }
    };

    const onVis = () => {
      if (document.visibilityState === "visible") {
        startTimerIfVisible();
      } else {
        stopTimer();
      }
    };

    startTimerIfVisible();
    document.addEventListener("visibilitychange", onVis);
    return () => {
      active = false;
      stopTimer();
      document.removeEventListener("visibilitychange", onVis);
    };
  }, [serviceTransition, disconnecting, isBgFresh, reconcileServiceSnapshot, scheduleSyncRetry]);

  // Live refresh of stats panel only while it is visible on screen
  useEffect(() => {
    if (!showStatsPanel || tab !== "network") return;
    let active = true;
    const refresh = () => {
      if (!active || document.visibilityState !== "visible") return;
      void getVpnStats()
        .then((s) => {
          if (active) setVpnStats(s);
        })
        .catch(() => {});
    };
    refresh();
    if (!connected) {
      return () => {
        active = false;
      };
    }
    const id = window.setInterval(refresh, 2000);
    return () => {
      active = false;
      window.clearInterval(id);
    };
  }, [showStatsPanel, tab, connected]);

  const activeNode = useMemo(() => {
    const target = snapshot?.active_target;
    if (!target || target.kind !== "node") return null;
    return nodes.find((n) => n.id === target.node_id) ?? null;
  }, [snapshot, nodes]);

  const compatNodes = useMemo(
    () => nodes.filter((n) => !unsupportedXrayReason(n)),
    [nodes],
  );
  const nodeById = useMemo(
    () => new Map(nodes.map((n) => [n.id, n])),
    [nodes],
  );
  const lteFilter = useMemo(
    () => normalizeMobileLteFilter(smartSettings.lte_filter),
    [smartSettings.lte_filter],
  );
  const lteFilterActive = lteFilter.policy !== "off";
  const lteNodesCount = useMemo(
    () => nodes.filter((n) => n.is_lte === true).length,
    [nodes],
  );
  const activeNodeExcludedByLte =
    mode === "smart" &&
    activeNode?.is_lte === true &&
    (lteFilter.policy === "always_exclude" ||
      (lteFilter.policy === "cellular_only" && smartState?.network_kind !== "cellular"));

  // Преобразование готового снимка модуля Smart (с fallback на персистентный кэш после
  // перезапуска WebView или истечения 10-минутного TTL). В React нет собственной логики допуска.
  const reserveOrderRef = useRef<ReserveOrderState>({ runKey: null, order: [] });
  const { smartPool, latencies, speeds, serviceChecks, summary, poolMeta, nextReserveOrder } = useMemo(() => {
    const manualOverride =
      mode === "manual" && manualPing && manualPing.generation === smartState?.network_generation
        ? manualPing.values
        : null;
    const activeNodeId =
      (activeNodeExcludedByLte ? null : activeNode?.id) ?? smartState?.active_node_id ?? null;
    const isSelectingNow = Boolean(
      smartPhase || (smartState && smartState.phase !== "idle" && smartState.phase !== "measuring_winner"),
    );
    const restored = restoreSmartPoolView({
      smartState,
      cache: poolCache,
      compatNodes,
      activeNodeId,
      connected,
      isRunningNow: !!smartPhase,
      manualPingOverride: manualOverride,
      helpers: nodeMetaHelpers,
    });
    const selectionRunKey = smartState
      ? `${smartState.session_generation}:${smartState.network_generation}:${smartState.run_id}`
      : "pending";
    const stabilized = stabilizeReserveOrder(restored.rows, reserveOrderRef.current, {
      isRunningNow: isSelectingNow,
      runKey: selectionRunKey,
      activeNodeId,
      connected,
    });
    return {
      smartPool: stabilized.rows,
      latencies: restored.latencies,
      speeds: restored.speeds,
      serviceChecks: restored.serviceChecks,
      summary: restored.summary,
      poolMeta: restored.meta,
      nextReserveOrder: stabilized.next,
    };
  }, [compatNodes, smartState, poolCache, activeNode?.id, connected, smartPhase, manualPing, mode, nodeMetaHelpers]);

  useLayoutEffect(() => {
    reserveOrderRef.current = nextReserveOrder;
  }, [nextReserveOrder]);

  const comparisonActive = smartPool.find(item => item.id === smartState?.active_node_id);
  const comparisonReserve = smartPool.find(item => item.id !== smartState?.active_node_id &&
    !item.dead && item.stage === "done" && (item.outcome === "ready" || item.outcome === "slow"));

  const showServices = !poolMeta.stale && !poolMeta.networkChanged &&
    (smartSettings.check_telegram || smartSettings.check_youtube || smartSettings.check_instagram ||
      smartSettings.check_openai || smartSettings.check_cloudflare);

  const activeSmartPhase = smartState?.phase ?? "idle";
  const shouldPollActiveSmart =
    connected &&
    !smartPhase &&
    !disconnecting &&
    serviceTransition === null &&
    activeSmartPhase !== "idle" &&
    (activeSmartPhase !== "measuring_winner" || tab === "network");

  // Пока открыт экран, замечаем фоновые переключения Smart, смену сети и истечение срока наблюдений.
  useEffect(() => {
    if (!connected || smartPhase || disconnecting || serviceTransition !== null || shouldPollActiveSmart) return;
    let active = true;
    let inFlight = false;
    const sync = async () => {
      if (
        inFlight ||
        disconnectingRef.current ||
        serviceTransitionRef.current !== null ||
        document.visibilityState !== "visible"
      ) {
        return;
      }
      inFlight = true;
      const request = smartRequest.current;
      const actEpoch = actionEpochRef.current;
      const startSeq = bgSyncSeqRef.current;
      const [state, cached] = await Promise.all([
        getSmartState().catch(() => null),
        getSmartPoolCache().catch(() => null),
      ]);
      const changed = state?.connected && state.active_node_id && state.active_node_id !== activeNode?.id;
      const updated = changed ? await initialSnapshot().catch(() => null) : null;
      inFlight = false;
      if (
        active &&
        request === smartRequest.current &&
        actEpoch === actionEpochRef.current &&
        !disconnectingRef.current &&
        serviceTransitionRef.current === null &&
        !modePending.current
      ) {
        if (updated && startSeq === bgSyncSeqRef.current) setSnapshot(updated);
        setSmartState(state);
        if (cached) setPoolCache(cached);
      }
    };
    const timer = window.setInterval(sync, 5000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [connected, smartPhase, disconnecting, serviceTransition, shouldPollActiveSmart, activeNode?.id]);

  // Неблокирующий опрос активного подбора Smart (включая автостарт в VpnService)
  // и 4 МиБ замера скорости выбранного финалиста (замер скорости — только на экране сети).
  useEffect(() => {
    if (!shouldPollActiveSmart) return;
    let active = true;
    let inFlight = false;
    const prevActiveNodeId = activeNode?.id ?? null;
    const poll = () => {
      if (
        !active ||
        inFlight ||
        disconnectingRef.current ||
        serviceTransitionRef.current !== null ||
        document.visibilityState !== "visible"
      ) {
        return;
      }
      inFlight = true;
      const request = smartRequest.current;
      const actEpoch = actionEpochRef.current;
      const startSeq = bgSyncSeqRef.current;
      void getSmartState()
        .then(async (st) => {
          if (
            !active ||
            !st ||
            request !== smartRequest.current ||
            actEpoch !== actionEpochRef.current ||
            disconnectingRef.current ||
            serviceTransitionRef.current !== null ||
            modePending.current
          ) {
            return;
          }
          setSmartState(st);
          if (st.phase === "idle" || (activeSmartPhase !== "measuring_winner" && st.phase === "measuring_winner")) {
            // После setSmartState(st) смена phase на "idle" или "measuring_winner" запускает
            // cleanup этого эффекта и сбрасывает `active`, поэтому завершение перехода
            // отменяем только при unmount, disconnect, новом запросе или смене режима.
            const stillValid = () =>
              mountedRef.current &&
              request === smartRequest.current &&
              actEpoch === actionEpochRef.current &&
              !disconnectingRef.current &&
              serviceTransitionRef.current === null &&
              !modePending.current &&
              (st.phase !== "idle" || connectedRef.current);
            const [cached, updated] = await Promise.all([
              getSmartPoolCache().catch(() => null),
              st.active_node_id && st.active_node_id !== prevActiveNodeId
                ? initialSnapshot().catch(() => null)
                : Promise.resolve(null),
            ]);
            if (!stillValid()) {
              return;
            }
            if (cached) setPoolCache(cached);
            if (updated && startSeq === bgSyncSeqRef.current) setSnapshot(updated);
            if (st.phase === "idle") {
              getDnsState().then((d) => { if (stillValid()) setDnsState(d); }).catch(() => {});
              if (pendingStaleSubRefreshRef.current) {
                pendingStaleSubRefreshRef.current = false;
                void refreshSubsAndReloadNodesRef.current?.(true, request);
              }
            }
          }
        })
        .catch(() => {})
        .finally(() => { inFlight = false; });
    };
    const timer = window.setInterval(poll, activeSmartPhase === "measuring_winner" ? 500 : 450);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [shouldPollActiveSmart, activeSmartPhase, activeNode?.id]);

  const groupedBySource = useMemo(() => {
    const byId = new Map<string, { id: string; name: string; nodes: RedactedNodeView[] }>();
    for (const s of sources) {
      byId.set(s.id, { id: s.id, name: s.name, nodes: [] });
    }
    for (const n of nodes) {
      const sid = n.source_id ?? "local";
      if (!byId.has(sid)) byId.set(sid, { id: sid, name: t("Servers", undefined, "ru"), nodes: [] });
      byId.get(sid)!.nodes.push(n);
    }
    for (const g of byId.values()) {
      g.nodes.sort((a, b) => {
        const ab = unsupportedXrayReason(a) ? 1 : 0;
        const bb = unsupportedXrayReason(b) ? 1 : 0;
        if (ab !== bb) return ab - bb;
        const al = latencies[a.id] ?? 99999;
        const bl = latencies[b.id] ?? 99999;
        return al - bl;
      });
    }
    return Array.from(byId.values()).filter((g) => g.nodes.length > 0);
  }, [sources, nodes, latencies]);

  // Обновление подписок с авто-перетестом Direct DNS при сбое резолва/доступа
  const refreshSubsAndReloadNodes = useCallback(
    async (onlyIfStale: boolean, request?: number): Promise<RedactedNodeView[]> => {
      const actEpoch = actionEpochRef.current;
      const startSeq = bgSyncSeqRef.current;
      const cancelled = () =>
        (request !== undefined && request !== smartRequest.current) ||
        actEpoch !== actionEpochRef.current ||
        disconnectingRef.current;
      const urlSources = sources.filter((s) => s.has_url && s.enabled);
      if (urlSources.length === 0) return compatNodes;
      if (onlyIfStale) {
        if (!smartSettings.sub_auto_update_enabled) return compatNodes;
        const maxAgeSec = Math.max(1, smartSettings.sub_auto_update_hours) * 3600;
        const nowSec = Math.floor(Date.now() / 1000);
        const stale = urlSources.some((s) => isStaleSubscription(s, nowSec, maxAgeSec));
        if (!stale) return compatNodes;
      }
      const attemptRefresh = async () => {
        const curSnap = await initialSnapshot();
        if (cancelled()) return null;
        const res = await refreshAllSubscriptions(extractRevision(curSnap.revision));
        if (cancelled()) return null;
        applySubSnapshot(res.snapshot, actEpoch, startSeq);
        return res;
      };
      try {
        const res = await attemptRefresh();
        if (res && shouldRetrySubscriptionRefresh(res)) {
          const freshDns = await probeDns(true, false).catch(() => null);
          if (freshDns) setDnsState(freshDns);
          await attemptRefresh().catch(() => {});
        }
      } catch {
        if (cancelled()) return compatNodes;
        const freshDns = await probeDns(true, false).catch(() => null);
        if (freshDns) setDnsState(freshDns);
        await attemptRefresh().catch(() => {});
      }
      if (cancelled()) return compatNodes;
      const [freshNodes, freshSources] = await Promise.all([
        listNodes().catch(() => nodes),
        listSources().catch(() => sources),
      ]);
      if (cancelled()) return compatNodes;
      setNodes(freshNodes);
      setSources(freshSources);
      return freshNodes.filter((n) => !unsupportedXrayReason(n));
    },
    [sources, nodes, compatNodes, smartSettings, applySubSnapshot],
  );

  useEffect(() => {
    refreshSubsAndReloadNodesRef.current = refreshSubsAndReloadNodes;
  }, [refreshSubsAndReloadNodes]);

  // Единый запуск модуля Smart (Rust `umiray-core::smart` через FFI/Kotlin):
  // одни и те же правила допуска, глубины, проверки маршрута и отката в UI и фоне.
  const runSmartSelection = useCallback(
    async (
      connectWinner: boolean,
      refreshSubsMode: "none" | "stale" | "force" = "none",
      triggerOverride?: "startup" | "manual-refresh",
    ) => {
      if (compatNodes.length === 0) {
        notifyErr(t("Add a subscription using the + button first", undefined, "ru"));
        return;
      }
      if (
        smartPhase ||
        modePending.current ||
        disconnecting ||
        isVisibleTransitionActive()
      ) {
        return;
      }
      setShowStatsPanel(false);
      setConfirmResetStats(false);
      const request = ++smartRequest.current;
      const epoch = bumpActionEpoch();
      if (!connected && connectWinner) setConnectingSync(true);
      setLastError(null);
      let pollId: number | null = null;

      try {
        if (refreshSubsMode === "force") {
          setSmartPhase(t("updating subscriptions…", undefined, "ru"));
          await refreshSubsAndReloadNodes(false, request);
        }

        if (
          request !== smartRequest.current ||
          epoch !== actionEpochRef.current ||
          disconnectingRef.current ||
          isVisibleTransitionActive()
        ) {
          return;
        }
        let tunnelUp = connectedRef.current;
        let skipManagedSelection = false;
        if (connectWinner && !tunnelUp) {
          setSmartPhase(t("starting core…", undefined, "ru"));
          const bootSnap = await connectVpn(true, false);
          if (
            request !== smartRequest.current ||
            epoch !== actionEpochRef.current ||
            disconnectingRef.current
          ) {
            return;
          }
          setSnapshot(bootSnap);
          if (bootSnap.connection?.state === "error") {
            setLastError(bootSnap.connection.message);
            notifyErr(bootSnap.connection.message);
            return;
          }
          tunnelUp = isSnapshotConnected(bootSnap);
          if (tunnelUp) {
            connectedSinceRef.current = Date.now();
            // После подтверждения туннеля подбор больше не блокирует отключение VPN.
            setConnectingSync(false);
            const bootTargetId =
              bootSnap.active_target?.kind === "node" ? bootSnap.active_target.node_id : null;
            if (bootTargetId) {
              const latestNodes = await listNodes().catch(() => nodes);
              if (
                request !== smartRequest.current ||
                epoch !== actionEpochRef.current ||
                disconnectingRef.current
              ) {
                return;
              }
              setNodes(latestNodes);
              const bootNode = latestNodes.find((n) => n.id === bootTargetId) ?? nodeById.get(bootTargetId);
              if (bootNode?.protocol === "xray-profile") {
                skipManagedSelection = true;
              }
            }
          }
        }

        if (!tunnelUp) {
          notifyErr(t("Connect VPN to run the transfer check through servers", undefined, "ru"));
          return;
        }
        if (
          request !== smartRequest.current ||
          epoch !== actionEpochRef.current ||
          disconnectingRef.current ||
          isVisibleTransitionActive()
        ) {
          return;
        }

        let selectionStillActive = false;
        if (!skipManagedSelection) {
          setSmartPhase(t("smart selection…", undefined, "ru"));
          let polling = false;
          pollId = window.setInterval(() => {
            if (polling || document.visibilityState !== "visible") return;
            polling = true;
            void getSmartState()
              .then((st) => {
                if (!st || request !== smartRequest.current || pollId === null) return;
                if (st.phase_label) setSmartPhase(st.phase_label);
                setSmartState(st);
              })
              .catch(() => {})
              .finally(() => { polling = false; });
          }, 450);

          smartPolls.current.add(pollId);
          const trigger =
            triggerOverride ?? (refreshSubsMode === "force" ? "manual-refresh" : "startup");
          const result = await runNativeSmartSelection(trigger);
          if (request !== smartRequest.current || epoch !== actionEpochRef.current) return;
          setSnapshot(result.snapshot);
          setSmartState(result.state);
          getSmartPoolCache().then(setPoolCache).catch(() => {});

          selectionStillActive = result.state.phase !== "idle";
          if (!selectionStillActive) {
            const dec = result.state.last_decision;
            if (dec.kind === "failed") {
              setLastError(dec.message);
              notifyErr(dec.message);
            } else if (dec.kind === "backoff") {
              notifyErr(dec.reason);
            } else if (dec.kind === "rolled-back") {
              notifyErr(t("Rolled back to previous server: {reason}", { reason: dec.reason }, "ru"));
            } else if (dec.kind === "wait-for-network") {
              notifyErr(t("No active network to check servers", undefined, "ru"));
            }
            getDnsState().then(setDnsState).catch(() => {});
          }
        } else {
          getDnsState().then(setDnsState).catch(() => {});
        }
        // Смена ревизии подписок во время проверки отменила бы подбор.
        if (refreshSubsMode === "stale") {
          if (selectionStillActive) {
            pendingStaleSubRefreshRef.current = true;
          } else {
            pendingStaleSubRefreshRef.current = false;
            setSmartPhase(null);
            await refreshSubsAndReloadNodes(true, request);
          }
        }
      } catch (e) {
        if (request !== smartRequest.current || epoch !== actionEpochRef.current) return;
        const msg = String(e);
        setLastError(msg);
        notifyErr(msg);
      } finally {
        if (pollId !== null && smartPolls.current.delete(pollId)) window.clearInterval(pollId);
        pollId = null;
        if (request === smartRequest.current) {
          setSmartPhase(null);
          setConnectingSync(false);
        }
      }
    },
    [compatNodes, connected, smartPhase, disconnecting, refreshSubsAndReloadNodes, notifyErr, bumpActionEpoch, setConnectingSync, isVisibleTransitionActive],
  );

  // В Ручном режиме ↻ обновляет подписки + список серверов + пинги (без замера скорости!)
  const runManualProbe = useCallback(async () => {
    if (
      compatNodes.length === 0 ||
      manualProbing ||
      connecting ||
      disconnecting ||
      serviceTransitionRef.current === "recovering" ||
      serviceTransitionRef.current === "connecting"
    ) {
      return;
    }
    setShowStatsPanel(false);
    setConfirmResetStats(false);
    setManualProbing(true);
    try {
      const freshCompat = await refreshSubsAndReloadNodes(false);
      const ids = freshCompat.map((n) => n.id);
      const pingEntries = await smartProbePing(ids);
      const pingMap: Record<string, number | null> = {};
      for (const e of pingEntries) pingMap[e.node_id] = e.warm_ms;
      setManualPing({ generation: smartState?.network_generation ?? 0, values: pingMap });
      getSmartPoolCache().then(setPoolCache).catch(() => {});
      notifyOk(t("Subscriptions and pings updated", undefined, "ru"));
    } catch (e) {
      notifyErr(String(e));
    } finally {
      setManualProbing(false);
    }
  }, [compatNodes, manualProbing, connecting, disconnecting, refreshSubsAndReloadNodes, notifyOk, notifyErr, smartState?.network_generation]);

  const handleHeaderRefresh = () => {
    if (
      serviceTransitionRef.current === "recovering" ||
      serviceTransitionRef.current === "connecting" ||
      disconnectingRef.current ||
      connectingRef.current
    ) {
      return;
    }
    setShowStatsPanel(false);
    setConfirmResetStats(false);
    if (mode === "smart") {
      void runSmartSelection(connected, "force");
    } else {
      void runManualProbe();
    }
  };

  const handleToggleStatsPanel = () => {
    setConfirmResetStats(false);
    setShowStatsPanel((prev) => !prev);
  };

  const handleResetVpnStats = async () => {
    if (!confirmResetStats) {
      setConfirmResetStats(true);
      return;
    }
    setConfirmResetStats(false);
    try {
      const fresh = await resetVpnStats();
      setVpnStats(fresh);
      if (connected && fresh.session_started_at_ms > 0) {
        connectedSinceRef.current = fresh.session_started_at_ms;
      }
      notifyOk(t("Statistics reset", undefined, "ru"));
    } catch (e) {
      notifyErr(String(e));
    }
  };

  const jumpToDefaultTraffic = () => {
    setTab("routes");
    setHighlightDefaultTraffic(true);
    window.setTimeout(() => {
      defaultTrafficRef.current?.scrollIntoView({ behavior: "smooth", block: "end" });
    }, 40);
    window.setTimeout(() => setHighlightDefaultTraffic(false), 1400);
  };

  const jumpToLteFilterSettings = () => {
    setTab("settings");
    setHighlightLteFilter(true);
    window.setTimeout(() => {
      lteFilterRef.current?.scrollIntoView({ behavior: "smooth", block: "center" });
    }, 40);
    window.setTimeout(() => setHighlightLteFilter(false), 1400);
  };

  const handleProbeDirectDns = async () => {
    if (busyProbeDirectDns) return;
    setBusyProbeDirectDns(true);
    try {
      const next = await probeDns(true, false, "direct");
      setDnsState(next);
      const best = next.direct_ranked[0];
      notifyOk(best ? t("Direct DNS: {label} ({ms} ms)", { label: best.label, ms: best.latency_ms }, "ru") : t("Direct DNS checked", undefined, "ru"));
    } catch (e) {
      notifyErr(String(e));
    } finally {
      setBusyProbeDirectDns(false);
    }
  };

  const handleProbeProxyDns = async () => {
    if (busyProbeProxyDns) return;
    if (!connected) {
      notifyErr(t("Connect VPN first to select Proxy DNS through the tunnel", undefined, "ru"));
      return;
    }
    setBusyProbeProxyDns(true);
    try {
      const next = await probeDns(true, true, "proxy");
      setDnsState(next);
      const best = next.proxy_best ?? next.proxy_ranked[0];
      notifyOk(best ? t("Proxy DNS: {label} ({ms} ms)", { label: best.label, ms: best.latency_ms }, "ru") : t("Proxy DNS checked", undefined, "ru"));
    } catch (e) {
      notifyErr(String(e));
    } finally {
      setBusyProbeProxyDns(false);
    }
  };

  const handleTogglePower = async () => {
    if (disconnectingRef.current || modePending.current) return;
    if (connectingRef.current || serviceTransitionRef.current === "connecting") {
      ++smartRequest.current;
      const epoch = bumpActionEpoch();
      const wasExternal = serviceTransitionRef.current === "connecting" && !connectingRef.current;
      pendingVpnStateDuringStopRef.current = null;
      setSmartPhase(null);
      setTransition(null);
      setDisconnectingSync(true);
      try {
        await cancelConnectVpn();
        const fresh = await initialSnapshot();
        if (epoch === actionEpochRef.current) {
          setSnapshot(fresh);
          setLastError(null);
        }
      } catch (e) {
        if (epoch === actionEpochRef.current) {
          if (wasExternal) setTransition("connecting");
          notifyErr(String(e));
        }
      } finally {
        bumpActionEpoch();
        setDisconnectingSync(false);
        setConnectingSync(false);
        const pending = pendingVpnStateDuringStopRef.current;
        pendingVpnStateDuringStopRef.current = null;
        if (pending !== null && pending !== "disconnected") {
          void syncServiceState({ hint: pending });
        }
      }
      return;
    }
    setShowStatsPanel(false);
    setConfirmResetStats(false);
    if (!connected && !isVisibleTransitionActive() && compatNodes.length === 0) {
      if (nodes.length > 0) {
        const reasons = [...new Set(nodes.map(unsupportedXrayReason).filter((reason): reason is string => !!reason))];
        notifyErr(incompatibleImportMessage(reasons.slice(0, 3)));
      } else {
        setSheetAddOpen(true);
      }
      return;
    }
    if (connected || serviceTransitionRef.current === "recovering") {
      ++smartRequest.current;
      const epoch = bumpActionEpoch();
      const wasRecovering = serviceTransitionRef.current === "recovering";
      pendingVpnStateDuringStopRef.current = null;
      setSmartPhase(null);
      setTransition(null);
      setDisconnectingSync(true);
      try {
        const next = await disconnectVpn();
        if (epoch === actionEpochRef.current) {
          setSnapshot(next);
          setLastError(null);
          setTransition(null);
        }
      } catch (e) {
        if (epoch === actionEpochRef.current) {
          if (wasRecovering) setTransition("recovering");
          notifyErr(String(e));
        }
      } finally {
        const finalEpoch = bumpActionEpoch();
        setDisconnectingSync(false);
        const pending = pendingVpnStateDuringStopRef.current;
        pendingVpnStateDuringStopRef.current = null;
        if (pending !== null && pending !== "disconnected") {
          void syncServiceState({ hint: pending });
        } else {
          void getSmartState()
            .then((st) => {
              if (
                st &&
                mountedRef.current &&
                finalEpoch === actionEpochRef.current &&
                !disconnectingRef.current &&
                !modePending.current
              ) {
                setSmartState(st);
              }
            })
            .catch(() => {});
        }
      }
      return;
    }

    if (import.meta.env.VITE_SMART_BASELINE === "1") {
      (window as Window & { UmirayBaselineTap?: { mark(): void } }).UmirayBaselineTap?.mark();
    }
    if (mode === "smart" && (activeNode?.protocol !== "xray-profile" || activeNodeExcludedByLte)) {
      await runSmartSelection(true, "stale");
    } else {
      const request = ++smartRequest.current;
      const epoch = bumpActionEpoch();
      setTransition(null);
      setConnectingSync(true);
      setLastError(null);
      try {
        const freshNodes = await refreshSubsAndReloadNodes(true, request);
        if (request !== smartRequest.current || epoch !== actionEpochRef.current) return;
        if (!freshNodes.length) {
          notifyErr(incompatibleImportMessage());
          return;
        }
        const next = await connectVpn(true, false);
        if (request !== smartRequest.current || epoch !== actionEpochRef.current) return;
        setSnapshot(next);
        getDnsState().then(setDnsState).catch(() => {});
        if (next.connection?.state === "error") {
          setLastError(next.connection.message);
          notifyErr(next.connection.message);
        } else {
          connectedSinceRef.current = Date.now();
        }
      } catch (e) {
        if (request !== smartRequest.current || epoch !== actionEpochRef.current) return;
        const msg = String(e);
        setLastError(msg);
        notifyErr(msg);
      } finally {
        if (request === smartRequest.current) setConnectingSync(false);
      }
    }
  };

  const inlineSmartPhase =
    smartPhase || (smartState && smartState.phase !== "idle" ? smartState.phase_label || null : null);

  const handleSelectNode = async (nodeId: string, from: ConnectMode) => {
    if (
      modePending.current ||
      mode !== from ||
      connecting ||
      disconnecting ||
      serviceTransitionRef.current === "recovering" ||
      serviceTransitionRef.current === "connecting" ||
      smartPhase
    ) {
      return;
    }
    const smartSelectable = smartState?.phase === "idle" || smartState?.phase === "measuring_winner";
    if (from === "smart" && (!connected || !smartSelectable || nodeId === activeNode?.id || poolMeta.stale ||
        poolMeta.networkChanged || !smartPool.some((n) => n.id === nodeId && !n.dead && !n.activeFallback))) return;
    // Выбор в списке Smart меняет выход без перехода в ручной режим.
    ++smartRequest.current;
    const actEpoch = bumpActionEpoch();
    const startSeq = bgSyncSeqRef.current;
    modePending.current = true;
    setConnectingSync(true);
    setShowStatsPanel(false);
    setConfirmResetStats(false);
    let latestSnap: ServiceSnapshot | null = null;
    try {
      const targetNode = nodes.find((n) => n.id === nodeId);
      const isNonCellular =
        smartState?.network_kind === "wifi" || smartState?.network_kind === "ethernet";
      if (
        from === "manual" &&
        lteFilterActive &&
        isNonCellular &&
        targetNode?.is_lte === true
      ) {
        notifyWarn(
          t("LTE server selected on a wired or Wi-Fi network", undefined, "ru"),
        );
      }
      const label = targetNode ? stripLeadingFlag(targetNode.display_name ?? targetNode.name ?? nodeId) : nodeId;
      const next = await selectTarget(rev, { kind: "node", node_id: nodeId });
      if (actEpoch !== actionEpochRef.current || disconnectingRef.current) return;
      latestSnap = next;
      if (startSeq === bgSyncSeqRef.current) setSnapshot(next);
      // Android синхронизирует выбор с автоматом под общей блокировкой select_target.
      if (isSnapshotConnected(next)) {
        const result = await switchActiveProxy(nodeId, label);
        if (actEpoch !== actionEpochRef.current || disconnectingRef.current) return;
        const status = typeof result === "boolean" ? (result ? "switched" : "reload_required") : result.status;
        if (status === "reload_required") {
          const reloaded = await connectVpn(true, false);
          if (actEpoch !== actionEpochRef.current || disconnectingRef.current) return;
          latestSnap = reloaded;
          if (startSeq === bgSyncSeqRef.current) setSnapshot(reloaded);
          if (reloaded.connection?.state === "error") {
            setLastError(reloaded.connection.message);
            notifyErr(reloaded.connection.message);
          }
        } else if (status === "cancelled" || status === "stale_session") {
          const fresh = await initialSnapshot();
          if (actEpoch !== actionEpochRef.current || disconnectingRef.current) return;
          latestSnap = fresh;
          if (startSeq === bgSyncSeqRef.current) setSnapshot(fresh);
        }
      }
      if (
        bgSyncSeqRef.current !== startSeq ||
        !latestSnap ||
        !isSnapshotConnected(latestSnap)
      ) {
        const staleSelectSnap = bgSyncSeqRef.current !== startSeq;
        const seq = ++bgSyncSeqRef.current;
        const traffic = await getTrafficStats().catch(() => null);
        if (isBgFresh(seq, actEpoch)) {
          await reconcileServiceSnapshot(staleSelectSnap ? null : latestSnap, traffic, seq, actEpoch);
        }
      }
      const state = await getSmartState();
      if (state && actEpoch === actionEpochRef.current && !disconnectingRef.current) {
        setSmartState(state);
      }
      getSmartPoolCache().then(setPoolCache).catch(() => {});
    } catch (e) {
      if (actEpoch === actionEpochRef.current && !disconnectingRef.current) {
        notifyErr(String(e));
        await loadAll();
      }
    } finally {
      modePending.current = false;
      setConnectingSync(false);
    }
  };

  const handleSetConnectMode = useCallback(async (nextMode: ConnectMode) => {
    if (modePending.current || connecting || disconnecting) return;
    setShowStatsPanel(false);
    setConfirmResetStats(false);
    modePending.current = true;
    try {
      const st = await setSmartManualMode(nextMode === "manual");
      if (st) setSmartState(st);
      if (nextMode === "manual") {
        ++smartRequest.current;
        setSmartPhase(null);
      }
      setMode(nextMode);
    } catch (e) {
      notifyErr(String(e));
    } finally {
      modePending.current = false;
    }
  }, [connecting, disconnecting, notifyErr]);

  const saveSmartSettings = useCallback(
    (
      patchOrUpdater:
        | Partial<MobileSmartSettings>
        | ((current: MobileSmartSettings) => Partial<MobileSmartSettings> | null),
    ): Promise<MobileSmartSettings | null> => {
      if (!smartSettingsLoadedRef.current) {
        notifyErr(
          t("Could not load Smart settings. Please try again.", undefined, "ru"),
        );
        return Promise.resolve(null);
      }
      const run = async (): Promise<MobileSmartSettings | null> => {
        if (!smartSettingsLoadedRef.current) {
          notifyErr(
            t("Could not load Smart settings. Please try again.", undefined, "ru"),
          );
          return null;
        }
        const current = smartSettingsRef.current;
        const patch =
          typeof patchOrUpdater === "function" ? patchOrUpdater(current) : patchOrUpdater;
        if (patch === null) return current;
        const lteChanged = patch.lte_filter !== undefined;
        const next: MobileSmartSettings = {
          ...current,
          ...patch,
          lte_filter: normalizeMobileLteFilter(patch.lte_filter ?? current.lte_filter),
        };
        try {
          const saved = await setSmartSettings(next);
          if (mountedRef.current) {
            setSmartSettingsSync(saved);
            if (lteChanged) {
              setPoolCache((prev) => ({
                ...EMPTY_SMART_POOL_CACHE,
                manual_pings: prev.manual_pings,
                manual_pings_updated_at_ms: prev.manual_pings_updated_at_ms,
              }));
            }
          } else {
            smartSettingsRef.current = saved;
          }
          const st = await getSmartState().catch(() => null);
          if (st && mountedRef.current) setSmartState(st);
          return saved;
        } catch (e) {
          if (mountedRef.current) notifyErr(String(e));
          return null;
        }
      };
      const task = smartSettingsQueueRef.current.then(run, run);
      smartSettingsQueueRef.current = task.then(
        () => undefined,
        () => undefined,
      );
      return task;
    },
    [notifyErr, setSmartSettingsSync],
  );

  const handleUpdateSmartSettings = (patch: Partial<MobileSmartSettings>) =>
    saveSmartSettings(patch);

  const handleUpdateLteFilter = async (patch: Partial<MobileLteNodeFilter>) => {
    const saved = await saveSmartSettings((current) => ({
      lte_filter: normalizeMobileLteFilter({
        ...normalizeMobileLteFilter(current.lte_filter),
        ...patch,
      }),
    }));
    if (!saved) return;
    const nextNodes = await listNodes().catch(() => null);
    if (nextNodes && mountedRef.current) setNodes(nextNodes);
  };

  const handleAddLteKeyword = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    const cleaned = lteKeywordDraft.trim().toLowerCase();
    if (!cleaned) return;
    setLteKeywordDraft("");
    const saved = await saveSmartSettings((current) => {
      const curFilter = normalizeMobileLteFilter(current.lte_filter);
      if (curFilter.keywords.some((k) => k.trim().toLowerCase() === cleaned)) {
        return null;
      }
      if (curFilter.keywords.length >= 64) return null;
      return {
        lte_filter: {
          ...curFilter,
          keywords: [...curFilter.keywords, cleaned],
        },
      };
    });
    if (!saved) return;
    const nextNodes = await listNodes().catch(() => null);
    if (nextNodes && mountedRef.current) setNodes(nextNodes);
  };

  const handleRemoveLteKeyword = async (keyword: string) => {
    const saved = await saveSmartSettings((current) => {
      const curFilter = normalizeMobileLteFilter(current.lte_filter);
      return {
        lte_filter: {
          ...curFilter,
          keywords: curFilter.keywords.filter((k) => k !== keyword),
        },
      };
    });
    if (!saved) return;
    const nextNodes = await listNodes().catch(() => null);
    if (nextNodes && mountedRef.current) setNodes(nextNodes);
  };

  const handleResetLteKeywords = async () => {
    setLteKeywordDraft("");
    await handleUpdateLteFilter({ keywords: [...DEFAULT_MOBILE_LTE_KEYWORDS] });
  };

  const handleSetNodeLteOverride = async (
    nodeId: string,
    lteOverride: MobileLteNodeOverride | null,
  ) => {
    if (busyLteNodeId) return;
    setBusyLteNodeId(nodeId);
    try {
      const nextSnap = await mobileSetNodeLteOverride(nodeId, lteOverride);
      if (nextSnap && mountedRef.current) setSnapshot(nextSnap);
      if (mountedRef.current) {
        setPoolCache((prev) => ({
          ...EMPTY_SMART_POOL_CACHE,
          manual_pings: prev.manual_pings,
          manual_pings_updated_at_ms: prev.manual_pings_updated_at_ms,
        }));
      }
      const [nextNodes, nextState] = await Promise.all([
        listNodes().catch(() => null),
        getSmartState().catch(() => null),
      ]);
      if (nextNodes && mountedRef.current) setNodes(nextNodes);
      if (nextState && mountedRef.current) setSmartState(nextState);
    } catch (e) {
      notifyErr(String(e));
    } finally {
      if (mountedRef.current) setBusyLteNodeId(null);
    }
  };

  const openLogsSheet = async () => {
    setSheetLogsOpen(true);
    setLogsLoading(true);
    try {
      const data = await getAppLogs();
      setLogsData(data);
    } catch (e) {
      notifyErr(String(e));
    } finally {
      setLogsLoading(false);
    }
  };

  const refreshLogs = async () => {
    setLogsLoading(true);
    try {
      setLogsData(await getAppLogs());
    } catch (e) {
      notifyErr(String(e));
    } finally {
      setLogsLoading(false);
    }
  };

  const handleClearLogs = async () => {
    try {
      await clearAppLogs();
      setLogsData({ app_logs: [], core_logs: [] });
      notifyOk(t("Logs cleared", undefined, "ru"));
    } catch (e) {
      notifyErr(String(e));
    }
  };

  const applyRoutingPatch = async (
    patch: Partial<MobileRoutingState>,
  ): Promise<{ ok: true } | { ok: false; error: string }> => {
    if (disconnectingRef.current) return { ok: false, error: "" };
    if (!routingLoadedRef.current) {
      const message = t(
        "Could not load routing settings. Please try again.",
        undefined,
        "ru",
      );
      notifyErr(message);
      return { ok: false, error: message };
    }
    setShowStatsPanel(false);
    setConfirmResetStats(false);
    const actEpoch = actionEpochRef.current;
    const startSeq = bgSyncSeqRef.current;
    const routingSeq = ++routingSeqRef.current;
    const prevRouting = routing;
    const nextRouting: MobileRoutingState = {
      ...routing,
      ...patch,
      categories: patch.categories ? { ...routing.categories, ...patch.categories } : routing.categories,
      site_rules: patch.site_rules ?? routing.site_rules ?? [],
    };
    setRouting(nextRouting);
    let saved: { snapshot: ServiceSnapshot; routing: MobileRoutingState };
    try {
      saved = await setMobileRouting(rev, nextRouting);
    } catch (e) {
      const message = String(e);
      if (actEpoch === actionEpochRef.current && !disconnectingRef.current) {
        notifyErr(message);
        if (mountedRef.current && routingSeq === routingSeqRef.current) {
          setRouting(prevRouting);
        }
        await loadAll();
      } else if (mountedRef.current && routingSeq === routingSeqRef.current) {
        try {
          const fresh = await getMobileRouting();
          if (mountedRef.current && routingSeq === routingSeqRef.current) {
            setRouting(normalizeMobileRouting(fresh));
            setRoutingLoadedSync(true);
            setRoutingLoadError(false);
          }
        } catch {
          if (mountedRef.current && routingSeq === routingSeqRef.current) {
            setRouting(prevRouting);
          }
        }
      }
      return { ok: false, error: message };
    }

    const confirmedRouting = normalizeMobileRouting(saved.routing);
    if (mountedRef.current && routingSeq === routingSeqRef.current) {
      setRouting(confirmedRouting);
      setRoutingLoadedSync(true);
      setRoutingLoadError(false);
    }
    if (actEpoch !== actionEpochRef.current || disconnectingRef.current) {
      return { ok: true };
    }
    applySubSnapshot(saved.snapshot, actEpoch, startSeq);
    if (
      actEpoch === actionEpochRef.current &&
      !disconnectingRef.current &&
      serviceTransitionRef.current === null &&
      connectedRef.current &&
      isSnapshotConnected(saved.snapshot)
    ) {
      try {
        const reloaded = await connectVpn(true, false);
        if (actEpoch === actionEpochRef.current && !disconnectingRef.current) {
          setSnapshot(reloaded);
        }
      } catch (e) {
        const message = String(e);
        if (actEpoch === actionEpochRef.current && !disconnectingRef.current) {
          notifyErr(message);
          await loadAll();
        }
        // Запись маршрутизации уже подтверждена в SQLite — не откатываем confirmedRouting!
        return { ok: false, error: message };
      }
    }
    return { ok: true };
  };

  const handleSitePatternChange = (value: string) => {
    setSitePatternDraft(value);
    setSiteRuleError(null);
    if (!siteMatchTypeTouchedRef.current) {
      const trimmed = value.trim().toLowerCase();
      if (trimmed && isValidIpOrCidr(trimmed)) {
        setSiteMatchType("cidr");
        setSiteAutoDetectedCidr(true);
      } else {
        setSiteMatchType("domain_suffix");
        setSiteAutoDetectedCidr(false);
      }
    }
  };

  const handleSelectSiteMatchType = (next: SiteExclusionMatchType) => {
    siteMatchTypeTouchedRef.current = true;
    setSiteMatchType(next);
    setSiteAutoDetectedCidr(false);
    setSiteRuleError(null);
  };

  const handleAddSiteRule = async (event: React.FormEvent) => {
    event.preventDefault();
    if (busySiteRuleRef.current || isVisibleTransition || disconnecting) return;
    if (!routingLoadedRef.current) {
      const message = t(
        "Could not load routing settings. Please try again.",
        undefined,
        "ru",
      );
      setSiteRuleError(message);
      notifyErr(message);
      return;
    }
    const trimmed = sitePatternDraft.trim().toLowerCase();
    const effectiveMatchType: SiteExclusionMatchType =
      !siteMatchTypeTouchedRef.current && trimmed && isValidIpOrCidr(trimmed) ? "cidr" : siteMatchType;
    const validated = validateSiteExclusionInput(sitePatternDraft, effectiveMatchType);
    if (!validated.ok) {
      setSiteRuleError(validated.error);
      return;
    }
    const currentRules = routing.site_rules ?? [];
    if (
      currentRules.some(
        (rule) =>
          rule.match_type === effectiveMatchType &&
          normalizeSiteRuleKey(rule.pattern, rule.match_type) === validated.pattern,
      )
    ) {
      setSiteRuleError(t("A rule for this address already exists.", undefined, "ru"));
      return;
    }
    const nextRule: SiteExclusionRule = {
      pattern: validated.pattern,
      match_type: effectiveMatchType,
      action: siteAction,
    };
    setSiteRuleError(null);
    busySiteRuleRef.current = true;
    setBusySiteRule(true);
    try {
      const result = await applyRoutingPatch({ site_rules: [...currentRules, nextRule] });
      if (result.ok) {
        setSitePatternDraft("");
        siteMatchTypeTouchedRef.current = false;
        setSiteMatchType("domain_suffix");
        setSiteAutoDetectedCidr(false);
      } else if (result.error) {
        setSiteRuleError(result.error);
      }
    } finally {
      busySiteRuleRef.current = false;
      setBusySiteRule(false);
    }
  };

  const handleDeleteSiteRule = async (index: number) => {
    if (busySiteRuleRef.current || isVisibleTransition || disconnecting) return;
    if (!routingLoadedRef.current) {
      const message = t(
        "Could not load routing settings. Please try again.",
        undefined,
        "ru",
      );
      setSiteRuleError(message);
      notifyErr(message);
      return;
    }
    const currentRules = routing.site_rules ?? [];
    const nextRules = currentRules.filter((_, idx) => idx !== index);
    setSiteRuleError(null);
    busySiteRuleRef.current = true;
    setBusySiteRule(true);
    try {
      const result = await applyRoutingPatch({ site_rules: nextRules });
      if (!result.ok && result.error) {
        setSiteRuleError(result.error);
      }
    } finally {
      busySiteRuleRef.current = false;
      setBusySiteRule(false);
    }
  };

  const canPreviewImport = !sheetAddOpen || !subInput.trim();

  const takeImport = useCallback(function take() {
    if (!canTakePendingImport.current) return;
    if (pendingImportRead.current) {
      recheckPendingImport.current = true;
      return;
    }
    pendingImportRead.current = true;
    recheckPendingImport.current = false;
    void takePendingImport().catch(() => null).then((request) => {
      pendingImportRead.current = false;
      if (request) {
        canTakePendingImport.current = false;
        setPendingImport(request);
      } else if (recheckPendingImport.current) {
        take();
      }
    });
  }, []);

  useEffect(() => {
    canTakePendingImport.current = canPreviewImport && !busyImport && !pendingImport;
    takeImport();
  }, [canPreviewImport, busyImport, pendingImport, takeImport]);

  useEffect(() => {
    const onVisible = () => {
      if (document.visibilityState === "visible") takeImport();
    };
    window.addEventListener("umiray:pending-import", takeImport);
    window.addEventListener("focus", takeImport);
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      window.removeEventListener("umiray:pending-import", takeImport);
      window.removeEventListener("focus", takeImport);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [takeImport]);

  useEffect(() => {
    if (!pendingImport || !canPreviewImport || busyImport) return;
    setPendingImport(null);
    if (pendingImport.error) {
      notifyErr(importErrorMessage(pendingImport.error));
      return;
    }
    if (!pendingImport.text) return;
    ++addInputRequest.current;
    autoInput.current = false;
    autoName.current = !pendingImport.name;
    setSubInput(pendingImport.text);
    setSubName(pendingImport.name || detectSubscriptionInput(pendingImport.text).suggestedName);
    setSheetAddOpen(true);
  }, [canPreviewImport, busyImport, pendingImport, notifyErr]);

  const detectedInput = useMemo(() => detectSubscriptionInput(subInput), [subInput]);

  const openAddSheet = () => {
    setSheetAddOpen(true);
    if (sheetAddOpen || subInput.trim() || busyImport) return;
    const request = ++addInputRequest.current;
    void (async () => {
      try {
        const text = await readClipboard({ automatic: true });
        if (request !== addInputRequest.current) return;
        const detected = detectClipboardPayload(text);
        if (!detected) {
          lastAutoConsumedClipboardHash.current = null;
          return;
        }
        const hash = await clipboardPayloadHash(text);
        if (request !== addInputRequest.current || hash === lastAutoConsumedClipboardHash.current) return;
        const preview = await previewClipboardImport(text.trim());
        if (request !== addInputRequest.current) return;
        lastAutoConsumedClipboardHash.current = hash;
        if (preview.kind === "invalid" || preview.added === 0) return;
        autoInput.current = true;
        setSubInput(text.trim());
        if (!subName.trim()) {
          autoName.current = true;
          setSubName(detected.suggestedName);
        }
      } catch {
        // The native error may contain clipboard data.
      }
    })();
  };

  const closeAddSheet = () => {
    ++addInputRequest.current;
    if (autoInput.current) setSubInput("");
    if (autoName.current) setSubName("");
    autoInput.current = false;
    autoName.current = false;
    setSheetAddOpen(false);
  };

  const applyExplicitInput = (text: string) => {
    autoInput.current = false;
    setSubInput(text);
    const detected = detectSubscriptionInput(text);
    if (autoName.current || !subName.trim()) {
      autoName.current = true;
      setSubName(detected.suggestedName);
    }
    return detected.badge;
  };

  const handlePasteClipboard = async () => {
    const request = ++addInputRequest.current;
    try {
      const text = (await readClipboard()).trim();
      if (request !== addInputRequest.current) return;
      if (!text) {
        notifyErr(t("Clipboard is empty", undefined, "ru"));
        return;
      }
      const badge = applyExplicitInput(text);
      notifyOk(badge ? t("Pasted: {badge}", { badge }, "ru") : t("Pasted from clipboard", undefined, "ru"));
    } catch {
      if (request === addInputRequest.current) notifyErr(t("Could not read the clipboard", undefined, "ru"));
    }
  };

  const handleScanQr = async () => {
    const request = ++addInputRequest.current;
    try {
      const res = await scanQrCode();
      if (request !== addInputRequest.current || res.cancelled || !res.text) return;
      const badge = applyExplicitInput(res.text.trim());
      notifyOk(badge ? t("QR code recognized: {badge}", { badge }, "ru") : t("QR code recognized", undefined, "ru"));
    } catch (e) {
      if (request === addInputRequest.current) notifyErr(String(e));
    }
  };

  const handlePickImport = async (image: boolean) => {
    const request = ++addInputRequest.current;
    try {
      const result = await (image ? pickQrImage() : pickImportFile());
      if (request !== addInputRequest.current || result.cancelled) return;
      if (result.error || !result.text) {
        notifyErr(importErrorMessage(result.error ?? "import_read_failed"));
        return;
      }
      applyExplicitInput(result.text);
    } catch {
      if (request === addInputRequest.current) notifyErr(importErrorMessage("import_read_failed"));
    }
  };

  const handleImportSource = async () => {
    const raw = subInput.trim();
    if (!raw || busyImport) return;
    const isAutoInput = autoInput.current;
    ++addInputRequest.current;
    setBusyImport(true);
    try {
      const srcId = `src-${Date.now()}`;
      const det = detectSubscriptionInput(raw);
      const manualName = autoName.current ? "" : subName.trim();
      const name = manualName || det.suggestedName || t("Subscription", undefined, "ru");
      let result: ImportCompatibility;
      let successMessage: string;
      if (det.kind === "url") {
        const res = await fetchSubscriptionUrl(rev, srcId, manualName, raw);
        setSnapshot(res.snapshot);
        result = res;
        successMessage = t("Servers added: {count}", { count: res.added }, "ru");
      } else if (isAutoInput) {
        const res = await importClipboardNodes({
          expectedRevision: rev,
          sourceId: srcId,
          sourceName: name,
          rawPayload: raw,
        });
        setSnapshot(res.snapshot);
        if (!res.added && res.existing > 0) {
          notifyErr(importErrorMessage("duplicate"));
          return;
        }
        result = res;
        successMessage = res.existing > 0
          ? t("Nodes added: +{added} ({existing} already present)", { added: res.added, existing: res.existing }, "ru")
          : t("Nodes added: +{added}", { added: res.added }, "ru");
      } else {
        const next = await importSubscription({
          expectedRevision: rev,
          sourceId: srcId,
          sourceName: name,
          sourceUrl: null,
          rawPayload: raw,
        });
        setSnapshot(next);
        result = next;
        successMessage = t("Servers added", undefined, "ru");
      }
      if (result.compatible_count === 0) {
        notifyErr(incompatibleImportMessage(result.incompatibility_reasons));
      } else if (result.incompatible_count) {
        notifyOk(t("Xray compatibility: {compatible} supported, {incompatible} unsupported", {
          compatible: result.compatible_count ?? 0,
          incompatible: result.incompatible_count,
        }, "ru"));
      } else {
        notifyOk(successMessage);
      }
      setSubName("");
      setSubInput("");
      closeAddSheet();
      setShowStatsPanel(false);
      setConfirmResetStats(false);
      setManualPing(null);
      await loadAll();
    } catch (error) {
      notifyErr(importErrorMessage(error));
    } finally {
      setBusyImport(false);
    }
  };

  const handleRefreshAllSubs = async () => {
    const reportFailures = (result: RefreshAllResult) => {
      if (result.failed.length === 0) return false;
      const message = shouldRetrySubscriptionRefresh(result)
        ? t("Errors: {errors}", { errors: result.failed.join("; ") }, "ru")
        : importErrorMessage(ACTIVE_NODE_REMOVED);
      notifyErr(message);
      return true;
    };
    setBusyRefreshSubs(true);
    try {
      let res = await refreshAllSubscriptions(rev);
      setSnapshot(res.snapshot);
      if (shouldRetrySubscriptionRefresh(res)) {
        const freshDns = await probeDns(true, false).catch(() => null);
        if (freshDns) setDnsState(freshDns);
        const latest = await initialSnapshot();
        res = await refreshAllSubscriptions(extractRevision(latest.revision));
        setSnapshot(res.snapshot);
      }
      await loadAll();
      if (!reportFailures(res)) {
        notifyOk(t("Updated: {count}", { count: res.refreshed }, "ru"));
      }
    } catch (e) {
      try {
        const freshDns = await probeDns(true, false);
        setDnsState(freshDns);
        const latest = await initialSnapshot();
        const retry = await refreshAllSubscriptions(extractRevision(latest.revision));
        setSnapshot(retry.snapshot);
        await loadAll();
        if (!reportFailures(retry)) {
          notifyOk(t("Updated after DNS retest: {count}", { count: retry.refreshed }, "ru"));
        }
      } catch {
        notifyErr(String(e));
      }
    } finally {
      setBusyRefreshSubs(false);
    }
  };

  const handleDeleteSource = async (sourceId: string) => {
    if (deletingSource) return;
    if (confirmDeleteSource !== sourceId) {
      setConfirmDeleteSource(sourceId);
      return;
    }
    setConfirmDeleteSource(null);
    setDeletingSource(sourceId);
    try {
      const next = await deleteSource(rev, sourceId);
      setSnapshot(next);
      setShowStatsPanel(false);
      setConfirmResetStats(false);
      setManualPing(null);
      await loadAll();
      notifyOk(t("Subscription deleted", undefined, "ru"));
    } catch (e) {
      notifyErr(String(e));
    } finally {
      setDeletingSource(null);
    }
  };

  const appsMode: "direct" | "vpn" = routing.default_direct ? "vpn" : "direct";
  const activeSelectedApps = routing.default_direct ? vpnApps : excludedApps;

  const ensureSystemAppsLoaded = useCallback(async () => {
    if (systemAppsLoaded) return;
    setAppsLoading(true);
    try {
      const list = await listInstalledApps(true);
      setInstalledApps(list);
      setSystemAppsLoaded(true);
    } catch (e) {
      notifyErr(String(e));
    } finally {
      setAppsLoading(false);
    }
  }, [systemAppsLoaded, notifyErr]);

  const openAppsSheet = async () => {
    setSheetAppsOpen(true);
    setOnlySelectedApps(false);
    if (installedApps.length === 0) {
      setAppsLoading(true);
      try {
        const list = await listInstalledApps(showSystemApps);
        setInstalledApps(list);
        if (showSystemApps) setSystemAppsLoaded(true);
      } catch (e) {
        notifyErr(String(e));
      } finally {
        setAppsLoading(false);
      }
    }
  };

  const handleToggleShowSystem = async () => {
    const next = !showSystemApps;
    setShowSystemApps(next);
    if (next && !systemAppsLoaded) {
      await ensureSystemAppsLoaded();
    }
  };

  const saveAppsSelection = async (next: string[]) => {
    if (routing.default_direct) {
      setVpnAppsState(next);
    } else {
      setExcludedAppsState(next);
    }
    try {
      const saved = await setExcludedApps(next, appsMode);
      if (routing.default_direct) {
        setVpnAppsState(saved);
      } else {
        setExcludedAppsState(saved);
      }
    } catch (e) {
      notifyErr(String(e));
    }
  };

  const toggleSelectedApp = async (pkg: string) => {
    const next = activeSelectedApps.includes(pkg)
      ? activeSelectedApps.filter((p) => p !== pkg)
      : [...activeSelectedApps, pkg];
    await saveAppsSelection(next);
  };

  const toggleGroupApps = async (pkgs: string[]) => {
    const set = new Set(activeSelectedApps);
    const allSelected = pkgs.length > 0 && pkgs.every((p) => set.has(p));
    if (allSelected) {
      for (const p of pkgs) set.delete(p);
    } else {
      for (const p of pkgs) set.add(p);
    }
    await saveAppsSelection(Array.from(set));
  };

  const handleUpdateVpn = async (patch: Partial<VpnSettings>) => {
    if (!vpnSettings) return;
    const updated = { ...vpnSettings, ...patch };
    setVpnSettings(updated);
    try {
      const next = await updateVpnSettings(rev, updated);
      setSnapshot(next);
    } catch (e) {
      notifyErr(String(e));
    }
  };

  const handleUpdateAdvanced = async (patch: Partial<AdvancedEngineSettings>) => {
    if (!advancedSettings) return;
    const updated: AdvancedEngineSettings = {
      ...advancedSettings,
      ...patch,
    };
    setAdvancedSettings(updated);
    try {
      const next = await updateAdvancedSettings(rev, updated);
      setSnapshot(next);
    } catch (e) {
      notifyErr(String(e));
    }
  };

  const categoryValueLabel = (val: string | null | undefined): string => {
    if (!val) return routing.default_direct ? t("Direct", undefined, "ru") : t("Not set", undefined, "ru");
    if (val === "direct") return t("Direct (bypass)", undefined, "ru");
    if (val === "smart") return routing.default_direct ? t("Via VPN (smart)", undefined, "ru") : t("Smart (auto)", undefined, "ru");
    if (val.startsWith("node:")) {
      const nid = val.slice(5);
      const found = nodes.find((n) => n.id === nid);
      return found ? stripLeadingFlag(found.display_name ?? found.name ?? nid) : t("Server", undefined, "ru");
    }
    return t("Not set", undefined, "ru");
  };

  const activeFlag = activeNode ? extractFlagCode(activeNode.display_name ?? activeNode.name ?? "") : null;
  const activeNodeName = activeNode
    ? stripLeadingFlag(activeNode.display_name ?? activeNode.name ?? activeNode.id)
    : "";

  const isEmptyNetwork = nodes.length === 0 && !connected && !connecting && !isVisibleTransition;
  const viewMode: "empty" | "hero-center" | "expanded" | "stats" = showStatsPanel
    ? "stats"
    : isEmptyNetwork
      ? "empty"
      : mode === "smart" && (!connected || disconnecting) && !connecting && !isVisibleTransition
        ? "hero-center"
        : "expanded";

  const aggregatedServers = useMemo(
    () => aggregateServerStats(vpnStats.recent_servers),
    [vpnStats.recent_servers],
  );

  const activeSelectedSet = useMemo(() => new Set(activeSelectedApps), [activeSelectedApps]);

  const groupedApps = useMemo(
    () =>
      groupAppsForPicker(
        installedApps,
        appsSearch,
        showSystemApps,
        onlySelectedApps,
        activeSelectedSet,
      ),
    [installedApps, appsSearch, showSystemApps, onlySelectedApps, activeSelectedSet],
  );

  return (
    <div
      className="umm-shell"
      data-state={visualState}
      data-mode={mode}
      data-tab={tab}
      data-view-mode={viewMode}
      data-disconnecting={disconnecting ? "1" : "0"}
      data-recovering={recovering ? "1" : "0"}
      data-adblock={routing.adblock ? "1" : "0"}
      data-rudirect={routing.ru_direct || routing.default_direct ? "1" : "0"}
    >
      <ServerTextScale />
      {/* Live full-bleed GPU aurora wash (strictly opacity crossfade across states, zero jumps) */}
      <div className="umm-wash" aria-hidden="true">
        <div className="umm-wash-layer umm-wash-idle">
          <div className="umm-wash-blob umm-blob-teal" />
          <div className="umm-wash-blob umm-blob-blue" />
          <div className="umm-wash-blob umm-blob-deep" />
        </div>
        <div className="umm-wash-layer umm-wash-connecting-wrap">
          <div className="umm-wash-blob umm-blob-sky" />
          <div className="umm-wash-blob umm-blob-indigo" />
          <div className="umm-wash-blob umm-blob-mint" />
        </div>
        <div className="umm-wash-layer umm-wash-connected-wrap">
          <div className="umm-wash-blob umm-blob-emerald" />
          <div className="umm-wash-blob umm-blob-cobalt" />
          <div className="umm-wash-blob umm-blob-halo" />
        </div>
        <div className="umm-wash-reactive">
          <div className="umm-wash-react-left" />
          <div className="umm-wash-react-right" />
        </div>
      </div>

      <div className="umm-layer">
        {/* Frameless brand header over live aurora */}
        <div className="umm-mast">
          <header className="umm-header">
            <div className="umm-brand">
              <svg
                className="umm-brand-wordmark"
                role="img"
                aria-label="Umiray"
                viewBox="0 0 96 28"
                fill="none"
              >
                <defs>
                  <linearGradient id="ummLogoGrad" x1="48" y1="48" x2="208" y2="218" gradientUnits="userSpaceOnUse">
                    <stop offset="0%" stopColor="#9d97ff" />
                    <stop offset="60%" stopColor="#7b96f6" />
                    <stop offset="100%" stopColor="#7bc2e8" />
                  </linearGradient>
                </defs>
                <g
                  transform="translate(-4.7 -1.2) scale(0.108)"
                  style={{ filter: "drop-shadow(0 2px 8px rgba(132, 134, 242, 0.30))" }}
                  aria-hidden="true"
                >
                  <path
                    fill="url(#ummLogoGrad)"
                    d="M48 104a20 20 0 0 1 40 0v34a40 40 0 0 0 80 0v-18l40-34v52a80 80 0 0 1-160 0Z"
                  />
                  <path fill="url(#ummLogoGrad)" d="m168 82 40-34v24l-40 34Z" />
                </g>
                <text
                  x="19.0"
                  y="22.1"
                  fill="#f0f3f8"
                  fontFamily='var(--rk-font-sans, "Golos Text", system-ui, sans-serif)'
                  fontSize="22"
                  fontWeight="600"
                  letterSpacing="-0.03em"
                  aria-hidden="true"
                >
                  miray
                </text>
              </svg>
            </div>
            {!(tab === "network" && isEmptyNetwork && !showStatsPanel) && (
              <div className="umm-header-actions">
                {tab === "network" && (
                  <button
                    type="button"
                    className={`umm-icon-btn is-stats ${showStatsPanel ? "is-active" : ""}`}
                    onClick={handleToggleStatsPanel}
                    aria-label={showStatsPanel ? t("Back to servers", undefined, "ru") : t("Connection statistics", undefined, "ru")}
                    aria-pressed={showStatsPanel}
                  >
                    <BarChart3 size={22} strokeWidth={1.9} />
                  </button>
                )}
                {tab === "network" && compatNodes.length > 0 && (
                  <button
                    type="button"
                    disabled={connecting || disconnecting || isVisibleTransition || manualProbing || !!smartPhase}
                    className={`umm-icon-btn is-refresh ${connecting || isVisibleTransition || manualProbing || smartPhase ? "is-spinning" : ""}`}
                    onClick={handleHeaderRefresh}
                    aria-label={t("Refresh servers", undefined, "ru")}
                  >
                    <RefreshCw size={21} strokeWidth={1.9} />
                  </button>
                )}
                <button
                  type="button"
                  className="umm-icon-btn"
                  onClick={() => {
                    setShowStatsPanel(false);
                    setConfirmResetStats(false);
                    openAddSheet();
                  }}
                  aria-label={t("Add profile", undefined, "ru")}
                >
                  <Plus size={25} strokeWidth={1.9} />
                </button>
              </div>
            )}
          </header>
        </div>

        {/* TAB 1: NETWORK */}
        {tab === "network" && (
          showStatsPanel ? (
            /* SCREEN 5: Full-height frameless statistics */
            <div className="umm-stats-view">
              <div className="umm-stats-topbar">
                <h1 className="umm-stats-title">{t("Statistics", undefined, "ru")}</h1>
                <button
                  type="button"
                  className="umm-stats-back"
                  onClick={() => {
                    setShowStatsPanel(false);
                    setConfirmResetStats(false);
                  }}
                >
                  <ArrowLeft size={16} strokeWidth={2.1} />
                  <span>{t("To servers", undefined, "ru")}</span>
                </button>
              </div>

              <div className="umm-stats-scroll">
                {(() => {
                  const isLive = vpnStats.is_connected || connected;
                  const sessRx = isLive ? vpnStats.session_rx_bytes : vpnStats.last_session_rx_bytes;
                  const sessTx = isLive ? vpnStats.session_tx_bytes : vpnStats.last_session_tx_bytes;
                  const sessTotal = sessRx + sessTx;
                  const hasSession = isLive || vpnStats.last_session_duration_ms > 0 || sessTotal > 0;
                  const rxPct = sessTotal > 0 ? Math.max(4, Math.min(96, (sessRx / sessTotal) * 100)) : 0;
                  const txPct = sessTotal > 0 ? 100 - rxPct : 0;
                  const sessLabel = activeNode
                    ? activeNodeName
                    : vpnStats.current_node_label
                      ? stripLeadingFlag(vpnStats.current_node_label)
                      : "";
                  const sessFlag = activeFlag || (vpnStats.current_node_label ? extractFlagCode(vpnStats.current_node_label) : null);
                  return (
                    <section className="umm-stats-session">
                      <div className="umm-stats-session-head">
                        <span className="umm-stats-dot-label">
                          <span className={`umm-stats-dot ${isLive ? "is-live" : ""}`} aria-hidden="true" />
                          <span>{isLive ? t("Current session", undefined, "ru") : t("Last session", undefined, "ru")}</span>
                        </span>
                        {isLive && sessLabel && (
                          <span className="umm-stats-srv-pill">
                            {sessFlag ? (
                              <FlagSvg code={sessFlag} className="umm-flag" />
                            ) : (
                              <Globe size={15} className="umm-muted" />
                            )}
                            <span>{sessLabel}</span>
                          </span>
                        )}
                      </div>

                      {hasSession ? (
                        <>
                          <div className="umm-stats-hero-row">
                            <div
                              ref={isLive ? statsClockRef : undefined}
                              className={`umm-stats-clock ${isLive ? "" : "is-muted"}`}
                            >
                              {formatSessionClock(
                                isLive ? vpnStats.session_duration_ms : vpnStats.last_session_duration_ms,
                              )}
                            </div>
                            <div ref={isLive ? statsVolumeRef : undefined} className="umm-stats-volume">
                              {formatBytesRu(sessTotal)}
                            </div>
                          </div>

                          <div className="umm-stats-split-bar" aria-label={t("Inbound and outbound traffic ratio", undefined, "ru")}>
                            {sessTotal > 0 && (
                              <>
                                <div className="umm-stats-bar-rx" style={{ width: `${rxPct}%` }} />
                                <div className="umm-stats-bar-tx" style={{ width: `${txPct}%` }} />
                              </>
                            )}
                          </div>

                          <div className="umm-stats-rxtx-row">
                            <span className="umm-stats-rx">↓ {formatBytesRu(sessRx)}</span>
                            <span className="umm-stats-tx">↑ {formatBytesRu(sessTx)}</span>
                          </div>
                        </>
                      ) : (
                        <div className="umm-stat-empty">
                          {t("Connect VPN to start tracking time and traffic automatically", undefined, "ru")}
                        </div>
                      )}
                    </section>
                  );
                })()}

                <section className="umm-stats-alltime">
                  <h2 className="umm-stats-section-title">{t("All time", undefined, "ru")}</h2>
                  <div className="umm-stats-kv-list">
                    <div className="umm-stats-kv">
                      <span className="umm-stats-k">{t("Time online", undefined, "ru")}</span>
                      <span className="umm-stats-v">{formatDurationStats(vpnStats.total_connected_ms)}</span>
                    </div>
                    <div className="umm-stats-kv">
                      <span className="umm-stats-k">{t("Traffic", undefined, "ru")}</span>
                      <span className="umm-stats-v">
                        {formatBytesRu(vpnStats.total_rx_bytes + vpnStats.total_tx_bytes)}
                      </span>
                    </div>
                    <div className="umm-stats-kv">
                      <span className="umm-stats-k">{t("Connections", undefined, "ru")}</span>
                      <span className="umm-stats-v">{vpnStats.total_sessions}</span>
                    </div>
                  </div>
                  <div className="umm-stats-note">
                    {t("Smart auto-switches ·", undefined, "ru")} {vpnStats.total_auto_switches}
                  </div>
                </section>

                <div className="umm-stats-divider" />

                <section className="umm-stats-servers">
                  <div className="umm-stats-servers-head">
                    <h2 className="umm-stats-section-title">
                      {statsRecentView ? t("Recent", undefined, "ru") : t("By server", undefined, "ru")}
                    </h2>
                    <button
                      type="button"
                      className={`umm-stats-toggle-btn ${statsRecentView ? "is-on" : ""}`}
                      onClick={() => {
                        setStatsRecentView((v) => !v);
                        setExpandedStatKey(null);
                      }}
                    >
                      {statsRecentView ? t("By server", undefined, "ru") : t("Recent", undefined, "ru")}
                    </button>
                  </div>

                  {vpnStats.recent_servers.length === 0 ? (
                    <div className="umm-stat-empty">{t("Connection history is empty", undefined, "ru")}</div>
                  ) : statsRecentView ? (
                    <div className="umm-stat-history">
                      {vpnStats.recent_servers.map((entry, idx) => {
                        const rawName = entry.node_label || entry.node_id;
                        const name = stripLeadingFlag(rawName);
                        const flag = extractFlagCode(rawName);
                        const totalB = entry.rx_bytes + entry.tx_bytes;
                        const key = `r-${entry.node_id}-${entry.started_at_ms}-${idx}`;
                        const isOpen = expandedStatKey === key;
                        return (
                          <div key={key} className={`umm-stat-srv-item ${entry.active ? "is-active" : ""}`}>
                            <button
                              type="button"
                              className="umm-stat-srv-row"
                              onClick={() => setExpandedStatKey(isOpen ? null : key)}
                            >
                              <div className="umm-stat-srv-left">
                                {flag ? (
                                  <FlagSvg code={flag} className="umm-flag" />
                                ) : (
                                  <Globe size={16} className="umm-muted" />
                                )}
                                <div className="umm-stat-srv-copy">
                                  <div className="umm-stat-srv-name">{name}</div>
                                  {entry.active ? (
                                    <div className="umm-stat-now">
                                      <span className="umm-stat-now-dot" aria-hidden="true" />
                                      <span>{t("Now", undefined, "ru")}</span>
                                    </div>
                                  ) : (
                                    <div className="umm-stats-note" style={{ marginTop: 0 }}>
                                      {statsReasonLabel(entry.reason)} · {formatRelativeAge(entry.ended_at_ms)}
                                    </div>
                                  )}
                                </div>
                              </div>
                              <div className="umm-stat-srv-right">
                                <div className="umm-stat-srv-metrics">
                                  <span className="umm-stat-dur">{formatDurationStats(entry.duration_ms)}</span>
                                  {totalB > 0 && <span>{formatBytesRu(totalB)}</span>}
                                </div>
                                <ChevronRight size={16} className={`umm-stat-chev ${isOpen ? "is-open" : ""}`} />
                              </div>
                            </button>
                            {isOpen && (
                              <div className="umm-stat-srv-details">
                                <span>↓ {formatBytesRu(entry.rx_bytes)}</span>
                                <span>↑ {formatBytesRu(entry.tx_bytes)}</span>
                                <span>{entry.active ? t("active session", undefined, "ru") : statsReasonLabel(entry.reason)}</span>
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  ) : (
                    <div className="umm-stat-history">
                      {aggregatedServers.map((entry) => {
                        const rawName = entry.node_label || entry.node_id;
                        const name = stripLeadingFlag(rawName);
                        const flag = extractFlagCode(rawName);
                        const totalB = entry.rx_bytes + entry.tx_bytes;
                        const key = `a-${entry.key}`;
                        const isOpen = expandedStatKey === key;
                        return (
                          <div key={key} className={`umm-stat-srv-item ${entry.active ? "is-active" : ""}`}>
                            <button
                              type="button"
                              className="umm-stat-srv-row"
                              onClick={() => setExpandedStatKey(isOpen ? null : key)}
                            >
                              <div className="umm-stat-srv-left">
                                {flag ? (
                                  <FlagSvg code={flag} className="umm-flag" />
                                ) : (
                                  <Globe size={16} className="umm-muted" />
                                )}
                                <div className="umm-stat-srv-copy">
                                  <div className="umm-stat-srv-name">{name}</div>
                                  {entry.active && (
                                    <div className="umm-stat-now">
                                      <span className="umm-stat-now-dot" aria-hidden="true" />
                                      <span>{t("Now", undefined, "ru")}</span>
                                    </div>
                                  )}
                                </div>
                              </div>
                              <div className="umm-stat-srv-right">
                                <div className="umm-stat-srv-metrics">
                                  <span className="umm-stat-dur">{formatDurationStats(entry.duration_ms)}</span>
                                  {totalB > 0 && <span>{formatBytesRu(totalB)}</span>}
                                </div>
                                <ChevronRight size={16} className={`umm-stat-chev ${isOpen ? "is-open" : ""}`} />
                              </div>
                            </button>
                            {isOpen && (
                              <div className="umm-stat-srv-details">
                                <span>↓ {formatBytesRu(entry.rx_bytes)}</span>
                                <span>↑ {formatBytesRu(entry.tx_bytes)}</span>
                                <span>{t("Sessions:", undefined, "ru")} {entry.sessions}</span>
                                {!entry.active && entry.last_ended_at_ms > 0 && (
                                  <span>{formatRelativeAge(entry.last_ended_at_ms)}</span>
                                )}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </section>

                <div className="umm-stat-footer">
                  <button
                    type="button"
                    className={`umm-stat-reset-btn ${confirmResetStats ? "is-confirm" : ""}`}
                    onClick={() => void handleResetVpnStats()}
                  >
                    <Trash2 size={14} />
                    <span>
                      {confirmResetStats ? t("Confirm stats reset", undefined, "ru") : t("Reset statistics", undefined, "ru")}
                    </span>
                  </button>
                </div>
              </div>
            </div>
          ) : isEmptyNetwork ? (
            /* SCREEN 1: Empty state (no profiles) */
            <div className="umm-empty-stage">
              <div className="umm-empty-center">
                <button
                  type="button"
                  className="umm-empty-orb"
                  onClick={openAddSheet}
                  aria-label={t("Add profile", undefined, "ru")}
                >
                  <Plus size={44} strokeWidth={2.3} />
                </button>
                <h1 className="umm-empty-title">{t("Add profile", undefined, "ru")}</h1>
                <p className="umm-empty-sub">
                  {t("You will need a subscription link,", undefined, "ru")}
                  <br />
                  {t("key, or QR code", undefined, "ru")}
                </p>
              </div>
              <button
                type="button"
                className="umm-empty-help-link"
                onClick={() => setSheetHelpOpen(true)}
              >
                {t("Where do I get a profile?", undefined, "ru")}
              </button>
            </div>
          ) : (
            /* SCREENS 3 & 4: Unified Constellation Stage (seamless center <-> top transit) */
            <div className="umm-network-stage">
              <div className="umm-hero-stage">
                <div className="umm-constellation">
                  {/* Diagonal connector lines linked from satellites to orb */}
                  <span
                    className={`umm-link-line is-left ${routing.adblock ? "is-on" : ""}`}
                    aria-hidden="true"
                  />
                  <span
                    className={`umm-link-line is-right ${
                      routing.default_direct ? "is-indigo" : routing.ru_direct ? "is-on" : ""
                    }`}
                    aria-hidden="true"
                  />

                  {/* Left satellite: AdBlock */}
                  <button
                    type="button"
                    className={`umm-sat is-left ${routing.adblock ? "is-sage" : ""}`}
                    disabled={!routingLoaded}
                    onClick={() => void applyRoutingPatch({ adblock: !routing.adblock })}
                    aria-pressed={routing.adblock}
                  >
                    <span className="umm-sat-ring">
                      <span className="umm-sat-led" aria-hidden="true" />
                      {routing.adblock ? (
                        <ShieldCheck size={21} strokeWidth={1.75} />
                      ) : (
                        <ShieldOff size={20} strokeWidth={1.75} />
                      )}
                    </span>
                    <span className="umm-sat-label">AdBlock</span>
                  </button>

                  {/* Right satellite: RU напрямую (or Direct) */}
                  {routing.default_direct ? (
                    <button
                      type="button"
                      className="umm-sat is-right is-indigo"
                      onClick={jumpToDefaultTraffic}
                    >
                      <span className="umm-sat-ring">
                        <span className="umm-sat-led" aria-hidden="true" />
                        <Route size={21} strokeWidth={1.75} />
                      </span>
                      <span className="umm-sat-label">Direct</span>
                    </button>
                  ) : (
                    <button
                      type="button"
                      className={`umm-sat is-right ${routing.ru_direct ? "is-sky" : ""}`}
                      disabled={!routingLoaded}
                      onClick={() => void applyRoutingPatch({ ru_direct: !routing.ru_direct })}
                      aria-pressed={routing.ru_direct}
                    >
                      <span className="umm-sat-ring">
                        <span className="umm-sat-led" aria-hidden="true" />
                        {routing.ru_direct ? (
                          <Route size={21} strokeWidth={1.75} />
                        ) : (
                          <RouteOff size={20} strokeWidth={1.75} />
                        )}
                      </span>
                      <span className="umm-sat-label">{t("RU direct", undefined, "ru")}</span>
                    </button>
                  )}

                  <PowerButton
                    label={connecting || externalConnecting
                      ? t("Cancel VPN connection", undefined, "ru")
                      : connected || recovering ? t("Disconnect VPN", undefined, "ru") : t("Connect VPN", undefined, "ru")}
                    onToggle={handleTogglePower}
                  />
                </div>

                <div className="umm-hero-caption">
                  <div className="umm-hero-status">
                    {disconnecting ? (
                      <span className="umm-hero-title is-subtle">{t("Disconnecting…", undefined, "ru")}</span>
                    ) : recovering ? (
                      <span className="umm-hero-title">{t("Recovering…", undefined, "ru")}</span>
                    ) : externalConnecting ? (
                      <>
                        <span className="umm-hero-title">{t("Connecting…", undefined, "ru")}</span>
                        <span className="umm-hero-sub">{t("starting tunnel…", undefined, "ru")}</span>
                      </>
                    ) : connecting ? (
                      <>
                        <span className="umm-hero-title">{t("Connecting…", undefined, "ru")}</span>
                        <span className="umm-hero-sub">{smartPhase ?? t("starting tunnel…", undefined, "ru")}</span>
                      </>
                    ) : connected && activeNode ? (
                      <>
                        <span className="umm-split-srv">
                          {activeFlag ? (
                            <FlagSvg code={activeFlag} className="umm-flag" />
                          ) : (
                            <Globe size={15} className="umm-muted" />
                          )}
                          <span className="umm-srv-main" title={activeNodeName} aria-label={activeNodeName}>
                            {activeNodeName}
                          </span>
                        </span>
                        <span className="umm-split-meta">
                          <span className="umm-srv-proto">{getNodeProtocol(activeNode)}</span>
                          <span className="umm-split-time" ref={timerRef} />
                        </span>
                      </>
                    ) : connected ? (
                      <span className="umm-hero-title">{t("Connected status", undefined, "ru")}</span>
                    ) : (
                      <span className="umm-hero-title">{t("Connect", undefined, "ru")}</span>
                    )}
                  </div>
                  {lastError && <div className="umm-error-line">{lastError}</div>}
                </div>
              </div>

              <div className="umm-lower">
                {/* Mode Switcher Bar (pinned near bottom in hero-center, glides up above tray in expanded) */}
                <div className="umm-mode-bar">
                  <button
                    type="button"
                    className="umm-mode-heading"
                    onClick={() => handleSetConnectMode(mode === "smart" ? "manual" : "smart")}
                  >
                    <span className="umm-mode-title">
                      {mode === "smart" ? t("Smart selection", undefined, "ru") : t("Manual selection", undefined, "ru")}
                    </span>
                    <span className="umm-mode-dots" aria-hidden="true">
                      <span className={`umm-mode-dot ${mode === "smart" ? "is-on" : ""}`} />
                      <span className={`umm-mode-dot ${mode === "manual" ? "is-on" : ""}`} />
                    </span>
                  </button>

                  <button
                    type="button"
                    className="umm-mode-flip"
                    onClick={() => handleSetConnectMode(mode === "smart" ? "manual" : "smart")}
                  >
                    <span className="umm-flip-arrows">
                      <ArrowLeftRight size={16} strokeWidth={2.2} />
                    </span>
                    <span className="umm-flip-text">{mode === "smart" ? t("Manual", undefined, "ru") : t("Smart", undefined, "ru")}</span>
                  </button>
                </div>

                {/* Sliding tray with speed chart + server lists */}
                <div className="umm-tray" aria-hidden={viewMode === "hero-center"}>
                  <div
                    className="umm-canvas-vp"
                    onPointerDown={(e) => {
                      swipeStartXRef.current = e.clientX;
                      swipeStartYRef.current = e.clientY;
                    }}
                    onPointerUp={(e) => {
                      if (swipeStartXRef.current === null || swipeStartYRef.current === null) return;
                      const dx = e.clientX - swipeStartXRef.current;
                      const dy = Math.abs(e.clientY - swipeStartYRef.current);
                      swipeStartXRef.current = null;
                      swipeStartYRef.current = null;
                      if (Math.abs(dx) > 48 && Math.abs(dx) > dy * 1.3) {
                        if (dx < 0 && mode === "smart") handleSetConnectMode("manual");
                        if (dx > 0 && mode === "manual") handleSetConnectMode("smart");
                      }
                    }}
                  >
                    <div
                      className="umm-canvas-track"
                      style={{ transform: `translateX(${mode === "smart" ? "0%" : "-50%"})` }}
                    >
                      {/* Slide 0: Smart Mode */}
                      <div className="umm-canvas-page umm-smart-page">
                        {compatNodes.length > 0 && (
                          <div className="umm-traffic">
                            <div className="umm-speeds">
                              <span className="umm-spd-main" ref={spdDownRef}>{t("↓ 0 B/s", undefined, "ru")}</span>
                              <span className="umm-spd-sub" ref={spdUpRef}>{t("↑ 0 B/s", undefined, "ru")}</span>
                              {inlineSmartPhase ? (
                                <span className="umm-phase-inline" title={inlineSmartPhase} aria-label={inlineSmartPhase}>
                                  {inlineSmartPhase}
                                </span>
                              ) : (
                                <span className="umm-session-bytes" ref={sessionBytesRef} />
                              )}
                            </div>
                            <svg className="umm-spark-svg" viewBox="0 0 336 48" preserveAspectRatio="none">
                              <defs>
                                <linearGradient id="ummWaveGrad" x1="0" y1="0" x2="0" y2="1">
                                  <stop offset="0%" stopColor="#7ab8ff" stopOpacity="0.14" />
                                  <stop offset="100%" stopColor="#7ab8ff" stopOpacity="0.0" />
                                </linearGradient>
                                <linearGradient id="ummWaveStroke" x1="0" y1="0" x2="1" y2="0">
                                  <stop offset="0%" stopColor="rgba(214, 228, 255, 0.16)" />
                                  <stop offset="50%" stopColor="rgba(164, 216, 255, 0.48)" />
                                  <stop offset="100%" stopColor="rgba(214, 228, 255, 0.16)" />
                                </linearGradient>
                              </defs>
                              <path ref={waveAreaRef} fill="url(#ummWaveGrad)" d="M 0 44 L 336 44 L 336 48 L 0 48 Z" />
                              <path ref={waveLineRef} fill="none" stroke="url(#ummWaveStroke)" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" d="M 0 44 L 336 44" />
                            </svg>
                          </div>
                        )}

                        <div className="umm-smart-scroll">
                          {!smartPhase &&
                            compatNodes.length > 0 &&
                            smartPool.length > 0 &&
                            (poolMeta.source === "active-only" ||
                              (poolMeta.source === "cache" && (poolMeta.stale || poolMeta.networkChanged))) && (
                              <div className="umm-cache-bar">
                                <span className="umm-cache-text">
                                  {poolMeta.source === "active-only"
                                    ? t("Active server · selection has not run yet", undefined, "ru")
                                    : poolMeta.networkChanged
                                      ? t("Different network{suffix}", { suffix: poolMeta.updatedAtMs > 0 ? t(" · checked {age}", { age: formatRelativeAge(poolMeta.updatedAtMs) }, "ru") : "" }, "ru")
                                      : t("Checked {age}", { age: formatRelativeAge(poolMeta.updatedAtMs) }, "ru")}
                                </span>
                                <button
                                  type="button"
                                  disabled={connecting || disconnecting || isVisibleTransition || !!smartPhase}
                                  className="umm-cache-action"
                                  aria-label={poolMeta.source === "active-only" ? t("Select servers", undefined, "ru") : t("Refresh selection", undefined, "ru")}
                                  onClick={() => void runSmartSelection(connected, "none", "manual-refresh")}
                                >
                                  <RefreshCw size={21} strokeWidth={2.6} aria-hidden="true" />
                                </button>
                              </div>
                            )}

                          {compatNodes.length === 0 ? (
                            <button
                              type="button"
                              className="umm-placeholder"
                              onClick={openAddSheet}
                            >
                              <div className="umm-ph-ico">
                                <Plus size={30} strokeWidth={2} aria-hidden="true" />
                              </div>
                              <div className="umm-ph-title">{t("Add a subscription or key", undefined, "ru")}</div>
                              <div className="umm-ph-sub">
                                {t("Paste a link or scan a QR code", undefined, "ru")}
                              </div>
                            </button>
                          ) : smartPool.length === 0 && smartPhase ? (
                            <div className="umm-empty">{t("Waiting for first results…", undefined, "ru")}</div>
                          ) : smartPool.length === 0 && smartState?.no_eligible_nodes === true ? (
                            <div className="umm-placeholder">
                              <div className="umm-ph-ico">
                                <ShieldOff size={27} strokeWidth={2} aria-hidden="true" />
                              </div>
                              <div className="umm-ph-title">
                                {t("No servers for this network", undefined, "ru")}
                              </div>
                              <div className="umm-ph-sub">
                                {t("All available servers are marked as LTE", undefined, "ru")}
                              </div>
                              <div className="umm-ph-actions">
                                <button
                                  type="button"
                                  className="umm-chip-btn is-on"
                                  onClick={() => void handleSetConnectMode("manual")}
                                >
                                  {t("Select manually", undefined, "ru")}
                                </button>
                                <button
                                  type="button"
                                  className="umm-chip-btn"
                                  onClick={jumpToLteFilterSettings}
                                >
                                  {t("Filter settings", undefined, "ru")}
                                </button>
                              </div>
                            </div>
                          ) : smartPool.length === 0 ? (
                            <button
                              type="button"
                              disabled={connecting || disconnecting || isVisibleTransition || !!smartPhase}
                              className="umm-placeholder"
                              onClick={() => void runSmartSelection(true, "none", "manual-refresh")}
                            >
                              <div className="umm-ph-ico is-smart">
                                <Zap size={27} strokeWidth={2} aria-hidden="true" />
                              </div>
                              <div className="umm-ph-title">
                                {connected
                                  ? t("Tunnel active", undefined, "ru")
                                  : summary.checked > 0
                                    ? t("Repeat check", undefined, "ru")
                                    : t("Ready to select", undefined, "ru")}
                              </div>
                              <div className="umm-ph-sub">
                                {connected
                                  ? t("Tap to check {count} servers and pick the fastest", { count: compatNodes.length }, "ru")
                                  : t("Tap to connect and pick a server", undefined, "ru")}
                              </div>
                            </button>
                          ) : (() => {
                            let cursorY = 0;
                            let winnerDividerY: number | null = null;
                            const layouts = smartPool.map((item, idx) => {
                              const isActive = connected && activeNode?.id === item.id;
                              const servicesPending =
                                showServices && !item.activeFallback &&
                                areServiceChecksPending(smartSettings, item, smartState?.phase);
                              const okServices =
                                showServices && !item.activeFallback && !servicesPending
                                  ? getFreshOkServices(smartSettings, item)
                                  : [];
                              const hasLeftSub = okServices.length > 0;
                              const hasRightSub = typeof item.kbps === "number";
                              const hasBottom = hasLeftSub || hasRightSub;
                              const y = cursorY;
                              const addDivider = isActive && idx < smartPool.length - 1;
                              if (addDivider) {
                                winnerDividerY = y + ROW_H_TWO + (ROW_GAP + WINNER_DIVIDER_GAP) / 2;
                              }
                              cursorY += ROW_H_TWO + ROW_GAP + (addDivider ? WINNER_DIVIDER_GAP : 0);
                              return { item, isActive, okServices, hasLeftSub, hasBottom, y };
                            });
                            const totalH = Math.max(0, cursorY - ROW_GAP);
                            return (
                              <div
                                className="umm-anim-list"
                                style={{ height: `${totalH}em` }}
                              >
                                {winnerDividerY !== null && (
                                  <div
                                    className="umm-list-subdivider"
                                    aria-hidden="true"
                                    style={{ transform: `translate3d(0, ${winnerDividerY}em, 0)` }}
                                  />
                                )}
                                {layouts.map(({ item, isActive, okServices, hasLeftSub, hasBottom, y }) => {
                                  return (
                                    <button
                                      type="button"
                                      disabled={!connected || isActive || connecting || disconnecting || isVisibleTransition || !!smartPhase ||
                                        (smartState?.phase !== "idle" && smartState?.phase !== "measuring_winner") ||
                                        item.activeFallback || poolMeta.stale || poolMeta.networkChanged}
                                      aria-pressed={isActive}
                                      onClick={() => void handleSelectNode(item.id, "smart")}
                                      key={item.id}
                                      className={`umm-anim-row ${hasBottom ? "has-bottom" : "is-single-line"} ${isActive ? "is-winner" : ""}`}
                                      style={{ transform: `translate3d(0, ${y}em, 0)` }}
                                    >
                                      <div className="umm-sr-media">
                                        <span className="umm-sr-flag-wrap">
                                          {item.flag ? (
                                            <FlagSvg code={item.flag} className="umm-flag" />
                                          ) : (
                                            <Globe size={16} className="umm-muted" />
                                          )}
                                        </span>
                                        <div className="umm-sr-left-col">
                                          <div className="umm-sr-head">
                                            <span className="umm-sr-name" title={item.name} aria-label={item.name}>
                                              {item.name}
                                            </span>
                                            {lteFilterActive && nodeById.get(item.id)?.is_lte === true && (
                                              <span className="umm-lte-badge">LTE</span>
                                            )}
                                          </div>
                                          {hasLeftSub && (
                                            <div className="umm-sr-sub">
                                              <ServiceMiniBadges services={okServices} />
                                            </div>
                                          )}
                                        </div>
                                      </div>
                                      <div className="umm-sr-right">
                                        {typeof item.ping === "number" && (
                                          <span
                                            className="umm-ping-pill"
                                            title={t("HTTPS {ms} ms", { ms: item.ping }, "ru")}
                                            aria-label={t("HTTPS {ms} ms", { ms: item.ping }, "ru")}
                                          >
                                            <span
                                              className={`umm-ping-dot ${pingToneClass(item.ping)}`}
                                              aria-hidden="true"
                                            />
                                            <span>{item.ping} {t("ms", undefined, "ru")}</span>
                                          </span>
                                        )}
                                        {typeof item.kbps === "number" && (
                                          <span className="umm-speed">{formatProbeRate(item.kbps)} {t("· 4 MiB", undefined, "ru")}</span>
                                        )}
                                      </div>
                                    </button>
                                  );
                                })}
                              </div>
                            );
                          })()}
                        </div>
                      </div>

                      {/* Slide 1: Manual Mode (Grouped by Subscriptions) */}
                      <div className="umm-canvas-page">
                        {groupedBySource.length === 0 ? (
                          <button
                            type="button"
                            className="umm-placeholder"
                            onClick={openAddSheet}
                          >
                            <div className="umm-ph-ico">
                              <Plus size={30} strokeWidth={2} aria-hidden="true" />
                            </div>
                            <div className="umm-ph-title">{t("No servers", undefined, "ru")}</div>
                            <div className="umm-ph-sub">
                              {t("Tap to add a subscription or key", undefined, "ru")}
                            </div>
                          </button>
                        ) : (
                          groupedBySource.map((grp) => {
                            const isOpen = !collapsedSubs[grp.id];
                            return (
                              <div key={grp.id} className="umm-sub-section">
                                <button
                                  type="button"
                                  className="umm-sub-head"
                                  onClick={() =>
                                    setCollapsedSubs((p) => ({ ...p, [grp.id]: !p[grp.id] }))
                                  }
                                >
                                  <span>
                                    {isOpen ? "▾" : "▸"} {grp.name}
                                  </span>
                                  <span className="umm-mono-muted">{grp.nodes.length}</span>
                                </button>
                                {isOpen &&
                                  grp.nodes.map((n) => {
                                    const bad = unsupportedXrayReason(n);
                                    const isSel = activeNode?.id === n.id;
                                    const rawName = n.display_name ?? n.name ?? n.id;
                                    const name = stripLeadingFlag(rawName);
                                    const flag = extractFlagCode(rawName);
                                    const lat = latencies[n.id];
                                    const spd = speeds[n.id];
                                    const svc = showServices && !bad && smartPool.some((item) => item.id === n.id)
                                      ? serviceChecks[n.id] : undefined;
                                    const okServices = svc ? getFreshOkServices(smartSettings, svc) : [];
                                    const hasLeftSub = Boolean(bad) || okServices.length > 0;
                                    const hasBottom = hasLeftSub || typeof spd === "number";
                                    return (
                                      <button
                                        key={n.id}
                                        type="button"
                                        disabled={Boolean(bad) || isVisibleTransition || connecting || disconnecting}
                                        onClick={() => void handleSelectNode(n.id, "manual")}
                                        className={`umm-srv-row ${hasBottom ? "has-bottom" : "is-single-line"} ${isSel ? "is-selected" : ""} ${bad ? "is-disabled" : ""}`}
                                      >
                                        <div className="umm-sr-media">
                                          <span className="umm-sr-flag-wrap">
                                            {flag ? (
                                              <FlagSvg code={flag} className="umm-flag" />
                                            ) : (
                                              <Globe size={16} className="umm-muted" />
                                            )}
                                          </span>
                                          <div className="umm-sr-left-col">
                                            <div className="umm-sr-head">
                                              <span className="umm-sr-name" title={name} aria-label={name}>
                                                {name}
                                              </span>
                                              {lteFilterActive && n.is_lte === true && (
                                                <span className="umm-lte-badge">LTE</span>
                                              )}
                                            </div>
                                            {hasLeftSub && (
                                              <div className="umm-sr-sub">
                                                {bad ? <span>{bad}</span> : <ServiceMiniBadges services={okServices} />}
                                              </div>
                                            )}
                                          </div>
                                        </div>
                                        <div className="umm-sr-right">
                                          <span
                                            className="umm-sr-ping-row"
                                            title={typeof lat === "number" ? t("HTTPS {ms} ms", { ms: lat }, "ru") : undefined}
                                            aria-label={typeof lat === "number" ? t("HTTPS {ms} ms", { ms: lat }, "ru") : undefined}
                                          >
                                            {typeof lat === "number" ? (
                                              <>
                                                <span
                                                  className={`umm-ping-dot ${pingToneClass(lat)}`}
                                                  aria-hidden="true"
                                                />
                                                <span>{lat} {t("ms", undefined, "ru")}</span>
                                              </>
                                            ) : (
                                              <span className="umm-muted">—</span>
                                            )}
                                          </span>
                                          {typeof spd === "number" && (
                                            <span className="umm-speed">{formatProbeRate(spd)} {t("· 4 MiB", undefined, "ru")}</span>
                                          )}
                                        </div>
                                      </button>
                                    );
                                  })}
                              </div>
                            );
                          })
                        )}
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )
        )}

        {/* TAB 2: ROUTES */}
        {tab === "routes" && (
          <div className="umm-page-scroll">
            <div data-route-section="quick">
              <div className="umm-group-label">{t("Quick rules", undefined, "ru")}</div>
              <div
                className={`umm-hl-grid umm-hl-grid-card ${routing.default_direct ? "is-single" : ""}`}
              >
                <button
                  type="button"
                  className={`umm-hl-cell ${routing.adblock ? "is-sage" : ""}`}
                  disabled={!routingLoaded}
                  onClick={() => void applyRoutingPatch({ adblock: !routing.adblock })}
                >
                  <div className="umm-hl-l">
                    <span className="umm-hl-ico">
                      <ShieldCheck size={18} strokeWidth={1.9} />
                    </span>
                    <div className="umm-hl-copy">
                      <div className="umm-hl-name">AdBlock</div>
                      <div className="umm-hl-state">{routing.adblock ? t("Enabled", undefined, "ru") : t("Off", undefined, "ru")}</div>
                    </div>
                  </div>
                  <span className="umm-hl-ind" />
                </button>

                {!routing.default_direct && (
                  <button
                    type="button"
                    className={`umm-hl-cell ${routing.ru_direct ? "is-sky" : ""}`}
                    disabled={!routingLoaded}
                    onClick={() => void applyRoutingPatch({ ru_direct: !routing.ru_direct })}
                  >
                    <div className="umm-hl-l">
                      <span className="umm-hl-ico">
                        <Route size={18} strokeWidth={1.9} />
                      </span>
                      <div className="umm-hl-copy">
                        <div className="umm-hl-name">{t("RU direct", undefined, "ru")}</div>
                        <div className="umm-hl-state">{routing.ru_direct ? t("Enabled", undefined, "ru") : t("All VPN", undefined, "ru")}</div>
                      </div>
                    </div>
                    <span className="umm-hl-ind" />
                  </button>
                )}
              </div>
            </div>

            {rulesetsOtaStatus && (
              <section aria-labelledby="rulesets-ota-title">
                <h2 className="umm-group-label" id="rulesets-ota-title">
                  {t("Routing rules updates", undefined, "ru")}
                </h2>
                <div className="umm-site-excl-card">
                  {rulesetsOtaStatus.serial != null && (
                    <div className="umm-sr-name">
                      {t("Ruleset version: {serial}", { serial: rulesetsOtaStatus.serial }, "ru")}
                    </div>
                  )}
                  <div className="umm-site-excl-hint">
                    {rulesetsOtaStatus.last_check_at_ms != null && (
                      <div>{t("Last checked: {time}", { time: formatRelativeAge(rulesetsOtaStatus.last_check_at_ms) }, "ru")}</div>
                    )}
                    {rulesetsOtaChecking || rulesetsOtaNativeBusy ? (
                      <div>{rulesetsOtaNotice("in_progress").title}</div>
                    ) : rulesetsOtaPollFailed ? (
                      <div>{t("Could not refresh rule update status", undefined, "ru")}</div>
                    ) : rulesetsOtaStatus.last_status === "checking" || rulesetsOtaStatus.last_status === "in_progress" ? (
                      <div>{t("Previous rule update check was interrupted", undefined, "ru")}</div>
                    ) : rulesetsOtaStatus.last_status ? (
                      <div>{rulesetsOtaNotice(rulesetsOtaStatus.last_status).title}</div>
                    ) : null}
                    {!rulesetsOtaStatus.has_trusted_keys && (
                      <div>{t("Using built-in rules. No trusted update signing key is configured.", undefined, "ru")}</div>
                    )}
                    {!connected && <div>{rulesetsOtaNotice("vpn_required").title}</div>}
                  </div>
                  <button
                    type="button"
                    className="umm-site-add-btn"
                    disabled={rulesetsOtaChecking || rulesetsOtaNativeBusy}
                    onClick={() => void checkRulesetsOta()}
                  >
                    {rulesetsOtaChecking || rulesetsOtaNativeBusy
                      ? rulesetsOtaNotice("in_progress").title
                      : t("Check for rule updates", undefined, "ru")}
                  </button>
                </div>
              </section>
            )}

            <div className="umm-apps-section" data-route-section="apps">
              <div className="umm-group-label">
                {routing.default_direct
                  ? t("Apps via VPN (allowlist)", undefined, "ru")
                  : t("App exclusions (Direct)", undefined, "ru")}
              </div>
              <button type="button" className="umm-cat-row" onClick={() => void openAppsSheet()}>
                <div className="umm-sr-left">
                  <div className={`umm-cat-ico ${activeSelectedApps.length > 0 ? "is-active" : ""}`}>
                    <Smartphone size={16} />
                  </div>
                  <div className="umm-sr-copy">
                    <div className="umm-sr-name">
                      {routing.default_direct ? t("Apps via VPN", undefined, "ru") : t("Direct apps", undefined, "ru")}
                    </div>
                    <div className="umm-sr-meta">
                      {activeSelectedApps.length > 0
                        ? routing.default_direct
                          ? t("Apps via VPN: {count}", { count: activeSelectedApps.length }, "ru")
                          : t("Excluded apps: {count}", { count: activeSelectedApps.length }, "ru")
                        : routing.default_direct
                          ? t("All apps go direct", undefined, "ru")
                          : t("All apps follow VPN rules", undefined, "ru")}
                    </div>
                  </div>
                </div>
                <ChevronRight size={16} className="umm-muted" />
              </button>
            </div>

            <div data-site-exclusions="true">
              <div className="umm-group-label-row">
                <div className="umm-group-label" style={{ marginBottom: 0 }}>
                  {t("Site exclusions", undefined, "ru")}
                </div>
                {(routing.site_rules?.length ?? 0) > 0 && (
                  <span className="umm-pill-state is-on">{routing.site_rules!.length}</span>
                )}
              </div>
              <div className="umm-site-excl-card">
                <div className="umm-site-excl-hint">
                  {t(
                    "These rules take priority over categories, RU direct, and profile rules.",
                    undefined,
                    "ru",
                  )}
                </div>
                <form className="umm-site-excl-form" onSubmit={(e) => void handleAddSiteRule(e)}>
                  <div className="umm-site-excl-row">
                    <input
                      type="text"
                      className="umm-input umm-mono"
                      value={sitePatternDraft}
                      onChange={(e) => handleSitePatternChange(e.target.value)}
                      placeholder={t("example.com or 1.2.3.0/24", undefined, "ru")}
                      aria-label={t("Domain or IP/CIDR", undefined, "ru")}
                      autoCapitalize="none"
                      autoCorrect="off"
                      spellCheck={false}
                      disabled={!routingLoaded || busySiteRule || isVisibleTransition || disconnecting}
                    />
                    <button
                      type="submit"
                      className="umm-site-add-btn"
                      disabled={
                        !routingLoaded ||
                        !sitePatternDraft.trim() ||
                        busySiteRule ||
                        isVisibleTransition ||
                        disconnecting
                      }
                    >
                      {t("Add", undefined, "ru")}
                    </button>
                  </div>
                  {siteAutoDetectedCidr && !siteRuleError && (
                    <div className="umm-site-excl-note">
                      {t("Detected IP/CIDR — match type set to IP / CIDR.", undefined, "ru")}
                    </div>
                  )}
                  <div className="umm-site-excl-field">
                    <div className="umm-site-excl-sublabel">{t("Match type", undefined, "ru")}</div>
                    <div
                      className="umm-chip-row"
                      role="radiogroup"
                      aria-label={t("Match type", undefined, "ru")}
                    >
                      {(
                        [
                          { val: "domain_suffix", label: t("Domain & subdomains", undefined, "ru") },
                          { val: "domain_exact", label: t("Exact domain", undefined, "ru") },
                          { val: "cidr", label: "IP / CIDR" },
                        ] as const
                      ).map((opt) => (
                        <button
                          key={opt.val}
                          type="button"
                          role="radio"
                          aria-checked={siteMatchType === opt.val}
                          className={`umm-chip-btn umm-site-excl-chip ${siteMatchType === opt.val ? "is-on" : ""}`}
                          disabled={!routingLoaded || busySiteRule || isVisibleTransition || disconnecting}
                          onClick={() => handleSelectSiteMatchType(opt.val)}
                        >
                          {opt.label}
                        </button>
                      ))}
                    </div>
                  </div>
                  <div className="umm-site-excl-field">
                    <div className="umm-site-excl-sublabel">{t("Action", undefined, "ru")}</div>
                    <div
                      className="umm-chip-row"
                      role="radiogroup"
                      aria-label={t("Action", undefined, "ru")}
                    >
                      {(
                        [
                          { val: "direct", label: t("Direct", undefined, "ru") },
                          { val: "proxy", label: t("Via VPN", undefined, "ru") },
                          { val: "block", label: t("Block", undefined, "ru") },
                        ] as const
                      ).map((opt) => (
                        <button
                          key={opt.val}
                          type="button"
                          role="radio"
                          aria-checked={siteAction === opt.val}
                          className={`umm-chip-btn umm-site-excl-chip ${siteAction === opt.val ? "is-on" : ""}`}
                          disabled={!routingLoaded || busySiteRule || isVisibleTransition || disconnecting}
                          onClick={() => setSiteAction(opt.val)}
                        >
                          {opt.label}
                        </button>
                      ))}
                    </div>
                  </div>
                  {(siteRuleError || (!routingLoaded && routingLoadError)) && (
                    <div role="alert" className="umm-site-excl-error">
                      {siteRuleError ??
                        t("Could not load routing settings. Please try again.", undefined, "ru")}
                    </div>
                  )}
                </form>

                {(routing.site_rules?.length ?? 0) === 0 ? (
                  <div className="umm-sr-meta">
                    {t("No site exclusions yet.", undefined, "ru")}
                  </div>
                ) : (
                  <div className="umm-site-rule-list">
                    {(routing.site_rules ?? []).map((rule, index) => (
                      <div
                        key={`${rule.match_type}:${rule.pattern}`}
                        className="umm-site-rule-row"
                      >
                        <div className="umm-site-rule-main">
                          <div className="umm-site-rule-pattern">{rule.pattern}</div>
                          <div className="umm-site-rule-badges">
                            <span className={`umm-site-badge is-${rule.action}`}>
                              {siteActionLabel(rule.action)}
                            </span>
                            <span className="umm-site-badge is-match">
                              {siteMatchLabel(rule.match_type)}
                            </span>
                          </div>
                        </div>
                        <button
                          type="button"
                          className="umm-trash-btn umm-site-rule-del"
                          aria-label={t(
                            "Delete rule for {pattern}",
                            { pattern: rule.pattern },
                            "ru",
                          )}
                          disabled={!routingLoaded || busySiteRule || isVisibleTransition || disconnecting}
                          onClick={() => void handleDeleteSiteRule(index)}
                        >
                          <Trash2 size={16} />
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>

            <div data-route-section="categories">
              <div className="umm-group-label">
                {routing.default_direct ? t("Categories via VPN", undefined, "ru") : t("Service categories", undefined, "ru")}
              </div>
              <div className="umm-cat-list">
                {ROUTE_CATEGORIES.map((cat) => {
                  const val = routing.categories[cat.id] ?? null;
                  const active = Boolean(val) && !(routing.default_direct && val === "direct");
                  return (
                    <button
                      key={cat.id}
                      type="button"
                      className={`umm-cat-row ${active ? "is-active" : ""}`}
                      disabled={!routingLoaded}
                      onClick={() => setActiveCatSheet(cat.id)}
                    >
                      <div className="umm-sr-left">
                        <div className="umm-sr-copy">
                          <div className="umm-sr-name">{cat.title}</div>
                          {renderCategoryServiceStack(cat.services, cat.more, cat.desc)}
                        </div>
                      </div>
                      <div className="umm-cat-right">
                        <span className={active ? "umm-cat-val-on" : "umm-muted"}>
                          {categoryValueLabel(val)}
                        </span>
                        <ChevronRight size={15} className="umm-muted" />
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            <div
              ref={defaultTrafficRef}
              data-route-section="default-traffic"
              className={`umm-default-traffic-card ${highlightDefaultTraffic ? "is-highlight" : ""}`}
            >
              <div className="umm-group-label">{t("Default traffic", undefined, "ru")}</div>
              <div className="umm-seg-pair" role="radiogroup" aria-label={t("Default traffic", undefined, "ru")}>
                <button
                  type="button"
                  role="radio"
                  aria-checked={!routing.default_direct}
                  className={`umm-seg-btn ${!routing.default_direct ? "is-proxy-on" : ""}`}
                  disabled={!routingLoaded}
                  onClick={() => {
                    if (routing.default_direct) void applyRoutingPatch({ default_direct: false });
                  }}
                >
                  <span className="umm-seg-title">{t("Proxy", undefined, "ru")}</span>
                  <span className="umm-seg-sub">{t("Via VPN", undefined, "ru")}</span>
                </button>
                <button
                  type="button"
                  role="radio"
                  aria-checked={routing.default_direct}
                  className={`umm-seg-btn ${routing.default_direct ? "is-direct-on" : ""}`}
                  disabled={!routingLoaded}
                  onClick={() => {
                    if (!routing.default_direct) void applyRoutingPatch({ default_direct: true });
                  }}
                >
                  <span className="umm-seg-title">{t("Direct", undefined, "ru")}</span>
                  <span className="umm-seg-sub">Direct</span>
                </button>
              </div>
              <div className="umm-default-traffic-hint">
                {routing.default_direct
                  ? t("All traffic goes direct. Only the categories and apps selected above go through VPN.", undefined, "ru")
                  : t("All traffic goes through VPN, except RU direct and selected exclusions.", undefined, "ru")}
              </div>
            </div>
            <AndroidXrayRoutes revision={rev} onChanged={loadAll} />
          </div>
        )}

        {/* TAB 3: SETTINGS (Minimal essentials only) */}
        {tab === "settings" && (
          <div className="umm-page-scroll">
            <div>
              <div className="umm-group-label">{t("Smart selection", undefined, "ru")}</div>

              <div className="umm-setting-block">
                <div className="umm-group-label-row" style={{ marginBottom: 0 }}>
                  <div className="umm-sr-name">{t("Check strategy", undefined, "ru")}</div>
                  {smartState && (
                    <span className={`umm-pill-state ${smartState.effective_depth === "enhanced" ? "is-on" : ""}`}>
                      {smartState.effective_depth === "enhanced" ? t("Strict", undefined, "ru") : t("Standard", undefined, "ru")}
                      {smartState.network_kind !== "unknown"
                        ? ` · ${networkKindLabel(smartState.network_kind)}`
                        : ""}
                    </span>
                  )}
                </div>
                <div className="umm-chip-row" role="radiogroup" aria-label={t("Check strategy", undefined, "ru")}>
                  {(["auto", "off", "always"] as const).map((depthMode) => (
                    <button
                      key={depthMode}
                      type="button"
                      role="radio"
                      aria-checked={smartSettings.check_depth === depthMode}
                      className={`umm-chip-btn ${smartSettings.check_depth === depthMode ? "is-on" : ""}`}
                      onClick={() => void handleUpdateSmartSettings({ check_depth: depthMode })}
                    >
                      {CHECK_DEPTH_META[depthMode].label}
                    </button>
                  ))}
                </div>
                <div className="umm-sr-meta">
                  {CHECK_DEPTH_META[smartSettings.check_depth].hint}
                </div>
                <div className="umm-sr-meta">
                  {t("Strict checks help detect stalls, but may increase data and battery usage.", undefined, "ru")}
                </div>
              </div>

              <button
                type="button"
                className="umm-setting-row"
                onClick={() =>
                  void handleUpdateSmartSettings({
                    auto_check_enabled: !smartSettings.auto_check_enabled,
                  })
                }
              >
                <div>
                  <div className="umm-sr-name">{t("Background check", undefined, "ru")}</div>
                  <div className="umm-sr-meta">{t("Periodically check reachability in the background", undefined, "ru")}</div>
                </div>
                <span className={`umm-pill-state ${smartSettings.auto_check_enabled ? "is-on" : ""}`}>
                  {smartSettings.auto_check_enabled ? t("On", undefined, "ru") : t("Off", undefined, "ru")}
                </span>
              </button>

              {smartSettings.auto_check_enabled && (
                <div className="umm-setting-block">
                  <div className="umm-sr-meta">{t("Background check interval", undefined, "ru")}</div>
                  <div className="umm-chip-row">
                    {[2, 5, 15, 30].map((m) => (
                      <button
                        key={m}
                        type="button"
                        className={`umm-chip-btn ${smartSettings.interval_min === m ? "is-on" : ""}`}
                        onClick={() => void handleUpdateSmartSettings({ interval_min: m })}
                      >
                        {m} {t("min", undefined, "ru")}
                      </button>
                    ))}
                  </div>
                </div>
              )}

              <button
                type="button"
                className="umm-setting-row"
                onClick={() =>
                  void handleUpdateSmartSettings({
                    auto_switch_enabled: !smartSettings.auto_switch_enabled,
                  })
                }
              >
                <div>
                  <div className="umm-sr-name">{t("Automatic server switch", undefined, "ru")}</div>
                  <div className="umm-sr-meta">
                    {t("If the connection stops working, the client checks a backup server and switches to it", undefined, "ru")}
                  </div>
                </div>
                <span className={`umm-pill-state ${smartSettings.auto_switch_enabled ? "is-on" : ""}`}>
                  {smartSettings.auto_switch_enabled ? t("On", undefined, "ru") : t("Off", undefined, "ru")}
                </span>
              </button>

              <div className="umm-setting-block">
                <div className="umm-sr-meta">{t("Checked resources", undefined, "ru")}</div>
                <div className="umm-chip-row">
                  <button
                    type="button"
                    className={`umm-chip-btn ${smartSettings.check_telegram ? "is-on" : ""}`}
                    onClick={() =>
                      void handleUpdateSmartSettings({ check_telegram: !smartSettings.check_telegram })
                    }
                  >
                    Telegram
                  </button>
                  <button
                    type="button"
                    className={`umm-chip-btn ${smartSettings.check_youtube ? "is-on" : ""}`}
                    onClick={() =>
                      void handleUpdateSmartSettings({ check_youtube: !smartSettings.check_youtube })
                    }
                  >
                    YouTube
                  </button>
                  <button
                    type="button"
                    className={`umm-chip-btn ${smartSettings.check_instagram ? "is-on" : ""}`}
                    onClick={() =>
                      void handleUpdateSmartSettings({ check_instagram: !smartSettings.check_instagram })
                    }
                  >
                    Instagram
                  </button>
                  <button
                    type="button"
                    className={`umm-chip-btn ${smartSettings.check_openai ? "is-on" : ""}`}
                    onClick={() =>
                      void handleUpdateSmartSettings({ check_openai: !smartSettings.check_openai })
                    }
                  >
                    OpenAI
                  </button>
                  <button
                    type="button"
                    className={`umm-chip-btn ${smartSettings.check_cloudflare ? "is-on" : ""}`}
                    onClick={() =>
                      void handleUpdateSmartSettings({ check_cloudflare: !smartSettings.check_cloudflare })
                    }
                  >
                    Cloudflare
                  </button>
                </div>
              </div>

              {connected && !smartPhase && smartState?.phase === "idle" && showServices &&
                poolMeta.source === "live" && comparisonActive && comparisonReserve && (
                  <SmartComparison
                    key={JSON.stringify([smartState.session_generation, smartState.network_generation,
                      smartState.run_id, comparisonActive.id, comparisonReserve.id, smartSettings])}
                    settings={smartSettings}
                    active={comparisonActive}
                    reserve={comparisonReserve}
                  />
                )}

              <button
                type="button"
                className="umm-setting-row"
                onClick={() =>
                  void handleUpdateSmartSettings({
                    keep_high_ping: !smartSettings.keep_high_ping,
                  })
                }
              >
                <div>
                  <div className="umm-sr-name">{t("Keep high-ping servers", undefined, "ru")}</div>
                  <div className="umm-sr-meta">{t("Rank by stability and speed", undefined, "ru")}</div>
                </div>
                <span className={`umm-pill-state ${smartSettings.keep_high_ping ? "is-on" : ""}`}>
                  {smartSettings.keep_high_ping ? t("On", undefined, "ru") : t("Off", undefined, "ru")}
                </span>
              </button>

              <div
                ref={lteFilterRef}
                className={`umm-setting-block ${highlightLteFilter ? "umm-lte-block-highlight" : ""}`}
                data-lte-filter-block="true"
              >
                <div className="umm-sr-name">{t("Whitelists / LTE", undefined, "ru")}</div>
                <div
                  className="umm-chip-row"
                  role="radiogroup"
                  aria-label={t("LTE policy", undefined, "ru")}
                >
                  {(
                    [
                      { val: "off", label: t("Turned off", undefined, "ru") },
                      { val: "cellular_only", label: t("Cellular only", undefined, "ru") },
                      { val: "always_exclude", label: t("Always exclude", undefined, "ru") },
                    ] as Array<{ val: MobileLteNodePolicy; label: string }>
                  ).map((opt) => (
                    <button
                      key={opt.val}
                      type="button"
                      role="radio"
                      aria-checked={lteFilter.policy === opt.val}
                      className={`umm-chip-btn ${lteFilter.policy === opt.val ? "is-on" : ""}`}
                      onClick={() => void handleUpdateLteFilter({ policy: opt.val })}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
                <div className="umm-sr-meta">
                  {lteFilter.policy === "always_exclude"
                    ? t("LTE nodes are excluded from Smart on all networks.", undefined, "ru")
                    : lteFilter.policy === "cellular_only"
                      ? t("LTE nodes are used in Smart only on mobile data.", undefined, "ru")
                      : t("All servers participate in Smart selection regardless of network.", undefined, "ru")}
                </div>

                {lteFilter.policy !== "off" && (
                  <>
                    <div className="umm-site-excl-field">
                      <div className="umm-lte-kw-head">
                        <span className="umm-site-excl-sublabel">{t("Keywords", undefined, "ru")}</span>
                        <button
                          type="button"
                          className="umm-lte-reset-btn"
                          onClick={() => void handleResetLteKeywords()}
                        >
                          {t("Reset keywords", undefined, "ru")}
                        </button>
                      </div>
                      {lteFilter.keywords.length > 0 ? (
                        <div className="umm-chip-row">
                          {lteFilter.keywords.map((kw) => (
                            <span key={kw} className="umm-chip-btn umm-lte-kw-chip">
                              <span>{kw}</span>
                              <button
                                type="button"
                                className="umm-lte-kw-remove"
                                aria-label={t("Remove keyword {keyword}", { keyword: kw }, "ru")}
                                onClick={() => void handleRemoveLteKeyword(kw)}
                              >
                                <X size={13} aria-hidden="true" />
                              </button>
                            </span>
                          ))}
                        </div>
                      ) : (
                        <div className="umm-sr-meta">{t("No keywords configured.", undefined, "ru")}</div>
                      )}
                      <form className="umm-site-excl-row" onSubmit={(e) => void handleAddLteKeyword(e)}>
                        <input
                          type="text"
                          className="umm-input"
                          placeholder={t("Add keyword", undefined, "ru")}
                          aria-label={t("Add keyword", undefined, "ru")}
                          value={lteKeywordDraft}
                          onChange={(e) => setLteKeywordDraft(e.target.value)}
                        />
                        <button
                          type="submit"
                          className="umm-site-add-btn"
                          disabled={!lteKeywordDraft.trim() || lteFilter.keywords.length >= 64}
                        >
                          {t("Add", undefined, "ru")}
                        </button>
                      </form>
                    </div>

                    <button
                      type="button"
                      className="umm-setting-row"
                      onClick={() =>
                        void handleUpdateLteFilter({
                          match_source_name: !lteFilter.match_source_name,
                        })
                      }
                    >
                      <div>
                        <div className="umm-sr-name">{t("Match subscription name", undefined, "ru")}</div>
                        <div className="umm-sr-meta">{t("Also detect LTE by subscription title", undefined, "ru")}</div>
                      </div>
                      <span className={`umm-pill-state ${lteFilter.match_source_name ? "is-on" : ""}`}>
                        {lteFilter.match_source_name ? t("On", undefined, "ru") : t("Off", undefined, "ru")}
                      </span>
                    </button>

                    <button
                      type="button"
                      className="umm-setting-row"
                      onClick={() => {
                        setLteSearch("");
                        setSheetLteNodesOpen(true);
                      }}
                    >
                      <div>
                        <div className="umm-sr-name">{t("Select servers from subscriptions", undefined, "ru")}</div>
                        <div className="umm-sr-meta">
                          {t("LTE servers: {count}", { count: lteNodesCount }, "ru")}
                        </div>
                      </div>
                      <ChevronRight size={17} className="umm-muted" aria-hidden="true" />
                    </button>
                  </>
                )}
              </div>
            </div>

            <div>
              <div className="umm-group-label">DNS</div>

              <div className="umm-setting-row">
                <div>
                  <div className="umm-sr-name">{t("Proxy DNS (via VPN)", undefined, "ru")}</div>
                  <div className="umm-sr-meta">
                    {dnsState.proxy_best
                      ? t("{label} · {ms} ms{adblock}", { label: dnsState.proxy_best.label, ms: dnsState.proxy_best.latency_ms, adblock: routing.adblock && dnsState.proxy_adblock_best ? t(" · AdBlock: {label} ({ms} ms)", { label: dnsState.proxy_adblock_best.label, ms: dnsState.proxy_adblock_best.latency_ms }, "ru") : "" }, "ru")
                      : t("Proxied DNS inside VPN (auto-selected every 7 days)", undefined, "ru")}
                  </div>
                </div>
                <button
                  type="button"
                  disabled={busyProbeProxyDns}
                  className="umm-pill-state is-on"
                  onClick={() => void handleProbeProxyDns()}
                >
                  {busyProbeProxyDns ? t("Racing…", undefined, "ru") : t("Pick", undefined, "ru")}
                </button>
              </div>

              <div className="umm-setting-row">
                <div>
                  <div className="umm-sr-name">{t("Direct DNS (direct)", undefined, "ru")}</div>
                  <div className="umm-sr-meta">
                    {dnsState.direct_ranked.length > 0
                      ? t("{label} · {ms} ms{net}", { label: dnsState.direct_ranked[0].label, ms: dnsState.direct_ranked[0].latency_ms, net: dnsState.direct_network_key ? ` · ${dnsState.direct_network_key}` : "" }, "ru")
                      : t("For connecting, subscriptions, and RU direct (auto on network change)", undefined, "ru")}
                  </div>
                </div>
                <button
                  type="button"
                  disabled={busyProbeDirectDns}
                  className="umm-pill-state is-on"
                  onClick={() => void handleProbeDirectDns()}
                >
                  {busyProbeDirectDns ? t("Racing…", undefined, "ru") : t("Pick", undefined, "ru")}
                </button>
              </div>

              {advancedSettings && (
                <div className="umm-setting-row">
                  <div>
                    <div className="umm-sr-name">{t("DNS mode", undefined, "ru")}</div>
                    <div className="umm-sr-meta">{t("Fake-IP is faster and prevents DNS leaks", undefined, "ru")}</div>
                  </div>
                  <button
                    type="button"
                    className="umm-pill-state is-on"
                    onClick={() =>
                      void handleUpdateAdvanced({
                        dns_mode: advancedSettings.dns_mode === "fake-ip" ? "real-ip" : "fake-ip",
                      })
                    }
                  >
                    {advancedSettings.dns_mode === "fake-ip" ? "Fake-IP" : "Real-IP"}
                  </button>
                </div>
              )}

              <button
                type="button"
                className="umm-dns-spoiler-btn"
                onClick={() => setDnsSpoilerOpen((v) => !v)}
              >
                <span className="umm-dns-spoiler-caret">{dnsSpoilerOpen ? "▾" : "▸"}</span>
                <span className="umm-dns-spoiler-title">{t("DNS race results", undefined, "ru")}</span>
                <span className="umm-dns-spoiler-meta">
                  Proxy: {dnsState.proxy_ranked.length} · Direct: {dnsState.direct_ranked.length}
                </span>
              </button>

              {dnsSpoilerOpen && (
                <div className="umm-dns-race-panel">
                  <div className="umm-dns-race-section">
                    <div className="umm-dns-race-head">
                      <span>{t("Proxy DNS (via VPN)", undefined, "ru")}</span>
                      <span className="umm-mono-muted">
                        {dnsState.proxy_tested_at_ms > 0
                          ? new Date(dnsState.proxy_tested_at_ms).toLocaleDateString("ru-RU")
                          : t("not checked", undefined, "ru")}
                      </span>
                    </div>
                    {dnsState.proxy_ranked.length === 0 ? (
                      <div className="umm-dns-race-empty">
                        {t("Connect VPN and tap Select to see the server ranking", undefined, "ru")}
                      </div>
                    ) : (
                      dnsState.proxy_ranked.map((item, idx) => {
                        const isWinner =
                          dnsState.proxy_best?.id === item.id ||
                          (routing.adblock && dnsState.proxy_adblock_best?.id === item.id);
                        return (
                          <div
                            key={`p-${item.id}`}
                            className={`umm-dns-race-row ${isWinner ? "is-winner" : ""}`}
                          >
                            <span className="umm-dns-rank">{idx + 1}</span>
                            <span className="umm-dns-label">
                              {item.label}
                              {item.is_adblock && <span className="umm-dns-tag is-ad">AdBlock</span>}
                            </span>
                            <span className="umm-dns-stats">
                              <span className="umm-muted">
                                {item.resolved}/{item.total}
                              </span>
                              <span className={item.latency_ms < 120 ? "umm-ping-good" : "umm-ping-warn"}>
                                {item.latency_ms} {t("ms", undefined, "ru")}
                              </span>
                            </span>
                          </div>
                        );
                      })
                    )}
                  </div>

                  <div className="umm-dns-race-section">
                    <div className="umm-dns-race-head">
                      <span>Direct DNS · Wi-Fi</span>
                      <span className="umm-mono-muted">
                        {(dnsState.direct_profiles?.wifi?.tested_at_ms ?? 0) > 0
                          ? new Date(dnsState.direct_profiles!.wifi.tested_at_ms).toLocaleDateString("ru-RU")
                          : dnsState.direct_network_key.startsWith("wifi:")
                            ? dnsState.direct_network_key
                            : t("auto", undefined, "ru")}
                      </span>
                    </div>
                    {(() => {
                      const list = dnsState.direct_profiles?.wifi?.ranked
                        ?? (dnsState.direct_network_key.startsWith("wifi:") ? dnsState.direct_ranked : []);
                      if (list.length === 0) {
                        return (
                          <div className="umm-dns-race-empty">
                            {t("Select on Wi-Fi or connect VPN — the profile is stored separately", undefined, "ru")}
                          </div>
                        );
                      }
                      return list.map((item, idx) => (
                        <div
                          key={`dw-${item.id}`}
                          className={`umm-dns-race-row ${idx === 0 ? "is-winner" : ""}`}
                        >
                          <span className="umm-dns-rank">{idx + 1}</span>
                          <span className="umm-dns-label">{item.label}</span>
                          <span className="umm-dns-stats">
                            <span className="umm-muted">
                              {item.resolved}/{item.total}
                            </span>
                            <span className={item.latency_ms < 80 ? "umm-ping-good" : "umm-ping-warn"}>
                              {item.latency_ms} {t("ms", undefined, "ru")}
                            </span>
                          </span>
                        </div>
                      ));
                    })()}
                  </div>

                  <div className="umm-dns-race-section">
                    <div className="umm-dns-race-head">
                      <span>{t("Direct DNS · Mobile network", undefined, "ru")}</span>
                      <span className="umm-mono-muted">
                        {(dnsState.direct_profiles?.cellular?.tested_at_ms ?? 0) > 0
                          ? new Date(dnsState.direct_profiles!.cellular.tested_at_ms).toLocaleDateString("ru-RU")
                          : dnsState.direct_network_key.startsWith("cell:")
                            ? dnsState.direct_network_key
                            : t("auto", undefined, "ru")}
                      </span>
                    </div>
                    {(() => {
                      const list = dnsState.direct_profiles?.cellular?.ranked
                        ?? (dnsState.direct_network_key.startsWith("cell:") ? dnsState.direct_ranked : []);
                      if (list.length === 0) {
                        return (
                          <div className="umm-dns-race-empty">
                            {t("Select on mobile data or connect VPN — the profile is stored separately", undefined, "ru")}
                          </div>
                        );
                      }
                      return list.map((item, idx) => (
                        <div
                          key={`dc-${item.id}`}
                          className={`umm-dns-race-row ${idx === 0 ? "is-winner" : ""}`}
                        >
                          <span className="umm-dns-rank">{idx + 1}</span>
                          <span className="umm-dns-label">{item.label}</span>
                          <span className="umm-dns-stats">
                            <span className="umm-muted">
                              {item.resolved}/{item.total}
                            </span>
                            <span className={item.latency_ms < 80 ? "umm-ping-good" : "umm-ping-warn"}>
                              {item.latency_ms} {t("ms", undefined, "ru")}
                            </span>
                          </span>
                        </div>
                      ));
                    })()}
                  </div>
                </div>
              )}
            </div>

            <AndroidSystemSettings />

            {vpnSettings && (
              <div>
                <div className="umm-group-label">{t("Xray engine", undefined, "ru")}</div>
                <button
                  type="button"
                  className="umm-setting-row"
                  onClick={() => void handleUpdateVpn({ ipv6: !vpnSettings.ipv6 })}
                >
                  <div>
                    <div className="umm-sr-name">{t("IPv6 in tunnel", undefined, "ru")}</div>
                    <div className="umm-sr-meta">{t("IPv6 traffic routing", undefined, "ru")}</div>
                  </div>
                  <span className={`umm-pill-state ${vpnSettings.ipv6 ? "is-on" : ""}`}>
                    {vpnSettings.ipv6 ? t("On", undefined, "ru") : t("Off", undefined, "ru")}
                  </span>
                </button>
              </div>
            )}

            <div>
              <div className="umm-group-label-row">
                <span className="umm-group-label">{t("Subscriptions (", undefined, "ru")}{sources.length})</span>
                <button
                  type="button"
                  disabled={busyRefreshSubs || sources.length === 0}
                  className="umm-link-btn"
                  onClick={() => void handleRefreshAllSubs()}
                >
                  {busyRefreshSubs ? t("Refreshing…", undefined, "ru") : t("Refresh all", undefined, "ru")}
                </button>
              </div>
              {sources.map((s) => (
                <div key={s.id} className="umm-setting-row">
                  <div>
                    <div className="umm-sr-name">{s.name}</div>
                    <div className="umm-sr-meta">
                      {confirmDeleteSource === s.id
                        ? t("Delete this subscription and its servers?", undefined, "ru")
                        : <>{t("Servers:", undefined, "ru")} {s.nodes_count}</>}
                    </div>
                  </div>
                  {confirmDeleteSource === s.id ? (
                    <>
                      <button type="button" className="umm-link-btn" onClick={() => setConfirmDeleteSource(null)}>
                        {t("Cancel", undefined, "ru")}
                      </button>
                      <button type="button" className="umm-link-btn" onClick={() => void handleDeleteSource(s.id)}>
                        {t("Confirm", undefined, "ru")}
                      </button>
                    </>
                  ) : (
                    <button
                      type="button"
                      disabled={deletingSource !== null}
                      className="umm-trash-btn"
                      onClick={() => void handleDeleteSource(s.id)}
                      aria-label={t("Delete subscription", undefined, "ru")}
                    >
                      <Trash2 size={15} />
                    </button>
                  )}
                </div>
              ))}

              <button
                type="button"
                className="umm-setting-row"
                onClick={() =>
                  void handleUpdateSmartSettings({
                    sub_auto_update_enabled: !smartSettings.sub_auto_update_enabled,
                  })
                }
              >
                <div>
                  <div className="umm-sr-name">{t("Auto-update subscriptions", undefined, "ru")}</div>
                  <div className="umm-sr-meta">{t("Update stale subscriptions on launch and connect", undefined, "ru")}</div>
                </div>
                <span
                  className={`umm-pill-state ${smartSettings.sub_auto_update_enabled ? "is-on" : ""}`}
                >
                  {smartSettings.sub_auto_update_enabled ? t("On", undefined, "ru") : t("Off", undefined, "ru")}
                </span>
              </button>

              {smartSettings.sub_auto_update_enabled && (
                <div className="umm-setting-block">
                  <div className="umm-sr-meta">{t("Consider subscription stale after", undefined, "ru")}</div>
                  <div className="umm-chip-row">
                    {[6, 12, 24, 48].map((h) => (
                      <button
                        key={h}
                        type="button"
                        className={`umm-chip-btn ${smartSettings.sub_auto_update_hours === h ? "is-on" : ""}`}
                        onClick={() => void handleUpdateSmartSettings({ sub_auto_update_hours: h })}
                      >
                        {h === 24 ? t("24 h (1 day)", undefined, "ru") : t("{n} h", { n: h }, "ru")}
                      </button>
                    ))}
                  </div>
                </div>
              )}

              <div className="umm-setting-block">
                <div className="umm-sr-name">{t("Device HWID (for subscriptions)", undefined, "ru")}</div>
                <div className="umm-sr-meta">
                  {t("Current:", undefined, "ru")} <span className="umm-mono">{deviceIdentity?.effective_hwid || "—"}</span>
                  {deviceIdentity?.custom_hwid ? t(" (set manually)", undefined, "ru") : t(" (auto)", undefined, "ru")}
                </div>
                <input
                  type="text"
                  className="umm-input umm-mono"
                  value={hwidDraft}
                  onChange={(e) => setHwidDraft(e.target.value)}
                  placeholder={deviceIdentity?.default_hwid || t("10–64 characters [a-zA-Z0-9=-]", undefined, "ru")}
                  autoComplete="off"
                  autoCapitalize="none"
                  spellCheck={false}
                />
                <div className="umm-chip-row">
                  <button
                    type="button"
                    className="umm-chip-btn is-on"
                    disabled={busySaveHwid}
                    onClick={() => {
                      const trimmed = hwidDraft.trim();
                      setBusySaveHwid(true);
                      void setCustomHwid(trimmed || null)
                        .then((updated) => {
                          if (updated) {
                            setDeviceIdentity(updated);
                            setHwidDraft(updated.custom_hwid ?? "");
                            notifyOk(updated.custom_hwid ? t("HWID saved", undefined, "ru") : t("Reset to device HWID", undefined, "ru"));
                          }
                        })
                        .catch((err) => notifyErr(String(err)))
                        .finally(() => setBusySaveHwid(false));
                    }}
                  >
                    {busySaveHwid ? t("Saving…", undefined, "ru") : t("Save HWID", undefined, "ru")}
                  </button>
                  {deviceIdentity?.custom_hwid && (
                    <button
                      type="button"
                      className="umm-chip-btn"
                      disabled={busySaveHwid}
                      onClick={() => {
                        setBusySaveHwid(true);
                        void setCustomHwid(null)
                          .then((updated) => {
                            if (updated) {
                              setDeviceIdentity(updated);
                              setHwidDraft("");
                              notifyOk(t("Reset to device HWID", undefined, "ru"));
                            }
                          })
                          .catch((err) => notifyErr(String(err)))
                          .finally(() => setBusySaveHwid(false));
                      }}
                    >
                      {t("Reset", undefined, "ru")}
                    </button>
                  )}
                </div>
              </div>
            </div>

            <div className="umm-logs-footer">
              <button type="button" className="umm-logs-trigger" onClick={() => void openLogsSheet()}>
                <FileText size={15} />
                <span>{t("Logs & diagnostics", undefined, "ru")}</span>
                <ChevronRight size={15} className="umm-muted" />
              </button>
            </div>

            <div className="umm-version-foot">Umiray {version} · Xray-core v26.12.22</div>
          </div>
        )}

        {/* Edge-to-edge Bottom Navigation Bar */}
        <nav className="umm-bottom-bar" aria-label={t("Navigation", undefined, "ru")}>
          <button
            type="button"
            className={`umm-b-tab ${tab === "network" ? "is-active" : ""}`}
            onClick={() => {
              if (tab === "network" && showStatsPanel) {
                setShowStatsPanel(false);
                setConfirmResetStats(false);
              }
              setTab("network");
            }}
          >
            <Globe size={20} strokeWidth={1.9} />
            <span>{t("Network", undefined, "ru")}</span>
          </button>
          <button
            type="button"
            className={`umm-b-tab ${tab === "routes" ? "is-active" : ""}`}
            onClick={() => {
              setShowStatsPanel(false);
              setConfirmResetStats(false);
              setTab("routes");
            }}
          >
            <Route size={20} strokeWidth={1.9} />
            <span>{t("Routes", undefined, "ru")}</span>
          </button>
          <button
            type="button"
            className={`umm-b-tab ${tab === "settings" ? "is-active" : ""}`}
            onClick={() => {
              setShowStatsPanel(false);
              setConfirmResetStats(false);
              setTab("settings");
            }}
          >
            <SlidersHorizontal size={20} strokeWidth={1.9} />
            <span>{t("Settings", undefined, "ru")}</span>
          </button>
        </nav>
      </div>

      {/* BOTTOM SHEET 1: Add Profile / Subscription / URI / QR (exact 02-add-sheet.png) */}
      {sheetAddOpen && (
        <div className="umm-sheet-backdrop" onClick={closeAddSheet}>
          <div className="umm-sheet umm-sheet-add" onClick={(e) => e.stopPropagation()}>
            <div className="umm-sheet-grab" />
            <div className="umm-sheet-head">
              <span className="umm-sheet-title">{t("Add profile", undefined, "ru")}</span>
              <button
                type="button"
                className="umm-plus-ghost"
                onClick={closeAddSheet}
                aria-label={t("Close", undefined, "ru")}
              >
                <X size={20} strokeWidth={1.9} />
              </button>
            </div>

            <div className="umm-sheet-body">
              <div className="umm-add-actions">
                <button
                  type="button"
                  className="umm-add-tile"
                  onClick={() => void handlePasteClipboard()}
                >
                  <span className="umm-add-tile-ico">
                    <Clipboard size={19} strokeWidth={1.9} />
                  </span>
                  <span>{t("Paste from clipboard", undefined, "ru")}</span>
                </button>
                <button
                  type="button"
                  className="umm-add-tile"
                  onClick={() => void handleScanQr()}
                >
                  <span className="umm-add-tile-ico">
                    <ScanQrCode size={19} strokeWidth={1.9} />
                  </span>
                  <span>{t("QR code", undefined, "ru")}</span>
                </button>
              </div>
              <div className="umm-add-actions">
                <button type="button" className="umm-add-tile" onClick={() => void handlePickImport(true)}>
                  <span className="umm-add-tile-ico"><ScanQrCode size={19} strokeWidth={1.9} /></span>
                  <span>{t("QR from photo", undefined, "ru")}</span>
                </button>
                <button type="button" className="umm-add-tile" onClick={() => void handlePickImport(false)}>
                  <span className="umm-add-tile-ico"><FileText size={19} strokeWidth={1.9} /></span>
                  <span>{t("From file", undefined, "ru")}</span>
                </button>
              </div>

              <div className="umm-field-group">
                <div className="umm-field-head">
                  <span className="umm-field-label">{t("Link or key", undefined, "ru")}</span>
                  {detectedInput.badge && (
                    <span className={`umm-detect-chip is-${detectedInput.kind}`}>
                      {detectedInput.badge}
                    </span>
                  )}
                </div>
                <textarea
                  rows={3}
                  className="umm-input umm-textarea umm-mono"
                  placeholder="https://vpn.example/sub/••••••"
                  value={subInput}
                  onChange={(e) => {
                    ++addInputRequest.current;
                    autoInput.current = false;
                    if (!e.target.value.trim() && autoName.current) {
                      autoName.current = false;
                      setSubName("");
                    }
                    setSubInput(e.target.value);
                  }}
                />
              </div>

              <div className="umm-field-group">
                <div className="umm-field-head">
                  <span className="umm-field-label">{t("Name", undefined, "ru")}</span>
                </div>
                <input
                  type="text"
                  className="umm-input"
                  placeholder={detectedInput.suggestedName || t("Home", undefined, "ru")}
                  value={subName}
                  onChange={(e) => {
                    ++addInputRequest.current;
                    autoName.current = false;
                    setSubName(e.target.value);
                  }}
                />
              </div>

              <button
                type="button"
                disabled={busyImport || !subInput.trim()}
                className="umm-cta-btn"
                onClick={() => void handleImportSource()}
              >
                {busyImport ? t("Adding…", undefined, "ru") : t("Add", undefined, "ru")}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* BOTTOM SHEET 5: Where to get a profile */}
      {sheetHelpOpen && (
        <div className="umm-sheet-backdrop" onClick={() => setSheetHelpOpen(false)}>
          <div className="umm-sheet umm-sheet-add" onClick={(e) => e.stopPropagation()}>
            <div className="umm-sheet-grab" />
            <div className="umm-sheet-head">
              <span className="umm-sheet-title">{t("Where do I get a profile?", undefined, "ru")}</span>
              <button
                type="button"
                className="umm-plus-ghost"
                onClick={() => setSheetHelpOpen(false)}
                aria-label={t("Close", undefined, "ru")}
              >
                <X size={20} strokeWidth={1.9} />
              </button>
            </div>
            <div className="umm-sheet-body">
              <div className="umm-help-list">
                <div className="umm-help-item">
                  <Link2 size={18} className="umm-help-ico" />
                  <div>
                    <div className="umm-help-title">{t("Subscription link", undefined, "ru")}</div>
                    <div className="umm-help-desc">
                      {t("Copy an https://… URL from your VPN provider dashboard or bot.", undefined, "ru")}
                    </div>
                  </div>
                </div>
                <div className="umm-help-item">
                  <KeyRound size={18} className="umm-help-ico" />
                  <div>
                    <div className="umm-help-title">{t("Connection key", undefined, "ru")}</div>
                    <div className="umm-help-desc">
                      {t("Supports VLESS, VMess, Trojan, Shadowsocks, Hysteria2, and WireGuard.", undefined, "ru")}
                    </div>
                  </div>
                </div>
                <div className="umm-help-item">
                  <ScanQrCode size={18} className="umm-help-ico" />
                  <div>
                    <div className="umm-help-title">{t("QR code from another device", undefined, "ru")}</div>
                    <div className="umm-help-desc">
                      {t("Open the QR code on your PC or provider page and scan it with your phone camera.", undefined, "ru")}
                    </div>
                  </div>
                </div>
              </div>
              <button
                type="button"
                className="umm-cta-btn"
                onClick={() => {
                  setSheetHelpOpen(false);
                  openAddSheet();
                }}
              >
                {t("Add profile", undefined, "ru")}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* BOTTOM SHEET 2: Pick Server/Action for Category */}
      {activeCatSheet && (
        <div className="umm-sheet-backdrop" onClick={() => setActiveCatSheet(null)}>
          <div className="umm-sheet umm-sheet-tall" onClick={(e) => e.stopPropagation()}>
            <div className="umm-sheet-grab" />
            <div className="umm-sheet-head">
              <span className="umm-sheet-title">
                {ROUTE_CATEGORIES.find((c) => c.id === activeCatSheet)?.title ?? t("Category", undefined, "ru")}
              </span>
              <button type="button" className="umm-plus-ghost" onClick={() => setActiveCatSheet(null)}>
                <X size={18} />
              </button>
            </div>
            {(() => {
              const activeCat = ROUTE_CATEGORIES.find((c) => c.id === activeCatSheet);
              return activeCat ? (
                <div className="umm-sheet-cat-preview">
                  {renderCategoryServiceStack(activeCat.services, activeCat.more, activeCat.desc)}
                  <div className="umm-sr-meta">{activeCat.desc}</div>
                </div>
              ) : null;
            })()}
            <div className="umm-sheet-scroll">
              {(routing.default_direct
                ? [
                    {
                      val: null as string | null,
                      title: t("Direct (default)", undefined, "ru"),
                      meta: t("Category bypasses VPN", undefined, "ru"),
                    },
                    {
                      val: "smart",
                      title: t("Via VPN (smart)", undefined, "ru"),
                      meta: t("Through the current active Smart server", undefined, "ru"),
                    },
                  ]
                : [
                    {
                      val: null as string | null,
                      title: t("Not set", undefined, "ru"),
                      meta: t("Category is not overridden", undefined, "ru"),
                    },
                    {
                      val: "smart",
                      title: t("Smart (auto)", undefined, "ru"),
                      meta: t("Through the current active VPN exit", undefined, "ru"),
                    },
                    {
                      val: "direct",
                      title: t("Direct (bypass)", undefined, "ru"),
                      meta: t("Bypass VPN", undefined, "ru"),
                    },
                  ]
              ).map((opt) => {
                const cur = routing.categories[activeCatSheet] ?? null;
                const sel = cur === opt.val || (routing.default_direct && opt.val === null && cur === "direct");
                return (
                  <button
                    key={opt.val ?? "none"}
                    type="button"
                    className={`umm-srv-row ${sel ? "is-selected" : ""}`}
                    disabled={!routingLoaded}
                    onClick={() => {
                      const catId = activeCatSheet;
                      setActiveCatSheet(null);
                      void applyRoutingPatch({ categories: { [catId]: opt.val } });
                    }}
                  >
                    <div className="umm-sr-copy">
                      <div className="umm-sr-name">{opt.title}</div>
                      <div className="umm-sr-meta">{opt.meta}</div>
                    </div>
                    {sel && <Check size={16} className="umm-check" />}
                  </button>
                );
              })}

              <div className="umm-group-label" style={{ marginTop: 12 }}>
                {t("Specific server", undefined, "ru")}
              </div>
              {compatNodes.map((n) => {
                const val = `node:${n.id}`;
                const sel = (routing.categories[activeCatSheet] ?? null) === val;
                const rawName = n.display_name ?? n.name ?? n.id;
                const name = stripLeadingFlag(rawName);
                const flag = extractFlagCode(rawName);
                const lat = latencies[n.id];
                return (
                  <button
                    key={n.id}
                    type="button"
                    className={`umm-srv-row ${sel ? "is-selected" : ""}`}
                    disabled={!routingLoaded}
                    onClick={() => {
                      const catId = activeCatSheet;
                      setActiveCatSheet(null);
                      void applyRoutingPatch({ categories: { [catId]: val } });
                    }}
                  >
                    <div className="umm-sr-left">
                      {flag ? <FlagSvg code={flag} className="umm-flag" /> : <Globe size={15} className="umm-muted" />}
                      <div className="umm-sr-copy">
                        <div className="umm-sr-name">{name}</div>
                        <div className="umm-sr-meta">{getNodeProtocol(n)}</div>
                      </div>
                    </div>
                    <div className="umm-sr-right">
                      {sel && <Check size={16} className="umm-check" />}
                      {typeof lat === "number" && <span className="umm-ping-good">{lat} {t("ms", undefined, "ru")}</span>}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* BOTTOM SHEET 3: App Split-Tunneling (Grouped with Icons + System Toggle) */}
      {sheetAppsOpen && (
        <div className="umm-sheet-backdrop" onClick={() => setSheetAppsOpen(false)}>
          <div className="umm-sheet umm-sheet-apps" onClick={(e) => e.stopPropagation()}>
            <div className="umm-sheet-grab" />
            <div className="umm-sheet-head">
              <div>
                <div className="umm-sheet-title">
                  {routing.default_direct ? t("Apps via VPN", undefined, "ru") : t("Direct apps", undefined, "ru")}
                </div>
                <div className="umm-sr-meta">
                  {routing.default_direct
                    ? t("Selected apps go through VPN, the rest go direct", undefined, "ru")
                    : t("Selected apps bypass VPN", undefined, "ru")}
                </div>
              </div>
              <button
                type="button"
                className="umm-plus-ghost"
                onClick={() => setSheetAppsOpen(false)}
                aria-label={t("Close", undefined, "ru")}
              >
                <X size={18} />
              </button>
            </div>

            <div className="umm-search-wrap">
              <Search size={15} className="umm-search-ico" />
              <input
                type="search"
                className="umm-input umm-search-input"
                placeholder={t("Search by name or package…", undefined, "ru")}
                value={appsSearch}
                onChange={(e) => {
                  const val = e.target.value;
                  setAppsSearch(val);
                  if (val.trim().length >= 2 && !systemAppsLoaded && !appsLoading) {
                    void ensureSystemAppsLoaded();
                  }
                }}
              />
              {appsSearch && (
                <button
                  type="button"
                  className="umm-search-clear"
                  onClick={() => setAppsSearch("")}
                  aria-label={t("Clear search", undefined, "ru")}
                >
                  <X size={14} />
                </button>
              )}
            </div>

            <div className="umm-apps-toolbar">
              <button
                type="button"
                className={`umm-apps-filter-btn ${showSystemApps ? "is-on" : ""}`}
                onClick={() => void handleToggleShowSystem()}
              >
                <Cpu size={14} />
                <span>{t("System apps", undefined, "ru")}</span>
                <span className="umm-apps-filter-state">
                  {showSystemApps ? t("Visible", undefined, "ru") : t("Hidden", undefined, "ru")}
                </span>
              </button>

              <button
                type="button"
                disabled={activeSelectedApps.length === 0 && !onlySelectedApps}
                className={`umm-apps-filter-btn ${onlySelectedApps ? "is-on-accent" : ""}`}
                onClick={() => setOnlySelectedApps((v) => !v)}
              >
                <Check size={14} />
                <span>{t("Selected:", undefined, "ru")} {activeSelectedApps.length}</span>
              </button>
            </div>

            <div className="umm-sheet-scroll">
              {appsLoading && installedApps.length === 0 ? (
                <div className="umm-empty">{t("Loading apps and icons…", undefined, "ru")}</div>
              ) : groupedApps.groups.length === 0 ? (
                <div className="umm-empty">
                  <div>{t("No apps found", undefined, "ru")}</div>
                  {groupedApps.hiddenSystemMatches > 0 && !showSystemApps && (
                    <button
                      type="button"
                      className="umm-sys-hint-btn"
                      onClick={() => void handleToggleShowSystem()}
                    >
                      {t("Show system apps (", undefined, "ru")}{groupedApps.hiddenSystemMatches})
                    </button>
                  )}
                </div>
              ) : (
                <>
                  {groupedApps.groups.map((grp) => {
                    const isSearching = appsSearch.trim().length > 0;
                    const isOpen = isSearching || !collapsedAppGroups[grp.id];
                    const allInGroupSelected =
                      grp.apps.length > 0 && grp.selectedCount === grp.apps.length;
                    const grpPkgs = grp.apps.map((a) => a.package_name);
                    return (
                      <div key={grp.id} className="umm-app-group">
                        <div className="umm-app-group-head">
                          <button
                            type="button"
                            className="umm-app-group-toggle"
                            onClick={() =>
                              setCollapsedAppGroups((p) => ({ ...p, [grp.id]: !p[grp.id] }))
                            }
                          >
                            <span className="umm-app-group-caret">{isOpen ? "▾" : "▸"}</span>
                            <span className="umm-app-group-ico">{renderAppCategoryIcon(grp.id)}</span>
                            <span className="umm-app-group-title">{grp.title}</span>
                            <span className="umm-app-group-count">
                              {grp.selectedCount > 0
                                ? `${grp.selectedCount}/${grp.apps.length}`
                                : grp.apps.length}
                            </span>
                          </button>
                          <button
                            type="button"
                            className={`umm-app-group-all ${allInGroupSelected ? "is-active" : ""}`}
                            onClick={() => void toggleGroupApps(grpPkgs)}
                          >
                            {allInGroupSelected ? t("Deselect", undefined, "ru") : t("All", undefined, "ru")}
                          </button>
                        </div>

                        {isOpen &&
                          grp.apps.map((app) => {
                            const sel = activeSelectedSet.has(app.package_name);
                            const initial = (app.label.trim()[0] || "?").toUpperCase();
                            return (
                              <button
                                key={app.package_name}
                                type="button"
                                className={`umm-app-row ${sel ? (routing.default_direct ? "is-vpn-sel" : "is-direct-sel") : ""}`}
                                onClick={() => void toggleSelectedApp(app.package_name)}
                              >
                                <div className="umm-app-row-l">
                                  {app.icon_base64 ? (
                                    <img
                                      src={app.icon_base64}
                                      alt=""
                                      className="umm-app-icon"
                                      loading="lazy"
                                      decoding="async"
                                    />
                                  ) : (
                                    <div className="umm-app-icon umm-app-icon-fallback">{initial}</div>
                                  )}
                                  <div className="umm-sr-copy">
                                    <div className="umm-app-label">{app.label}</div>
                                    <div className="umm-app-pkg">
                                      <span>{app.package_name}</span>
                                      {app.is_system && <span className="umm-sys-tag">{t("system", undefined, "ru")}</span>}
                                    </div>
                                  </div>
                                </div>
                                <span
                                  className={`umm-app-badge ${sel ? (routing.default_direct ? "is-vpn" : "is-direct") : ""}`}
                                >
                                  {sel ? (
                                    <>
                                      <Check size={12.5} strokeWidth={2.4} />
                                      <span>{routing.default_direct ? "VPN" : "Direct"}</span>
                                    </>
                                  ) : (
                                    <span>{routing.default_direct ? "Direct" : "VPN"}</span>
                                  )}
                                </span>
                              </button>
                            );
                          })}
                      </div>
                    );
                  })}

                  {groupedApps.hiddenSystemMatches > 0 && !showSystemApps && (
                    <button
                      type="button"
                      className="umm-sys-hint-btn"
                      onClick={() => void handleToggleShowSystem()}
                    >
                      {t("More", undefined, "ru")} {groupedApps.hiddenSystemMatches} {t("in system apps — show", undefined, "ru")}
                    </button>
                  )}
                  {appsLoading && installedApps.length > 0 && (
                    <div className="umm-empty" style={{ padding: "12px" }}>
                      {t("Loading system apps…", undefined, "ru")}
                    </div>
                  )}
                </>
              )}
            </div>
            {connected && (
              <div className="umm-sheet-foot">
                <button
                  type="button"
                  className="umm-cta-btn"
                  onClick={() => {
                    setSheetAppsOpen(false);
                    void connectVpn(true, false)
                      .then((s) => {
                        setSnapshot(s);
                        notifyOk(t("App rules applied", undefined, "ru"));
                      })
                      .catch((e) => notifyErr(String(e)));
                  }}
                >
                  {t("Apply to active tunnel", undefined, "ru")}
                </button>
              </div>
            )}
          </div>
        </div>
      )}

      {/* BOTTOM SHEET 4: Logs Viewer (hidden at bottom of Settings) */}
      {sheetLogsOpen && (
        <div className="umm-sheet-backdrop" onClick={() => setSheetLogsOpen(false)}>
          <div className="umm-sheet umm-sheet-tall" onClick={(e) => e.stopPropagation()}>
            <div className="umm-sheet-grab" />
            <div className="umm-sheet-head">
              <span className="umm-sheet-title">{t("Logs", undefined, "ru")}</span>
              <button
                type="button"
                className="umm-plus-ghost"
                onClick={() => setSheetLogsOpen(false)}
                aria-label={t("Close", undefined, "ru")}
              >
                <X size={18} />
              </button>
            </div>

            <div className="umm-chip-row">
              {(
                [
                  ["all", t("All", undefined, "ru")],
                  ["smart", t("Smart", undefined, "ru")],
                  ["core", t("Core", undefined, "ru")],
                  ["error", t("Errors", undefined, "ru")],
                ] as const
              ).map(([k, lbl]) => (
                <button
                  key={k}
                  type="button"
                  className={`umm-chip-btn ${logFilter === k ? "is-on" : ""}`}
                  onClick={() => setLogFilter(k)}
                >
                  {lbl}
                </button>
              ))}
            </div>

            {(() => {
              const combined =
                logFilter === "core"
                  ? logsData.core_logs
                  : logFilter === "smart"
                    ? logsData.app_logs.filter((l) => l.includes("[smart]"))
                    : logFilter === "error"
                      ? [...logsData.app_logs, ...logsData.core_logs].filter((l) =>
                          /error|fail|сбой|ошибк|warn|timeout/i.test(l),
                        )
                      : [...logsData.app_logs, ...logsData.core_logs];
              const text = combined.join("\n");
              return (
                <>
                  <div className="umm-sheet-scroll umm-logs-box">
                    {logsLoading ? (
                      <div className="umm-empty">{t("Loading logs…", undefined, "ru")}</div>
                    ) : combined.length === 0 ? (
                      <div className="umm-empty">{t("No entries yet", undefined, "ru")}</div>
                    ) : (
                      <pre className="umm-logs-pre">{text}</pre>
                    )}
                  </div>
                  <div className="umm-sheet-foot umm-logs-actions">
                    <button
                      type="button"
                      className="umm-cta-btn"
                      disabled={!text}
                      onClick={() => {
                        void copyToClipboard(text).then((ok) =>
                          ok ? notifyOk(t("Logs copied", undefined, "ru")) : notifyErr(t("Copy failed", undefined, "ru")),
                        );
                      }}
                    >
                      <Copy size={15} style={{ marginRight: 6, verticalAlign: -2 }} />
                      {t("Copy", undefined, "ru")}
                    </button>
                    <button
                      type="button"
                      className="umm-sec-btn"
                      onClick={() => void refreshLogs()}
                      aria-label={t("Refresh logs", undefined, "ru")}
                    >
                      <RefreshCw size={17} />
                    </button>
                    <button
                      type="button"
                      className="umm-sec-btn is-danger"
                      onClick={() => void handleClearLogs()}
                      aria-label={t("Clear logs", undefined, "ru")}
                    >
                      <Trash2 size={17} />
                    </button>
                  </div>
                </>
              );
            })()}
          </div>
        </div>
      )}
      {/* BOTTOM SHEET 5: LTE Node Classification Overrides */}
      {sheetLteNodesOpen && (
        <div className="umm-sheet-backdrop" onClick={() => setSheetLteNodesOpen(false)}>
          <div className="umm-sheet umm-sheet-tall" onClick={(e) => e.stopPropagation()}>
            <div className="umm-sheet-grab" />
            <div className="umm-sheet-head">
              <div>
                <div className="umm-sheet-title">{t("LTE servers", undefined, "ru")}</div>
                <div className="umm-sr-meta">
                  {t("Override automatic detection for individual servers", undefined, "ru")}
                </div>
              </div>
              <button
                type="button"
                className="umm-plus-ghost"
                onClick={() => setSheetLteNodesOpen(false)}
                aria-label={t("Close", undefined, "ru")}
              >
                <X size={18} />
              </button>
            </div>

            <div className="umm-search-wrap">
              <Search size={15} className="umm-search-ico" />
              <input
                type="search"
                className="umm-input umm-search-input"
                placeholder={t("Search servers or subscriptions…", undefined, "ru")}
                value={lteSearch}
                onChange={(e) => setLteSearch(e.target.value)}
              />
              {lteSearch && (
                <button
                  type="button"
                  className="umm-search-clear"
                  onClick={() => setLteSearch("")}
                  aria-label={t("Clear search", undefined, "ru")}
                >
                  <X size={14} />
                </button>
              )}
            </div>

            <div className="umm-sheet-scroll">
              {(() => {
                const q = lteSearch.trim().toLowerCase();
                const filteredGroups = groupedBySource
                  .map((grp) => {
                    const srcMatch = !q || grp.name.toLowerCase().includes(q);
                    const matchedNodes = grp.nodes.filter((n) => {
                      if (srcMatch) return true;
                      const rawName = (n.display_name ?? n.name ?? n.id).toLowerCase();
                      return rawName.includes(q);
                    });
                    return { ...grp, nodes: matchedNodes };
                  })
                  .filter((grp) => grp.nodes.length > 0);
                if (filteredGroups.length === 0) {
                  return <div className="umm-empty">{t("No matching servers", undefined, "ru")}</div>;
                }
                return filteredGroups.map((grp) => (
                  <div key={grp.id} className="umm-sub-section">
                    <div className="umm-sub-head">
                      <span>{grp.name}</span>
                      <span className="umm-mono-muted">{grp.nodes.length}</span>
                    </div>
                    {grp.nodes.map((n) => {
                      const rawName = n.display_name ?? n.name ?? n.id;
                      const name = stripLeadingFlag(rawName);
                      const flag = extractFlagCode(rawName);
                      const reason = lteClassificationReason(n);
                      const currentOverride = n.lte_override ?? null;
                      const isBusy = busyLteNodeId === n.id;
                      return (
                        <div key={n.id} className="umm-srv-row umm-lte-sheet-row">
                          <div className="umm-sr-left-col">
                            <div className="umm-sr-head">
                              {flag ? (
                                <FlagSvg code={flag} className="umm-flag" />
                              ) : (
                                <Globe size={15} className="umm-muted" />
                              )}
                              <span className="umm-sr-name" title={name} aria-label={name}>
                                {name}
                              </span>
                              {n.is_lte === true && <span className="umm-lte-badge">LTE</span>}
                            </div>
                            {reason && <div className="umm-sr-sub">{reason}</div>}
                          </div>
                          <div
                            className="umm-lte-seg"
                            role="group"
                            aria-label={t("Override for {name}", { name }, "ru")}
                          >
                            {(
                              [
                                { val: null as MobileLteNodeOverride | null, label: t("Auto", undefined, "ru") },
                                { val: "lte" as MobileLteNodeOverride, label: "LTE" },
                                { val: "regular" as MobileLteNodeOverride, label: t("Regular", undefined, "ru") },
                              ]
                            ).map((opt) => {
                              const active = currentOverride === opt.val;
                              return (
                                <button
                                  key={opt.val ?? "auto"}
                                  type="button"
                                  disabled={isBusy}
                                  aria-pressed={active}
                                  className={`umm-lte-seg-btn ${opt.val === "lte" ? "is-lte" : ""} ${active ? "is-on" : ""}`}
                                  onClick={() => void handleSetNodeLteOverride(n.id, opt.val)}
                                >
                                  {opt.label}
                                </button>
                              );
                            })}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                ));
              })()}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
