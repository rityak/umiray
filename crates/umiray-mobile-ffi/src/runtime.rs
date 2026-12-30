//! Единый мобильный runtime профиля Umiray поверх `umiray-core` (D-013, D-016, T-018).
//!
//! Владеет локальной SQLite-базой (`StorageCipher::Plaintext`, `allowBackup="false"`),
//! генератором Xray, загрузчиком подписок и пресетами маршрутов.
//! Вызывается через JNI из Kotlin `UmirayVpnService` (без WebView) и `UmirayAndroidPlugin` (Tauri UI).

#[path = "xray_profiles.rs"]
mod profiles;
use crate::xray_config;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::{hash_map::Entry, BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{atomic::{AtomicBool, Ordering}, Arc, LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use umiray_core::crypto::{BackupKdfParams, StorageCipher};
use umiray_core::domain::{
    DnsAuthority, DnsPolicy, EngineKind, LteNodeOverride, ProfileDocument, Revision, RouteProfile, Rule, RuleAction,
    RuleMatcher, Source, SourceKind, SourceSubscriptionMetadata, SubscriptionUserinfo,
};
use umiray_core::parser::{
    compute_node_fingerprint, reconcile_android_source_nodes, ParsedNode, MAX_SUBSCRIPTION_BYTES,
};
use umiray_core::presets::{build_builtin_route_profile, builtin_presets, lan_direct_rules, BuiltinPresetInfo};
use umiray_core::redaction::RedactedProtocolConfig;
use umiray_core::settings::{
    compute_effective_overrides, validate_advanced_settings, validate_vpn_settings,
    AdvancedEngineSettings, DnsMode, InterceptMode, SettingsBundle, VpnSettings,
};
use umiray_core::smart::{
    classify_lte_nodes, compare_shadow, smart_node_allowed, EffectiveCheckDepth, LegacyCandidateSnapshot,
    LteClassification, LteClassificationSource, LteNodeFilter, LteNodePolicy, NetworkKind, NodeDescriptor,
    ProbeObservation, SmartCommand, SmartEngine, SmartEvent, SmartSettings,
};
use umiray_core::storage::ProfileStore;
use umiray_core::subscription::{
    default_device_headers, fetch_subscription_auto_with_options, is_valid_hwid,
    FetchTransportUsed, SubscriptionDeviceHeaders, SubscriptionFetchError, SubscriptionFetchOutcome,
};
use umiray_core::verify::sha256_hex;
use umiray_core::view::{
    ConnectionState, NodePingResult, RedactedSourceView, ServiceSnapshot,
};
use url::{Host, Url};

const MAX_PING_BATCH: usize = 24;
const MAX_CLIPBOARD_BYTES: usize = 512 * 1024;
const MAX_SITE_RULES: usize = 256;
const SITE_RULE_PREFIX: &str = "mob-site-";
pub(crate) const SITE_PROXY_RULE_PREFIX: &str = "mob-site-proxy-";
const PING_TIMEOUT: Duration = Duration::from_millis(1800);
const DEFAULT_ANDROID_MIXED_PORT: u16 = 2080;
const DUPLICATE: &str = "эта подписка уже добавлена";
const UNSUPPORTED: &str = "в профиле не найдено поддерживаемых узлов";
const TOO_LARGE: &str = "размер профиля превышает 4 МиБ";
const SAVE_FAILED: &str = "не удалось сохранить профиль";
const SUBSCRIPTION_DOWNLOAD: &str = "android_subscription_download";
const ACTIVE_NODE_REMOVED: &str =
    "Активный сервер больше отсутствует в подписке — выберите другой сервер перед обновлением";

#[derive(Debug)]
pub(crate) struct ImportFailure {
    pub code: &'static str,
    pub message: String,
    pub http_status: Option<u16>,
}

impl ImportFailure {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            http_status: None,
        }
    }

    pub(crate) fn from_runtime(message: String) -> Self {
        let code = match message.as_str() {
            DUPLICATE => "duplicate",
            text if text.starts_with(UNSUPPORTED) => "unsupported_format",
            TOO_LARGE => "payload_too_large",
            ACTIVE_NODE_REMOVED => "active_node_removed",
            _ => "import_failed",
        };
        Self::new(code, message)
    }
}

impl From<SubscriptionFetchError> for ImportFailure {
    fn from(error: SubscriptionFetchError) -> Self {
        match error {
            SubscriptionFetchError::DeviceLimitReached => {
                Self::new("device_limit", error.to_string())
            }
            SubscriptionFetchError::PayloadTooLarge => Self::new("payload_too_large", TOO_LARGE),
            SubscriptionFetchError::HttpStatus { status } => Self {
                code: "http_status",
                message: format!("сервер подписки вернул HTTP {status}"),
                http_status: Some(status),
            },
            SubscriptionFetchError::UnsupportedScheme | SubscriptionFetchError::InvalidUtf8 => {
                Self::new("unsupported_format", UNSUPPORTED)
            }
            SubscriptionFetchError::Network { .. }
            | SubscriptionFetchError::ResponseInterrupted { .. }
            | SubscriptionFetchError::TooManyRedirects => {
                Self::new("network", "не удалось загрузить подписку")
            }
        }
    }
}

fn normalized_subscription_url(raw: &str) -> Option<Url> {
    let raw = raw.trim();
    let (scheme, address) = raw.split_once("://")?;
    if !(scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http"))
        || raw.chars().any(|ch| ch.is_whitespace() || ch.is_control())
        || raw.contains('\\')
        || address.starts_with('/')
    {
        return None;
    }

    let mut url = Url::parse(raw).ok()?;
    url.host_str()?;
    url.set_fragment(None);
    Some(url)
}

fn automatic_subscription_name(source_id: &str, url: &str, title: Option<&str>) -> String {
    title.map(str::to_owned).or_else(|| {
        let url = Url::parse(url).ok()?;
        let host = url.host_str()?;
        Some(host.strip_prefix("www.").unwrap_or(host).to_owned())
    }).unwrap_or_else(|| source_id.to_owned())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MobileRoutingState {
    pub adblock: bool,
    pub ru_direct: bool,
    pub lan_direct: bool,
    /// Инвертированный режим («По умолчанию Direct» / белый список):
    /// весь трафик идёт напрямую, а через VPN — только выбранные категории и приложения.
    #[serde(default)]
    pub default_direct: bool,
    /// Категории (`ai`, `streaming`, ...): `None` | `Some("direct")` | `Some("smart")` | `Some("node:<id>")`
    #[serde(default)]
    pub categories: BTreeMap<String, Option<String>>,
    #[serde(default)]
    pub site_rules: Vec<SiteExclusionRule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteExclusionMatchType {
    DomainSuffix,
    DomainExact,
    Cidr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteExclusionAction {
    Direct,
    Proxy,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteExclusionRule {
    pub pattern: String,
    pub match_type: SiteExclusionMatchType,
    pub action: SiteExclusionAction,
}

impl SiteExclusionRule {
    fn from_route_rule(rule: &Rule) -> Option<Self> {
        let (match_type, pattern) = match &rule.matcher {
            RuleMatcher::DomainSuffix { value } => (SiteExclusionMatchType::DomainSuffix, value),
            RuleMatcher::Domain { value } => (SiteExclusionMatchType::DomainExact, value),
            RuleMatcher::Cidr { value, .. } => (SiteExclusionMatchType::Cidr, value),
            _ => return None,
        };
        let action = match rule.action {
            _ if rule.id.starts_with(SITE_PROXY_RULE_PREFIX) => SiteExclusionAction::Proxy,
            RuleAction::Direct => SiteExclusionAction::Direct,
            RuleAction::Block => SiteExclusionAction::Block,
            RuleAction::Node { .. } | RuleAction::Group { .. } => SiteExclusionAction::Proxy,
        };
        Some(Self {
            pattern: pattern.clone(),
            match_type,
            action,
        })
    }
}

fn normalize_site_domain(raw: &str, suffix: bool) -> Option<String> {
    let raw = if suffix {
        raw.strip_prefix("*.")
            .or_else(|| raw.strip_prefix('.'))
            .unwrap_or(raw)
    } else {
        raw
    };
    if raw.chars().any(|ch| {
        ch.is_whitespace()
            || (ch.is_ascii() && !(ch.is_ascii_alphanumeric() || matches!(ch, '-' | '.')))
    }) {
        return None;
    }
    let ascii = if raw.is_ascii() {
        raw.to_ascii_lowercase()
    } else {
        let Host::Domain(domain) = Host::parse(raw).ok()? else {
            return None;
        };
        domain
    };
    let domain = ascii.strip_suffix('.').unwrap_or(&ascii);
    let valid_labels = domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == b'-')
    });
    if domain.len() > 253 || !valid_labels {
        return None;
    }
    Some(domain.to_owned())
}

fn normalize_site_cidr(raw: &str) -> Option<String> {
    let (address, prefix) = match raw.split_once('/') {
        Some((address, prefix)) => {
            if !prefix.bytes().all(|ch| ch.is_ascii_digit()) {
                return None;
            }
            (address, Some(prefix.parse::<u32>().ok()?))
        }
        None => (raw, None),
    };
    let address: IpAddr = address.parse().ok()?;
    let width = if address.is_ipv4() { 32 } else { 128 };
    let prefix = prefix.unwrap_or(width);
    let host_bits = width.checked_sub(prefix)?;
    let network = match address {
        IpAddr::V4(ip) => IpAddr::V4(Ipv4Addr::from_bits(
            ip.to_bits() & u32::MAX.checked_shl(host_bits).unwrap_or(0),
        )),
        IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from_bits(
            ip.to_bits() & u128::MAX.checked_shl(host_bits).unwrap_or(0),
        )),
    };
    Some(format!("{network}/{prefix}"))
}

fn build_site_rules(exclusions: &[SiteExclusionRule]) -> Result<Vec<Rule>, String> {
    use SiteExclusionMatchType::{Cidr, DomainExact, DomainSuffix};

    if exclusions.len() > MAX_SITE_RULES {
        return Err(format!(
            "Можно добавить не более {MAX_SITE_RULES} исключений сайтов"
        ));
    }
    let mut seen = BTreeSet::new();
    let mut rules = Vec::with_capacity(exclusions.len());
    for (index, exclusion) in exclusions.iter().enumerate() {
        let pattern = (!exclusion.pattern.chars().any(char::is_control))
            .then(|| exclusion.pattern.trim())
            .and_then(|raw| match exclusion.match_type {
                DomainSuffix => normalize_site_domain(raw, true),
                DomainExact => normalize_site_domain(raw, false),
                Cidr => normalize_site_cidr(raw),
            })
            .ok_or_else(|| {
                let expected = match exclusion.match_type {
                    DomainSuffix | DomainExact => "домен",
                    Cidr => "IP-адрес или CIDR",
                };
                format!("Исключение №{}: укажите корректный {expected}", index + 1)
            })?;
        if !seen.insert((exclusion.match_type, pattern.clone())) {
            return Err(format!("Правило для {pattern} уже добавлено"));
        }
        let matcher = match exclusion.match_type {
            DomainSuffix => RuleMatcher::DomainSuffix { value: pattern },
            DomainExact => RuleMatcher::Domain { value: pattern },
            Cidr => RuleMatcher::Cidr {
                value: pattern,
                no_resolve: false,
            },
        };
        let (prefix, action) = match exclusion.action {
            SiteExclusionAction::Direct => ("mob-site-direct-", RuleAction::Direct),
            SiteExclusionAction::Block => ("mob-site-block-", RuleAction::Block),
            // Сборщик назначает активный выход по ID правила. Block позволяет сохранить
            // правило до импорта узлов и закрывает трафик в сборщиках без такого выхода.
            SiteExclusionAction::Proxy => (SITE_PROXY_RULE_PREFIX, RuleAction::Block),
        };
        rules.push(Rule {
            id: format!("{prefix}{index}"),
            matcher,
            action,
            only_engines: None,
        });
    }
    Ok(rules)
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeSpeedResult {
    pub node_id: String,
    pub latency_ms: Option<u32>,
    pub speed_mbps: Option<f32>,
    pub error: Option<String>,
}

const CURRENT_LTE_KEYWORDS_VERSION: u8 = 1;

#[derive(Default, Deserialize, Serialize)]
struct StoredSmartSettings {
    #[serde(default)]
    manual_mode: bool,
    #[serde(default)]
    lte_keywords_version: u8,
    #[serde(flatten)]
    settings: SmartSettings,
}

/// Обезличенный каталог Android с результатом классификации Smart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedNodeView {
    pub id: String,
    pub source_id: String,
    pub display_name: String,
    pub favorite: bool,
    pub protocol: RedactedProtocolConfig,
    #[serde(default)]
    pub lte_override: Option<LteNodeOverride>,
    #[serde(default)]
    pub is_lte: bool,
    #[serde(default)]
    pub lte_source: LteClassificationSource,
    #[serde(default)]
    pub lte_matched_keyword: Option<String>,
    #[serde(default)]
    pub lte_via_node_name: Option<String>,
}

#[derive(Default)]
struct LteCatalog {
    revision: Option<Revision>,
    filter: LteNodeFilter,
    classifications: BTreeMap<String, LteClassification>,
}

impl LteCatalog {
    // Прямые DNS и TCP не привязаны к Android Network.
    fn allows_direct_probe(&self, node_id: &str) -> bool {
        self.filter.policy == LteNodePolicy::Off
            || self
                .classifications
                .get(node_id)
                .is_some_and(|classification| !classification.is_lte)
    }
}

const NO_ELIGIBLE_NODES: &str = "no_eligible_nodes";
const NODE_SELECTION_REQUIRED: &str = "node_selection_required";

pub struct MobileRuntime {
    store: ProfileStore,
    subscription_db: Option<Connection>,
    subscription_metadata: BTreeMap<String, SourceSubscriptionMetadata>,
    xray_routes: Option<crate::xray_routing::Drafts>,
    doc: ProfileDocument,
    data_dir: Option<PathBuf>,
    rulesets_dir: PathBuf,
    connection: ConnectionState,
    /// Эфемерные учётные данные локального `mixed-in` для текущей сессии VPN (только в памяти).
    session_proxy_auth: Option<(String, String)>,
    /// Базовые заголовки устройства (OS/Model/default HWID) + опциональный ручной HWID.
    default_device: SubscriptionDeviceHeaders,
    custom_hwid: Option<String>,
    /// Единый экземпляр модуля Smart (D-019, T-027); сетевой ввод-вывод выполняется вне FFI-блокировки.
    smart: SmartEngine,
    synced_smart_revision: Option<Revision>,
    lte_catalog: RefCell<LteCatalog>,
    monotonic_origin: Instant,
}

#[derive(Debug, Serialize)]
struct SubscriptionRefreshResult {
    snapshot: ServiceSnapshot,
    #[serde(flatten)]
    change: SubscriptionChange,
    #[serde(flatten)]
    compatibility: ImportCompatibility,
}

#[derive(Debug, Serialize)]
struct SubscriptionChange {
    not_modified: bool,
    added: usize,
    updated: usize,
    removed: usize,
    transport: FetchTransportUsed,
    userinfo: Option<SubscriptionUserinfo>,
}

#[derive(Debug, Default, Serialize)]
struct ImportCompatibility {
    compatible_count: usize,
    incompatible_count: usize,
    incompatibility_reasons: BTreeSet<String>,
}

#[derive(Debug, Serialize)]
struct RefreshAllResult {
    snapshot: ServiceSnapshot,
    refreshed: usize,
    not_modified: usize,
    failed: Vec<String>,
    failure_codes: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
struct RoutePresetsResult {
    active_preset_id: String,
    presets: Vec<BuiltinPresetInfo>,
}

#[derive(Debug, Serialize)]
struct NodesPingResult {
    results: Vec<NodePingResult>,
    throttled: usize,
}

#[derive(Debug, Serialize)]
pub struct CompiledXrayPayload {
    pub config_json: String,
    pub config_sha256: String,
    pub mixed_port: u16,
    pub rulesets_materialized: bool,
    pub active_node_label: String,
    pub active_node_id: Option<String>,
    pub active_node_tag: Option<String>,
    pub active_node_revision: Option<String>,
    pub adblock_enabled: bool,
    pub default_direct: bool,
    pub ipv6: bool,
    pub mtu: u16,
    pub full_profile: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_target: Option<Value>,
}

#[derive(Debug, Clone)]
pub(crate) struct PreparedSubscriptionFetch {
    pub expected_revision: Revision,
    pub source_id: String,
    pub source_name: String,
    pub url: String,
    pub etag: Option<String>,
    updating: bool,
    conditional: bool,
    manual_name: bool,
    pub active_proxy_port: Option<u16>,
    pub proxy_auth: Option<(String, String)>,
    pub device_headers: SubscriptionDeviceHeaders,
}

impl PreparedSubscriptionFetch {
    pub(crate) fn fetch(&self) -> Result<SubscriptionFetchOutcome, ImportFailure> {
        let proxy_auth = self
            .proxy_auth
            .as_ref()
            .map(|(user, pass)| (user.as_str(), pass.as_str()));
        fetch_subscription_auto_with_options(
            &self.url,
            self.etag.as_deref(),
            self.active_proxy_port,
            proxy_auth,
            Some(&self.device_headers),
        )
        .map_err(ImportFailure::from)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct PreparedRefreshAll {
    pub expected_revision: Revision,
    pub sources: Vec<PreparedSubscriptionFetch>,
}

type FetchedSubscription = (PreparedSubscriptionFetch, Result<SubscriptionFetchOutcome, ImportFailure>);

static REFRESH_CANCELLATIONS: LazyLock<Mutex<HashMap<String, Arc<AtomicBool>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub(crate) struct RefreshCancellation {
    registered: Option<(String, Arc<AtomicBool>)>,
}

impl RefreshCancellation {
    pub(crate) fn start(args: &Value) -> Result<Self, String> {
        #[derive(Deserialize)]
        struct Args {
            cancel_token: Option<String>,
        }
        let args: Args = serde_json::from_value(args.clone()).map_err(|e| e.to_string())?;
        let registered = if let Some(token) = args.cancel_token {
            let mut registry = REFRESH_CANCELLATIONS.lock().map_err(|e| e.to_string())?;
            let Entry::Vacant(entry) = registry.entry(token.clone()) else {
                return Err("обновление с этим токеном уже выполняется".into());
            };
            let cancelled = entry.insert(Arc::new(AtomicBool::new(false))).clone();
            Some((token, cancelled))
        } else {
            None
        };
        Ok(Self { registered })
    }

    pub(crate) fn cancel(args: &Value) -> Result<Value, String> {
        let token = args.get("token").and_then(Value::as_str).ok_or("ожидался токен отмены")?;
        let registry = REFRESH_CANCELLATIONS.lock().map_err(|e| e.to_string())?;
        let cancelled = registry.get(token).is_some_and(|flag| {
            flag.store(true, Ordering::Relaxed);
            true
        });
        Ok(json!({ "cancelled": cancelled }))
    }

    pub(crate) fn check(&self) -> Result<(), String> {
        if self.registered.as_ref().is_some_and(|(_, flag)| flag.load(Ordering::Relaxed)) {
            return Err("обновление подписок отменено".into());
        }
        Ok(())
    }
}

impl Drop for RefreshCancellation {
    fn drop(&mut self) {
        if let Some((token, _)) = &self.registered {
            if let Ok(mut registry) = REFRESH_CANCELLATIONS.lock() {
                registry.remove(token);
            }
        }
    }
}

impl PreparedRefreshAll {
    pub(crate) fn fetch(self, cancellation: &RefreshCancellation) -> Result<Vec<FetchedSubscription>, String> {
        self.sources.into_iter().map(|source| {
            cancellation.check()?;
            let outcome = source.fetch();
            Ok((source, outcome))
        }).collect()
    }
}

#[derive(Debug, Serialize)]
pub struct NodesPingColdWarmEntry {
    pub node_id: String,
    pub cold_ms: Option<u32>,
    pub warm_ms: Option<u32>,
    pub error: Option<String>,
}

fn action_to_cat_value(action: &RuleAction) -> Option<String> {
    match action {
        RuleAction::Direct => Some("direct".to_string()),
        RuleAction::Node { node_id } => Some(format!("node:{node_id}")),
        RuleAction::Group { .. } => Some("smart".to_string()),
        RuleAction::Block => None,
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn ok_json<T: Serialize>(data: T) -> String {
    serde_json::to_string(&json!({ "ok": true, "data": data }))
        .unwrap_or_else(|e| err_json(format!("ошибка сериализации ответа: {e}")))
}

fn err_json(message: impl Into<String>) -> String {
    serde_json::to_string(&json!({ "ok": false, "error": message.into() }))
        .unwrap_or_else(|_| r#"{"ok":false,"error":"internal serialization error"}"#.to_string())
}

impl MobileRuntime {
    pub fn open(data_dir: &Path, rulesets_dir: &Path) -> Result<Self, String> {
        let db_path = data_dir.join("umiray.db");
        let store = ProfileStore::open_file(&db_path, StorageCipher::Plaintext)
            .map_err(|e| format!("не удалось открыть локальную БД: {e}"))?;
        Self::from_store(store, Some(data_dir.to_path_buf()), rulesets_dir.to_path_buf())
    }

    pub fn open_in_memory(rulesets_dir: PathBuf) -> Result<Self, String> {
        let store = ProfileStore::open_in_memory(StorageCipher::Plaintext)
            .map_err(|e| format!("не удалось создать тестовую БД: {e}"))?;
        Self::from_store(store, None, rulesets_dir)
    }

    fn load_custom_hwid(data_dir: Option<&Path>) -> Option<String> {
        let path = data_dir?.join("custom_hwid.txt");
        let raw = std::fs::read_to_string(path).ok()?;
        let trimmed = raw.trim();
        is_valid_hwid(trimmed).then(|| trimmed.to_string())
    }

    fn load_smart_settings(data_dir: Option<&Path>) -> StoredSmartSettings {
        let mut stored: StoredSmartSettings = data_dir
            .and_then(|d| std::fs::read(d.join("smart_settings.json")).ok())
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default();
        const LEGACY_LTE_KEYWORDS: [&str; 5] = [
            "lte",
            "белые списки",
            "белый список",
            "white list",
            "whitelist",
        ];
        if stored.lte_keywords_version < CURRENT_LTE_KEYWORDS_VERSION
            && stored.settings.lte_filter.keywords.len() == LEGACY_LTE_KEYWORDS.len()
            && stored
                .settings
                .lte_filter
                .keywords
                .iter()
                .zip(LEGACY_LTE_KEYWORDS)
                .all(|(saved, legacy)| saved == legacy)
        {
            stored.settings.lte_filter.keywords =
                umiray_core::smart::LteNodeFilter::default().keywords;
        }
        stored.lte_keywords_version = CURRENT_LTE_KEYWORDS_VERSION;
        stored
    }

    fn save_smart_settings_file(&self, settings: &SmartSettings, manual_mode: bool) -> Result<(), String> {
        let Some(dir) = &self.data_dir else {
            return Ok(());
        };
        let target = dir.join("smart_settings.json");
        let tmp = dir.join("smart_settings.json.tmp");
        let body = serde_json::to_vec(&StoredSmartSettings {
            settings: settings.clone(),
            manual_mode,
            lte_keywords_version: CURRENT_LTE_KEYWORDS_VERSION,
        }).map_err(|e| format!("ошибка настроек Smart: {e}"))?;
        std::fs::write(&tmp, body)
            .and_then(|_| std::fs::rename(&tmp, &target))
            .map_err(|e| format!("не удалось сохранить smart_settings.json: {e}"))
    }

    fn now_monotonic_ms(&self) -> u64 {
        self.monotonic_origin.elapsed().as_millis() as u64
    }

    fn is_ru_node_name(name: &str) -> bool {
        if name.contains("🇷🇺") {
            return true;
        }
        name.to_lowercase().split(|c: char| !c.is_alphanumeric())
            .any(|word| matches!(word, "ru" | "msk" | "russia" | "рф" | "россия"))
    }

    fn node_param_revision(node: &umiray_core::domain::Node) -> u64 {
        // Хешируем все эффективные поля, включая смену учётных данных.
        // В команду исполнителя попадает только непрозрачная ревизия.
        let encoded = serde_json::to_vec(&(node.effective_protocol(), &node.dialer_node_id))
            .expect("ProtocolConfig contains only JSON-compatible fields");
        let hex = sha256_hex(&encoded);
        u64::from_str_radix(&hex[..16], 16).expect("SHA-256 hex prefix")
    }

    fn lte_catalog(&self) -> std::cell::Ref<'_, LteCatalog> {
        let filter = &self.smart.settings().lte_filter;
        {
            let mut catalog = self.lte_catalog.borrow_mut();
            if catalog.revision != Some(self.doc.revision) || &catalog.filter != filter {
                catalog.classifications = classify_lte_nodes(&self.doc.nodes, &self.doc.sources, filter);
                catalog.revision = Some(self.doc.revision);
                catalog.filter = filter.clone();
            }
        }
        self.lte_catalog.borrow()
    }

    fn smart_manual_mode(&mut self) -> bool {
        self.smart.state_view(self.now_monotonic_ms()).manual_mode
    }

    fn smart_state_view(&mut self, now_ms: u64) -> umiray_core::smart::SmartStateView {
        let mut state = self.smart.state_view(now_ms);
        if !state.manual_mode
            && self.smart.settings().lte_filter.policy != umiray_core::smart::LteNodePolicy::Off
        {
            let outbounds = xray_config::managed_outbounds(&self.doc);
            let mut has_any_compat = false;
            let mut has_any_allowed = false;
            for node in &self.doc.nodes {
                let compat = node.protocol.protocol == "xray-profile"
                    || matches!(outbounds.get(node.id.as_str()), Some(Ok(_)));
                if !compat {
                    continue;
                }
                has_any_compat = true;
                if self.lte_node_allowed(&node.id, state.network_kind, false) {
                    has_any_allowed = true;
                    break;
                }
            }
            state.no_eligible_nodes = has_any_compat && !has_any_allowed;
        }
        state
    }

    fn pick_preferred_target(
        nodes: &[umiray_core::domain::Node],
        sources: &[umiray_core::domain::Source],
        lte_filter: &umiray_core::smart::LteNodeFilter,
        outbounds: &BTreeMap<&str, Result<Value, String>>,
        source_filter: Option<&str>,
    ) -> Option<RuleAction> {
        let lte_map = (lte_filter.policy != umiray_core::smart::LteNodePolicy::Off)
            .then(|| classify_lte_nodes(nodes, sources, lte_filter));
        let is_compat = |node: &umiray_core::domain::Node| {
            node.protocol.protocol == "xray-profile"
                || matches!(outbounds.get(node.id.as_str()), Some(Ok(_)))
        };
        let is_non_lte = |node: &umiray_core::domain::Node| {
            lte_map
                .as_ref()
                .and_then(|map| map.get(&node.id))
                .is_none_or(|c| !c.is_lte)
        };
        let candidates = || {
            nodes
                .iter()
                .filter(|node| source_filter.is_none_or(|sid| node.source_id == sid))
        };
        candidates()
            .find(|node| is_compat(node) && is_non_lte(node))
            .or_else(|| candidates().find(|node| is_compat(node)))
            .or_else(|| {
                if source_filter.is_some() {
                    candidates().next()
                } else {
                    None
                }
            })
            .map(|node| RuleAction::Node {
                node_id: node.id.clone(),
            })
    }

    fn find_bootstrap_candidate<'a>(
        &'a self,
        kind: NetworkKind,
        outbounds: &BTreeMap<&str, Result<Value, String>>,
    ) -> Option<(&'a umiray_core::domain::Node, bool)> {
        if let Some(node) = self.doc.nodes.iter().find(|node| {
            matches!(outbounds.get(node.id.as_str()), Some(Ok(_)))
                && self.lte_node_allowed(&node.id, kind, false)
        }) {
            return Some((node, false));
        }
        self.doc
            .nodes
            .iter()
            .find(|node| {
                node.protocol.protocol == "xray-profile"
                    && self.lte_node_allowed(&node.id, kind, false)
            })
            .map(|node| (node, true))
    }

    fn lte_node_allowed(&self, node_id: &str, network: NetworkKind, manual_mode: bool) -> bool {
        let catalog = self.lte_catalog();
        catalog.classifications.get(node_id).is_some_and(|classification| {
            smart_node_allowed(
                &NodeDescriptor {
                    id: node_id.to_owned(),
                    revision: 0,
                    is_ru: false,
                    compatible: true,
                    is_lte: classification.is_lte,
                },
                if manual_mode { Default::default() } else { catalog.filter.policy },
                network,
            )
        })
    }

    fn build_smart_node_descriptors(&self) -> Vec<NodeDescriptor> {
        let outbounds = xray_config::managed_outbounds(&self.doc);
        let lte = self.lte_catalog();
        self.doc
            .nodes
            .iter()
            .map(|n| {
                NodeDescriptor {
                    is_lte: lte.classifications.get(&n.id).is_some_and(|entry| entry.is_lte),
                    id: n.id.clone(),
                    revision: Self::node_param_revision(n),
                    is_ru: Self::is_ru_node_name(n.effective_display_name()),
                    compatible: matches!(outbounds.get(n.id.as_str()), Some(Ok(_))),
                }
            })
            .collect()
    }

    fn active_node_id(&self) -> Option<String> {
        self.doc
            .active_connection()
            .and_then(|c| match &c.active_target {
                Some(RuleAction::Node { node_id }) => Some(node_id.clone()),
                _ => None,
            })
    }

    fn sync_smart_nodes(&mut self, now_ms: u64) -> Vec<SmartCommand> {
        if self.synced_smart_revision == Some(self.doc.revision) {
            return Vec::new();
        }
        self.synced_smart_revision = Some(self.doc.revision);
        let nodes = self.build_smart_node_descriptors();
        let active_node_id = self.active_node_id();
        let profile_revision = self.doc.revision.0;
        self.smart.handle_event(
            SmartEvent::SyncNodes {
                nodes,
                active_node_id,
                profile_revision,
            },
            now_ms,
        )
    }

    fn save_target(&mut self, rev: Revision, target: Option<RuleAction>) -> Result<(), String> {
        let mut next = self.doc.clone();
        next.active_connection_mut().ok_or("нет активного профиля")?.active_target = target;
        next.revision = self.store.save_profile(rev, next.clone(), "android", "select_target")
            .map_err(|e| e.to_string())?;
        self.doc = next;
        Ok(())
    }

    fn effective_device_headers(&self) -> SubscriptionDeviceHeaders {
        let mut h = self.default_device.clone();
        if let Some(custom) = self.custom_hwid.as_deref().filter(|s| is_valid_hwid(s)) {
            h.hwid = custom.to_string();
        }
        h
    }

    fn from_store(
        store: ProfileStore,
        data_dir: Option<PathBuf>,
        rulesets_dir: PathBuf,
    ) -> Result<Self, String> {
        let mut doc = store
            .load_profile()
            .map_err(|e| format!("не удалось загрузить профиль: {e}"))?;
        let changed = Self::normalize_for_android(&mut doc);
        let custom_hwid = Self::load_custom_hwid(data_dir.as_deref());
        let smart_settings = Self::load_smart_settings(data_dir.as_deref());
        let subscription_db = data_dir.as_ref()
            .map(|dir| Self::open_subscription_db(&dir.join("umiray.db"), &doc))
            .transpose()?;
        let subscription_metadata = Self::load_subscription_metadata(subscription_db.as_ref(), &doc)?;
        let mut runtime = Self {
            store,
            subscription_db,
            subscription_metadata,
            xray_routes: None,
            doc,
            data_dir,
            rulesets_dir,
            connection: ConnectionState::Disconnected,
            session_proxy_auth: None,
            default_device: default_device_headers(),
            custom_hwid,
            smart: SmartEngine::new(smart_settings.settings.normalized()),
            synced_smart_revision: None,
            lte_catalog: RefCell::default(),
            monotonic_origin: Instant::now(),
        };
        if changed {
            let expected = runtime.doc.revision;
            runtime
                .persist(expected, "android_normalize")
                .map_err(|e| format!("не удалось нормализовать профиль для Android: {e}"))?;
        }
        let now_ms = runtime.now_monotonic_ms();
        runtime.sync_smart_nodes(now_ms);
        runtime.smart.handle_event(SmartEvent::ManualModeChanged {
            manual_mode: smart_settings.manual_mode,
        }, now_ms);
        Ok(runtime)
    }

    fn open_subscription_db(path: &Path, doc: &ProfileDocument) -> Result<Connection, String> {
        let mut db = Connection::open(path).map_err(|_| SAVE_FAILED)?;
        db.busy_timeout(Duration::from_secs(3))
            .map_err(|_| SAVE_FAILED)?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| SAVE_FAILED)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS android_subscription_metadata (
                source_id TEXT PRIMARY KEY, url_hash TEXT NOT NULL, metadata TEXT NOT NULL,
                manual_name INTEGER NOT NULL DEFAULT 0 CHECK (manual_name IN (0, 1))
            );
            CREATE TABLE IF NOT EXISTS android_subscription_pending (
                revision INTEGER PRIMARY KEY, source_id TEXT NOT NULL,
                url_hash TEXT NOT NULL, metadata TEXT NOT NULL,
                manual_name INTEGER NOT NULL DEFAULT 0 CHECK (manual_name IN (0, 1))
            );",
        ).map_err(|_| SAVE_FAILED)?;
        for table in ["android_subscription_metadata", "android_subscription_pending"] {
            let has_manual_name: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name = 'manual_name')",
                [table], |row| row.get(0),
            ).map_err(|_| SAVE_FAILED)?;
            if has_manual_name {
                continue;
            }
            tx.execute_batch(&format!(
                "ALTER TABLE {table} ADD COLUMN manual_name INTEGER NOT NULL DEFAULT 0
                 CHECK (manual_name IN (0, 1));"
            )).map_err(|_| SAVE_FAILED)?;
            if table == "android_subscription_metadata" {
                // Старый формат не различал имена. Сохраняем имена, которые
                // отличаются от домена и последнего заголовка провайдера.
                for source in &doc.sources {
                    if let Some(url) = source.url.as_deref() {
                        tx.execute(
                            "UPDATE android_subscription_metadata SET manual_name = 1
                             WHERE source_id = ?1 AND url_hash = ?2 AND ?3 != ?4
                               AND ?3 != COALESCE(json_extract(metadata, '$.profile_title'), '')",
                            params![
                                source.id, sha256_hex(url.as_bytes()), source.name,
                                automatic_subscription_name(&source.id, url, None)
                            ],
                        ).map_err(|_| SAVE_FAILED)?;
                    }
                }
            }
        }
        // Публикуем метаданные в той же транзакции, что и узлы. ProfileStore
        // записывает change_history последним и пересоздаёт строки sources целиком.
        tx.execute_batch(&format!(
            r#"
            DROP TRIGGER IF EXISTS android_subscription_commit;
            CREATE TRIGGER android_subscription_commit AFTER INSERT ON change_history
            BEGIN
                INSERT OR REPLACE INTO android_subscription_metadata
                    (source_id, url_hash, metadata, manual_name)
                SELECT source_id, url_hash, metadata, manual_name FROM android_subscription_pending
                WHERE revision = NEW.revision AND NEW.actor = 'android'
                    AND NEW.summary = '{SUBSCRIPTION_DOWNLOAD}';
                DELETE FROM android_subscription_pending WHERE revision <= NEW.revision;
                DELETE FROM android_subscription_metadata
                WHERE source_id NOT IN (SELECT id FROM sources)
                    OR NEW.summary = 'restore_encrypted_backup';
            END;
            DELETE FROM android_subscription_pending;
        "#
        ))
        .map_err(|_| SAVE_FAILED)?;
        tx.commit().map_err(|_| SAVE_FAILED)?;
        Ok(db)
    }

    fn load_subscription_metadata(
        db: Option<&Connection>,
        doc: &ProfileDocument,
    ) -> Result<BTreeMap<String, SourceSubscriptionMetadata>, String> {
        let mut metadata = BTreeMap::new();
        if let Some(db) = db {
            let mut statement = db
                .prepare("SELECT source_id, url_hash, metadata, manual_name FROM android_subscription_metadata")
                .map_err(|_| SAVE_FAILED)?;
            let rows = statement
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, bool>(3)?,
                    ))
                })
                .map_err(|_| SAVE_FAILED)?;
            let urls: BTreeMap<_, _> = doc
                .sources
                .iter()
                .filter_map(|s| Some((s.id.as_str(), s.url.as_deref()?)))
                .collect();
            for row in rows {
                let (id, hash, encoded, manual_name) = row.map_err(|_| SAVE_FAILED)?;
                if urls
                    .get(id.as_str())
                    .is_some_and(|url| sha256_hex(url.as_bytes()) == hash)
                {
                    let mut info: SourceSubscriptionMetadata =
                        serde_json::from_str(&encoded).map_err(|_| SAVE_FAILED)?;
                    info.manual_name = manual_name;
                    metadata.insert(id, info);
                }
            }
        }
        Ok(metadata)
    }

    fn save_subscription_check(
        &mut self,
        source_id: &str,
        metadata: SourceSubscriptionMetadata,
    ) -> Result<(), String> {
        let url = self
            .doc
            .sources
            .iter()
            .find(|s| s.id == source_id)
            .and_then(|s| s.url.as_deref())
            .ok_or(SAVE_FAILED)?;
        if let Some(db) = &self.subscription_db {
            let encoded = serde_json::to_string(&metadata).map_err(|_| SAVE_FAILED)?;
            db.execute(
                "INSERT OR REPLACE INTO android_subscription_metadata
                    (source_id, url_hash, metadata, manual_name) VALUES (?1, ?2, ?3, ?4)",
                params![source_id, sha256_hex(url.as_bytes()), encoded, metadata.manual_name],
            )
            .map_err(|_| SAVE_FAILED)?;
        }
        self.subscription_metadata
            .insert(source_id.to_owned(), metadata);
        Ok(())
    }

    /// Гарантирует мобильные инварианты D-022: единственное ядро Xray, режим `TUN`, без MCP/KillSwitch ПК.
    fn normalize_for_android(doc: &mut ProfileDocument) -> bool {
        let mut changed = false;
        let is_fresh_empty = doc.revision == Revision(1) && doc.nodes.is_empty();
        if doc.mcp_enabled {
            doc.mcp_enabled = false;
            changed = true;
        }
        if doc.protection.kill_switch_enabled {
            doc.protection.kill_switch_enabled = false;
            changed = true;
        }
        let active_id = doc.active_connection_id.clone();
        if let Some(conn) = doc
            .connection_profiles
            .iter_mut()
            .find(|c| c.id == active_id)
        {
            if conn.engine != EngineKind::Xray {
                conn.engine = EngineKind::Xray;
                changed = true;
            }
            if conn.vpn_settings.intercept_mode != InterceptMode::Tun {
                conn.vpn_settings.intercept_mode = InterceptMode::Tun;
                changed = true;
            }
            if conn.vpn_settings.mixed_port == 0 {
                conn.vpn_settings.mixed_port = DEFAULT_ANDROID_MIXED_PORT;
                changed = true;
            }
            // На новом профиле Android по умолчанию используем RealIp, чтобы согласованно работали
            // geoip:ru и прямые/прокси DNS; Fake-IP включается явно пользователем в настройках.
            if is_fresh_empty && conn.advanced.dns_mode == DnsMode::FakeIp {
                conn.advanced.dns_mode = DnsMode::RealIp;
                changed = true;
            }
        }
        for profile in &mut doc.route_profiles {
            let has_direct_cidr = |cidr: &str| profile.rules.iter().rposition(|rule| {
                !rule.id.starts_with(SITE_RULE_PREFIX)
                    && rule.action == RuleAction::Direct
                    && rule.only_engines.as_ref().is_none_or(|engines| engines.contains(&EngineKind::Xray))
                    && matches!(&rule.matcher, RuleMatcher::Cidr { value, .. } if value == cidr)
            });
            let insertion = if profile.id == "route-default" && profile.rules.is_empty() {
                Some(0)
            } else {
                has_direct_cidr("10.0.0.0/8").zip(has_direct_cidr("192.168.0.0/16"))
                    .map(|(first, second)| first.max(second) + 1)
            };
            if let Some(index) = insertion {
                let prefix = if profile.id.starts_with("mobile-routing") { "mob" } else { &profile.id };
                let missing: Vec<_> = lan_direct_rules(prefix)
                    .filter(|rule| match &rule.matcher {
                        RuleMatcher::Cidr { value, .. } => has_direct_cidr(value.as_str()).is_none(),
                        _ => false,
                    })
                    .collect();
                if !missing.is_empty() {
                    profile.rules.splice(index..index, missing);
                    changed = true;
                }
            }
        }
        changed
    }

    fn active_proxy_port(&self) -> Option<u16> {
        match &self.connection {
            ConnectionState::Connected { mixed_port, .. } if *mixed_port > 0 => Some(*mixed_port),
            _ => None,
        }
    }

    fn active_proxy_auth(&self) -> Option<(String, String)> {
        self.session_proxy_auth.clone()
    }

    fn check_revision(&self, expected: u64) -> Result<Revision, String> {
        let rev = Revision(expected);
        if self.doc.revision != rev {
            return Err(format!(
                "конфликт ревизий: ожидалась {}, актуальная {}",
                expected, self.doc.revision.0
            ));
        }
        Ok(rev)
    }

    fn persist(&mut self, expected: Revision, summary: &str) -> Result<(), String> {
        let next = self
            .store
            .save_profile(expected, self.doc.clone(), "android", summary)
            .map_err(|e| e.to_string())?;
        self.doc.revision = next;
        Ok(())
    }

    pub fn snapshot(&self) -> ServiceSnapshot {
        ServiceSnapshot::from_profile_with_connection(&self.doc, self.connection.clone())
    }

    pub fn list_nodes(&self) -> Vec<RedactedNodeView> {
        let lte = self.lte_catalog();
        self.doc
            .nodes
            .iter()
            .map(|n| {
                let effective = n.effective_protocol();
                let lte = lte.classifications.get(&n.id).cloned().unwrap_or_default();
                RedactedNodeView {
                    id: n.id.clone(),
                    source_id: n.source_id.clone(),
                    display_name: n.display_name.clone(),
                    favorite: n.favorite,
                    protocol: RedactedProtocolConfig::from(&effective),
                    lte_override: n.override_cfg.as_ref().and_then(|cfg| cfg.lte_classification),
                    is_lte: lte.is_lte,
                    lte_source: lte.source,
                    lte_matched_keyword: lte.matched_keyword,
                    lte_via_node_name: lte.via_node_name,
                }
            })
            .collect()
    }

    pub fn list_sources(&self) -> Vec<RedactedSourceView> {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for n in &self.doc.nodes {
            *counts.entry(n.source_id.as_str()).or_insert(0) += 1;
        }
        self.doc
            .sources
            .iter()
            .map(|s| RedactedSourceView {
                id: s.id.clone(),
                name: s.name.clone(),
                kind: s.kind.clone(),
                has_url: s.url.as_deref().is_some_and(|u| !u.trim().is_empty()),
                nodes_count: *counts.get(s.id.as_str()).unwrap_or(&0),
                updated_at: s.updated_at,
                etag: s.etag.clone(),
                enabled: s.enabled,
                subscription: self.subscription_metadata.get(&s.id).cloned().unwrap_or_default(),
            })
            .collect()
    }

    fn partition_clipboard_nodes(&self, raw: &str) -> Option<(Vec<ParsedNode>, usize)> {
        if raw.len() > MAX_CLIPBOARD_BYTES {
            return None;
        }
        let mut nodes = profiles::parse(raw).ok()?;
        if nodes.is_empty() {
            return None;
        }

        let known: BTreeSet<_> = self
            .doc
            .nodes
            .iter()
            .map(|node| {
                profiles::migrated_fingerprint(node)
                    .or_else(|| node.external_key.clone())
                    .unwrap_or_else(|| compute_node_fingerprint(&node.protocol))
            })
            .collect();
        let mut seen = BTreeSet::new();
        let mut existing = 0;
        nodes.retain(|node| {
            if !seen.insert(node.fingerprint.clone()) {
                return false;
            }
            if known.contains(&node.fingerprint) {
                existing += 1;
                return false;
            }
            true
        });
        Some((nodes, existing))
    }

    fn has_subscription_url(&self, url: &Url) -> bool {
        self.doc.sources.iter().any(|source| {
            source
                .url
                .as_deref()
                .and_then(normalized_subscription_url)
                .as_ref()
                == Some(url)
        })
    }

    fn import_compatibility(&self, source_id: &str) -> ImportCompatibility {
        let outbounds = xray_config::managed_outbounds(&self.doc);
        let mut counts = ImportCompatibility::default();
        for node in self.doc.nodes.iter().filter(|n| n.source_id == source_id) {
            if node.protocol.protocol == "xray-profile"
                || matches!(outbounds.get(node.id.as_str()), Some(Ok(_)))
            {
                counts.compatible_count += 1;
            } else {
                counts.incompatible_count += 1;
                if let Some(Err(reason)) = outbounds.get(node.id.as_str()) {
                    if counts.incompatibility_reasons.len() < 3 {
                        counts.incompatibility_reasons.insert(reason.clone());
                    }
                }
            }
        }
        counts
    }

    fn preview_clipboard_import(&self, raw: &str) -> Value {
        let (kind, added, existing) = if raw.len() > MAX_CLIPBOARD_BYTES {
            ("invalid", 0, 0)
        } else if let Some(url) = normalized_subscription_url(raw) {
            let existing = usize::from(self.has_subscription_url(&url));
            ("url", 1 - existing, existing)
        } else if let Some((nodes, existing)) = self.partition_clipboard_nodes(raw) {
            ("nodes", nodes.len(), existing)
        } else {
            ("invalid", 0, 0)
        };
        json!({ "kind": kind, "added": added, "existing": existing })
    }

    fn import_clipboard_nodes(
        &mut self,
        expected: Revision,
        source_id: String,
        source_name: String,
        raw: &str,
    ) -> Result<Value, String> {
        if raw.len() > MAX_CLIPBOARD_BYTES {
            return Err(TOO_LARGE.into());
        }
        let (nodes, existing) = self.partition_clipboard_nodes(raw).ok_or(UNSUPPORTED)?;
        let added = nodes.len();
        let mut compatibility = ImportCompatibility::default();
        if added > 0 {
            if self.doc.sources.iter().any(|source| source.id == source_id) {
                return Err(DUPLICATE.into());
            }
            self.save_parsed_subscription(
                expected,
                &source_id,
                source_name,
                None,
                &nodes,
                None,
                None,
            )?;
            compatibility = self.import_compatibility(&source_id);
        }
        let mut result = serde_json::to_value(compatibility).map_err(|_| SAVE_FAILED)?;
        result["snapshot"] = json!(self.snapshot());
        result["added"] = json!(added);
        result["existing"] = json!(existing);
        Ok(result)
    }

    fn apply_parsed_subscription(
        &mut self,
        expected: Revision,
        source_id: &str,
        source_name: String,
        source_url: Option<String>,
        raw_payload: &str,
        etag: Option<String>,
        metadata: Option<SourceSubscriptionMetadata>,
    ) -> Result<(usize, usize, usize), String> {
        if raw_payload.len() > MAX_SUBSCRIPTION_BYTES {
            return Err(TOO_LARGE.into());
        }
        let parsed = profiles::parse(raw_payload).map_err(|reason| {
            // Обычный парсер может вернуть текст уведомления провайдера.
            if reason.starts_with("Ошибка разбора подписки: ") {
                UNSUPPORTED.to_owned()
            } else {
                format!("{UNSUPPORTED}: {reason}")
            }
        })?;
        if parsed.is_empty() {
            return Err(UNSUPPORTED.into());
        }
        self.save_parsed_subscription(
            expected,
            source_id,
            source_name,
            source_url,
            &parsed,
            etag,
            metadata,
        )
    }

    fn save_parsed_subscription(
        &mut self,
        expected: Revision,
        source_id: &str,
        source_name: String,
        source_url: Option<String>,
        nodes: &[ParsedNode],
        etag: Option<String>,
        metadata: Option<SourceSubscriptionMetadata>,
    ) -> Result<(usize, usize, usize), String> {
        let mut next_doc = self.doc.clone();
        let kind = if source_url.as_deref().is_some_and(|u| !u.trim().is_empty()) {
            SourceKind::SubscriptionUrl
        } else {
            SourceKind::LocalManual
        };
        let mut is_url_subscription = kind == SourceKind::SubscriptionUrl;

        if let Some(src) = next_doc.sources.iter_mut().find(|s| s.id == source_id) {
            is_url_subscription |= src.kind == SourceKind::SubscriptionUrl;
            if !source_name.trim().is_empty() {
                src.name = source_name;
            }
            if source_url.is_some() {
                src.url = source_url;
                src.kind = kind;
                src.etag = etag;
            }
            src.updated_at = Some(now_unix());
        } else {
            next_doc.sources.push(Source {
                id: source_id.to_owned(),
                name: if source_name.trim().is_empty() {
                    source_id.to_owned()
                } else {
                    source_name
                },
                kind,
                url: source_url,
                enabled: true,
                etag,
                updated_at: Some(now_unix()),
            });
        }

        let active_node_id = next_doc
            .active_connection()
            .and_then(|c| match &c.active_target {
                Some(RuleAction::Node { node_id }) => Some(node_id.clone()),
                _ => None,
            });
        let mut existing_source_nodes: Vec<_> = next_doc
            .nodes
            .iter()
            .filter(|n| n.source_id == source_id)
            .cloned()
            .collect();
        profiles::align_legacy_keys(&mut existing_source_nodes, nodes)
            .map_err(|reason| format!("Не удалось обновить профили Xray. {reason}"))?;
        let mut plan = reconcile_android_source_nodes(
            source_id,
            &existing_source_nodes,
            nodes,
            active_node_id.as_deref(),
        );
        if plan.active_node_missing && is_url_subscription {
            return Err(ACTIVE_NODE_REMOVED.into());
        }
        if plan
            .conflicts
            .iter()
            .any(|c| c.code == "ambiguous_legacy_xhttp")
        {
            return Err("Неоднозначное обновление XHTTP. Сохранён прежний профиль".into());
        }
        profiles::preserve_flags(&existing_source_nodes, &mut plan.resulting_nodes)
            .map_err(|_| SAVE_FAILED)?;
        let removed_count = plan.removed_ids.len();
        next_doc.nodes.retain(|n| n.source_id != source_id);
        next_doc.nodes.extend(plan.resulting_nodes);

        if plan.active_node_missing
            || next_doc.active_connection().is_some_and(|conn| conn.active_target.is_none())
        {
            let outbounds = xray_config::managed_outbounds(&next_doc);
            let target = Self::pick_preferred_target(
                &next_doc.nodes,
                &next_doc.sources,
                &self.smart.settings().lte_filter,
                &outbounds,
                plan.active_node_missing.then_some(source_id),
            );
            if let Some(conn) = next_doc.connection_profiles.iter_mut()
                .find(|conn| conn.id == next_doc.active_connection_id)
            {
                conn.active_target = target;
            }
        }

        self.save_subscription_document(expected, source_id, next_doc, metadata)?;
        Ok((plan.added_count, plan.updated_count, removed_count))
    }

    fn save_subscription_document(
        &mut self,
        expected: Revision,
        source_id: &str,
        mut next_doc: ProfileDocument,
        metadata: Option<SourceSubscriptionMetadata>,
    ) -> Result<(), String> {
        let summary = if let Some(info) = &metadata {
            if let Some(db) = &self.subscription_db {
                let url = next_doc
                    .sources
                    .iter()
                    .find(|s| s.id == source_id)
                    .and_then(|s| s.url.as_deref())
                    .ok_or(SAVE_FAILED)?;
                let encoded = serde_json::to_string(info).map_err(|_| SAVE_FAILED)?;
                db.execute(
                    "INSERT OR REPLACE INTO android_subscription_pending
                        (revision, source_id, url_hash, metadata, manual_name) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        expected.next().0 as i64,
                        source_id,
                        sha256_hex(url.as_bytes()),
                        encoded,
                        info.manual_name
                    ],
                )
                .map_err(|_| SAVE_FAILED)?;
            }
            SUBSCRIPTION_DOWNLOAD
        } else {
            "import_subscription"
        };
        let next_revision = self
            .store
            .save_profile(expected, next_doc.clone(), "android", summary)
            .map_err(|_| SAVE_FAILED)?;
        next_doc.revision = next_revision;
        self.doc = next_doc;
        if let Some(info) = metadata {
            self.subscription_metadata
                .insert(source_id.to_owned(), info);
        }
        Ok(())
    }

    pub fn compile_xray_config(&self) -> Result<CompiledXrayPayload, String> {
        self.compile_config_for_network(None).map(|(config, _)| config)
    }

    fn compile_config_for_network(
        &self,
        network: Option<(NetworkKind, bool)>,
    ) -> Result<(CompiledXrayPayload, bool), String> {
        let mut forced_managed_active: Option<&umiray_core::domain::Node> = None;
        if let Some(active_id) = self.active_node_id() {
            let active_node = self.doc.nodes.iter().find(|n| n.id == active_id);
            let active_is_full_profile = active_node
                .is_some_and(|n| n.protocol.protocol == "xray-profile");
            let excluded_by_lte = active_node.is_some()
                && network.is_some_and(|(kind, manual_mode)| {
                    !manual_mode && !self.lte_node_allowed(&active_id, kind, false)
                });
            if active_is_full_profile && !excluded_by_lte {
                if let Some(payload) = self.compile_full_profile()? {
                    return Ok((payload, false));
                }
            } else if excluded_by_lte {
                if let Some((kind, _)) = network {
                    let outbounds = xray_config::managed_outbounds(&self.doc);
                    // Preserve incompatibility error for incompatible managed active nodes.
                    if !active_is_full_profile {
                        if let Some(Err(reason)) = outbounds.get(active_id.as_str()) {
                            return Err(reason.clone());
                        }
                    }
                    let Some((candidate, is_full_profile)) =
                        self.find_bootstrap_candidate(kind, &outbounds)
                    else {
                        return Err(NO_ELIGIBLE_NODES.to_owned());
                    };
                    if !self.smart.settings().auto_switch_enabled {
                        return Err(NODE_SELECTION_REQUIRED.to_owned());
                    }
                    if is_full_profile {
                        if let Some(payload) = profiles::compile_node(self, &candidate.id)? {
                            return Ok((payload, true));
                        }
                    } else {
                        forced_managed_active = Some(candidate);
                    }
                }
            }
        }
        let conn = self.doc.active_connection().ok_or("Нет активного профиля подключения")?;
        let default_direct = self.get_mobile_routing().default_direct;
        let managed = match xray_config::compile_managed(
            &self.doc,
            &self.rulesets_dir,
            default_direct,
            forced_managed_active,
            |active, outbounds| {
                let Some((kind, manual_mode)) = network else { return Ok(None) };
                if manual_mode || self.lte_node_allowed(&active.id, kind, false) {
                    return Ok(None);
                }
                let candidate = self.doc.nodes.iter().find(|node| {
                    matches!(outbounds.get(node.id.as_str()), Some(Ok(_)))
                        && self.lte_node_allowed(&node.id, kind, false)
                }).ok_or(NO_ELIGIBLE_NODES)?;
                if !self.smart.settings().auto_switch_enabled {
                    return Err(NODE_SELECTION_REQUIRED.to_owned());
                }
                Ok(Some(candidate))
            },
        ) {
            Ok(managed) => managed,
            Err(error) if error == NO_ELIGIBLE_NODES => {
                if let Some((kind, false)) = network {
                    let outbounds = xray_config::managed_outbounds(&self.doc);
                    if let Some((candidate, true)) = self.find_bootstrap_candidate(kind, &outbounds) {
                        if !self.smart.settings().auto_switch_enabled {
                            return Err(NODE_SELECTION_REQUIRED.to_owned());
                        }
                        if let Some(payload) = profiles::compile_node(self, &candidate.id)? {
                            return Ok((payload, true));
                        }
                    }
                }
                return Err(error);
            }
            Err(error) => {
                if conn.active_target.is_none() && !self.doc.nodes.is_empty() {
                    let outbounds = xray_config::managed_outbounds(&self.doc);
                    if outbounds.values().all(Result::is_err) {
                        if let Some(Err(reason)) = outbounds.get(self.doc.nodes[0].id.as_str()) {
                            return Err(reason.clone());
                        }
                    }
                }
                return Err(error);
            }
        };
        let config_json = managed.config.to_string();
        let config_sha256 = sha256_hex(config_json.as_bytes());
        let active_node_tag = Some(format!("node_{}", managed.active.id));

        Ok((CompiledXrayPayload {
            config_json,
            config_sha256,
            mixed_port: conn.vpn_settings.mixed_port,
            ipv6: conn.vpn_settings.ipv6,
            mtu: conn.vpn_settings.tun_mtu.unwrap_or(1500),
            rulesets_materialized: xray_config::rulesets_materialized(&self.rulesets_dir),
            active_node_label: managed.active.effective_display_name().to_owned(),
            active_node_id: Some(managed.active.id.clone()),
            active_node_tag,
            active_node_revision: Some(Self::node_param_revision(managed.active).to_string()),
            adblock_enabled: conn.vpn_settings.adblock_enabled,
            default_direct,
            full_profile: false,
            profile_target: None,
        }, managed.temporary_target))
    }

    pub(crate) fn compile_full_profile(&self) -> Result<Option<CompiledXrayPayload>, String> {
        profiles::compile(self)
    }

    /// Конкретные локальные правила без маршрута по умолчанию.
    pub(crate) fn compile_local_xray_rules(
        &self,
        resolve_target: impl FnMut(&Rule) -> Result<Value, String>,
    ) -> Result<Vec<Value>, String> {
        xray_config::local_rules(&self.doc, &self.rulesets_dir, resolve_target)
    }

    /// Возвращает домен (не IP) ТОЛЬКО активного выбранного узла для внутренней проверки bootstrap DNS.
    /// Не публикуется в `list_nodes` / MCP / WebView.
    fn internal_bootstrap_domain(&self) -> Option<String> {
        let active_id = self
            .doc
            .active_connection()
            .and_then(|c| match &c.active_target {
                Some(RuleAction::Node { node_id }) => Some(node_id.as_str()),
                _ => None,
            });
        let node = active_id
            .and_then(|id| self.doc.nodes.iter().find(|n| n.id == id))
            .or_else(|| self.doc.nodes.first())?;
        let server = node.effective_protocol().server.trim().to_ascii_lowercase();
        if server.is_empty() || server.parse::<std::net::IpAddr>().is_ok() || !server.contains('.') {
            return None;
        }
        Some(server)
    }

    pub(crate) fn prepare_ping_targets(
        &self,
        node_ids: &[String],
    ) -> (Vec<(String, String, u16)>, usize) {
        let catalog = self.lte_catalog();
        let targets: Vec<(String, String, u16)> = self
            .doc
            .nodes
            .iter()
            .filter(|n| node_ids.is_empty() || node_ids.iter().any(|id| id == &n.id))
            .filter(|n| catalog.allows_direct_probe(&n.id))
            .map(|n| {
                let eff = n.effective_protocol();
                (n.id.clone(), eff.server, eff.port)
            })
            .collect();
        let throttled = targets.len().saturating_sub(MAX_PING_BATCH);
        let batch: Vec<_> = targets.into_iter().take(MAX_PING_BATCH).collect();
        (batch, throttled)
    }

    pub(crate) fn run_ping_targets_io(
        batch: Vec<(String, String, u16)>,
        throttled: usize,
    ) -> Value {
        let results: Vec<NodePingResult> = std::thread::scope(|s| {
            let handles: Vec<_> = batch
                .into_iter()
                .map(|(node_id, server, port)| {
                    s.spawn(move || {
                        let addr_str = format!("{server}:{port}");
                        let started = Instant::now();
                        let resolved: Result<Vec<SocketAddr>, _> =
                            addr_str.to_socket_addrs().map(|it| it.collect());
                        match resolved {
                            Ok(addrs) if !addrs.is_empty() => {
                                match TcpStream::connect_timeout(&addrs[0], PING_TIMEOUT) {
                                    Ok(_) => NodePingResult {
                                        node_id,
                                        latency_ms: Some(
                                            started.elapsed().as_millis().clamp(1, u32::MAX as u128)
                                                as u32,
                                        ),
                                        error: None,
                                    },
                                    Err(e) => NodePingResult {
                                        node_id,
                                        latency_ms: None,
                                        error: Some(e.kind().to_string()),
                                    },
                                }
                            }
                            Ok(_) => NodePingResult {
                                node_id,
                                latency_ms: None,
                                error: Some("dns_empty".to_string()),
                            },
                            Err(e) => NodePingResult {
                                node_id,
                                latency_ms: None,
                                error: Some(e.kind().to_string()),
                            },
                        }
                    })
                })
                .collect();
            handles
                .into_iter()
                .filter_map(|h| h.join().ok())
                .collect()
        });
        serde_json::to_value(NodesPingResult { results, throttled }).unwrap_or(Value::Null)
    }

    /// Cold+warm TCP пинг внутри доверенного Rust-слоя (без выдачи `server` в Kotlin/WebView).
    pub(crate) fn run_ping_cold_warm_io(batch: Vec<(String, String, u16)>) -> Value {
        let results: Vec<NodesPingColdWarmEntry> = std::thread::scope(|s| {
            let handles: Vec<_> = batch
                .into_iter()
                .map(|(node_id, server, port)| {
                    s.spawn(move || {
                        let addr_str = format!("{server}:{port}");
                        let Ok(mut addrs) = addr_str.to_socket_addrs() else {
                            return NodesPingColdWarmEntry {
                                node_id,
                                cold_ms: None,
                                warm_ms: None,
                                error: Some("dns_failed".to_string()),
                            };
                        };
                        let Some(addr) = addrs.next() else {
                            return NodesPingColdWarmEntry {
                                node_id,
                                cold_ms: None,
                                warm_ms: None,
                                error: Some("dns_empty".to_string()),
                            };
                        };
                        let t1 = Instant::now();
                        match TcpStream::connect_timeout(&addr, PING_TIMEOUT) {
                            Ok(_) => {
                                let cold = t1.elapsed().as_millis().clamp(1, u32::MAX as u128) as u32;
                                let t2 = Instant::now();
                                let warm = match TcpStream::connect_timeout(&addr, PING_TIMEOUT) {
                                    Ok(_) => t2.elapsed().as_millis().clamp(1, u32::MAX as u128) as u32,
                                    Err(_) => cold,
                                };
                                NodesPingColdWarmEntry {
                                    node_id,
                                    cold_ms: Some(cold),
                                    warm_ms: Some(warm),
                                    error: None,
                                }
                            }
                            Err(e) => NodesPingColdWarmEntry {
                                node_id,
                                cold_ms: None,
                                warm_ms: None,
                                error: Some(e.kind().to_string()),
                            },
                        }
                    })
                })
                .collect();
            handles.into_iter().filter_map(|h| h.join().ok()).collect()
        });
        serde_json::to_value(results).unwrap_or(Value::Null)
    }

    pub(crate) fn prepare_speed_targets(&self, node_ids: &[String]) -> Vec<(String, String, u16)> {
        let catalog = self.lte_catalog();
        self.doc
            .nodes
            .iter()
            .filter(|n| node_ids.iter().any(|id| id == &n.id))
            .filter(|n| catalog.allows_direct_probe(&n.id))
            .take(8)
            .map(|n| {
                let eff = n.effective_protocol();
                (n.id.clone(), eff.server, eff.port)
            })
            .collect()
    }

    pub(crate) fn run_speed_targets_io(targets: Vec<(String, String, u16)>) -> Value {
        let results: Vec<NodeSpeedResult> = std::thread::scope(|s| {
            let handles: Vec<_> = targets
                .into_iter()
                .map(|(node_id, server, port)| {
                    s.spawn(move || {
                        let addr_str = format!("{server}:{port}");
                        let Ok(mut addrs) = addr_str.to_socket_addrs() else {
                            return NodeSpeedResult {
                                node_id,
                                latency_ms: None,
                                speed_mbps: None,
                                error: Some("dns_failed".to_string()),
                            };
                        };
                        let Some(addr) = addrs.next() else {
                            return NodeSpeedResult {
                                node_id,
                                latency_ms: None,
                                speed_mbps: None,
                                error: Some("dns_empty".to_string()),
                            };
                        };
                        let mut samples = Vec::with_capacity(2);
                        for _ in 0..2 {
                            let t0 = Instant::now();
                            match TcpStream::connect_timeout(&addr, PING_TIMEOUT) {
                                Ok(_) => {
                                    samples.push(t0.elapsed().as_millis().clamp(1, 5000) as u32);
                                }
                                Err(e) => {
                                    if samples.is_empty() {
                                        return NodeSpeedResult {
                                            node_id,
                                            latency_ms: None,
                                            speed_mbps: None,
                                            error: Some(e.kind().to_string()),
                                        };
                                    }
                                }
                            }
                        }
                        let avg_ms =
                            (samples.iter().sum::<u32>() as f32 / samples.len() as f32).max(1.0);
                        let jitter = if samples.len() == 2 {
                            samples[0].abs_diff(samples[1]) as f32
                        } else {
                            0.0
                        };
                        let est_mbps = (4200.0 / (avg_ms + jitter * 0.7 + 12.0)).clamp(8.0, 240.0);
                        NodeSpeedResult {
                            node_id,
                            latency_ms: Some(avg_ms.round() as u32),
                            speed_mbps: Some((est_mbps * 10.0).round() / 10.0),
                            error: None,
                        }
                    })
                })
                .collect();
            handles.into_iter().filter_map(|h| h.join().ok()).collect()
        });
        serde_json::to_value(results).unwrap_or(Value::Null)
    }

    fn prepare_subscription(
        &self,
        expected_revision: Revision,
        source_id: String,
        source_name: String,
        url: String,
        etag: Option<String>,
        conditional: bool,
    ) -> PreparedSubscriptionFetch {
        let existing = self.doc.sources.iter().find(|source| source.id == source_id);
        let manual_name = if existing.is_some() {
            self.subscription_metadata_for(&source_id).manual_name
        } else {
            !source_name.trim().is_empty()
        };
        PreparedSubscriptionFetch {
            expected_revision,
            source_id,
            source_name,
            url,
            etag,
            updating: existing.is_some(),
            conditional,
            manual_name,
            active_proxy_port: self.active_proxy_port(),
            proxy_auth: self.active_proxy_auth(),
            device_headers: self.effective_device_headers(),
        }
    }

    pub(crate) fn prepare_fetch_subscription_url(
        &self,
        args: &Value,
    ) -> Result<PreparedSubscriptionFetch, ImportFailure> {
        self.prepare_new_subscription_url(args, false)
    }

    pub(crate) fn prepare_replace_source_url(
        &self,
        args: &Value,
    ) -> Result<PreparedSubscriptionFetch, ImportFailure> {
        self.prepare_new_subscription_url(args, true)
    }

    fn prepare_new_subscription_url(
        &self,
        args: &Value,
        replacing: bool,
    ) -> Result<PreparedSubscriptionFetch, ImportFailure> {
        #[derive(Deserialize)]
        struct Args {
            expected_revision: u64,
            source_id: String,
            #[serde(default)]
            source_name: String,
            url: String,
        }
        let a: Args = serde_json::from_value(args.clone())
            .map_err(|_| ImportFailure::new("unsupported_format", UNSUPPORTED))?;
        let rev = self
            .check_revision(a.expected_revision)
            .map_err(ImportFailure::from_runtime)?;
        if a.url.len() > MAX_SUBSCRIPTION_BYTES {
            return Err(ImportFailure::new("payload_too_large", TOO_LARGE));
        }
        let url = normalized_subscription_url(&a.url)
            .ok_or_else(|| ImportFailure::new("unsupported_format", UNSUPPORTED))?;
        if self.doc.sources.iter().any(|source| {
            source.id != a.source_id
                && source
                    .url
                    .as_deref()
                    .and_then(normalized_subscription_url)
                    .as_ref()
                    == Some(&url)
        }) {
            return Err(ImportFailure::new("duplicate", DUPLICATE));
        }
        let source = self.doc.sources.iter().find(|source| source.id == a.source_id);
        if replacing && !source.is_some_and(|source| source.url.is_some()) {
            return Err(ImportFailure::new("unsupported_format", "у этого источника нет URL подписки"));
        }
        let source_name = source.map_or(a.source_name, |source| source.name.clone());
        Ok(self.prepare_subscription(rev, a.source_id, source_name, url.into(), None, false))
    }

    pub(crate) fn prepare_refresh_subscription(
        &self,
        args: &Value,
    ) -> Result<PreparedSubscriptionFetch, ImportFailure> {
        #[derive(Deserialize)]
        struct Args {
            expected_revision: u64,
            source_id: String,
        }
        let a: Args = serde_json::from_value(args.clone())
            .map_err(|_| ImportFailure::new("unsupported_format", UNSUPPORTED))?;
        let rev = self
            .check_revision(a.expected_revision)
            .map_err(ImportFailure::from_runtime)?;
        let src = self
            .doc
            .sources
            .iter()
            .find(|s| s.id == a.source_id)
            .ok_or_else(|| ImportFailure::new("import_failed", "источник не найден"))?;
        let url = src
            .url
            .clone()
            .filter(|u| !u.trim().is_empty())
            .ok_or_else(|| {
                ImportFailure::new("unsupported_format", "у этого источника нет URL подписки")
            })?;
        Ok(self.prepare_subscription(
            rev,
            src.id.clone(),
            src.name.clone(),
            url,
            src.etag.clone(),
            true,
        ))
    }

    fn subscription_metadata_for(&self, source_id: &str) -> SourceSubscriptionMetadata {
        self.subscription_metadata
            .get(source_id)
            .cloned()
            .unwrap_or_else(|| SourceSubscriptionMetadata {
                manual_name: self.doc.sources.iter().find(|source| source.id == source_id)
                    .is_some_and(|source| source.url.as_deref().is_some_and(|url| {
                        source.name != automatic_subscription_name(source_id, url, None)
                    })),
                ..Default::default()
            })
    }

    pub(crate) fn complete_subscription_fetch(
        &mut self,
        prep: PreparedSubscriptionFetch,
        outcome: Result<SubscriptionFetchOutcome, ImportFailure>,
    ) -> Result<Value, ImportFailure> {
        let source_id = prep.source_id.clone();
        let change = self.apply_subscription_fetch(prep, outcome)?;
        serde_json::to_value(SubscriptionRefreshResult {
            snapshot: self.snapshot(),
            change,
            compatibility: self.import_compatibility(&source_id),
        })
        .map_err(|_| ImportFailure::from_runtime(SAVE_FAILED.into()))
    }

    fn apply_subscription_fetch(
        &mut self,
        prep: PreparedSubscriptionFetch,
        outcome: Result<SubscriptionFetchOutcome, ImportFailure>,
    ) -> Result<SubscriptionChange, ImportFailure> {
        self.check_revision(prep.expected_revision.0)
            .map_err(ImportFailure::from_runtime)?;
        let source_id = prep.source_id.clone();
        let same_source = prep.updating
            && self.doc.sources.iter().any(|source| {
                source.id == source_id && source.url.as_deref() == Some(prep.url.as_str())
            });
        let result = outcome.and_then(|outcome| self.commit_subscription_fetch(prep, outcome));
        if let Err(failure) = &result {
            if same_source {
                let mut metadata = self.subscription_metadata_for(&source_id);
                metadata.last_error = Some(failure.code.to_owned());
                self.save_subscription_check(&source_id, metadata)
                    .map_err(ImportFailure::from_runtime)?;
            }
        }
        result
    }

    fn commit_subscription_fetch(
        &mut self,
        prep: PreparedSubscriptionFetch,
        outcome: SubscriptionFetchOutcome,
    ) -> Result<SubscriptionChange, ImportFailure> {
        let source_id = prep.source_id.as_str();
        match outcome {
            SubscriptionFetchOutcome::NotModified { transport, etag, metadata: received } => {
                if !prep.conditional || prep.etag.is_none() {
                    return Err(SubscriptionFetchError::HttpStatus { status: 304 }.into());
                }
                let mut metadata = self.subscription_metadata_for(source_id);
                metadata.userinfo = received.userinfo.or(metadata.userinfo);
                metadata.profile_title = received.profile_title.or(metadata.profile_title);
                metadata.update_interval_hours =
                    received.update_interval_hours.or(metadata.update_interval_hours);
                metadata.support_url = received.support_url.or(metadata.support_url);
                metadata.web_page_url = received.web_page_url.or(metadata.web_page_url);
                metadata.last_checked_at = Some(now_unix());
                metadata.last_error = None;
                let userinfo = metadata.userinfo.clone();
                let mut next_doc = self.doc.clone();
                let source = next_doc.sources.iter_mut().find(|s| s.id == source_id)
                    .ok_or_else(|| ImportFailure::from_runtime(SAVE_FAILED.into()))?;
                let next_name = if metadata.manual_name {
                    source.name.clone()
                } else {
                    automatic_subscription_name(source_id, &prep.url, metadata.profile_title.as_deref())
                };
                let next_etag = etag.or_else(|| source.etag.clone());
                if next_name != source.name || next_etag != source.etag {
                    source.name = next_name;
                    source.etag = next_etag;
                    self.save_subscription_document(prep.expected_revision, source_id, next_doc, Some(metadata))
                } else {
                    self.save_subscription_check(source_id, metadata)
                }.map_err(ImportFailure::from_runtime)?;
                Ok(SubscriptionChange {
                    not_modified: true,
                    added: 0,
                    updated: 0,
                    removed: 0,
                    transport,
                    userinfo,
                })
            }
            SubscriptionFetchOutcome::Downloaded {
                transport,
                body,
                etag,
                userinfo,
                profile_title,
                update_interval_hours,
                support_url,
                web_page_url,
            } => {
                let effective_name = if prep.manual_name {
                    prep.source_name
                } else {
                    automatic_subscription_name(source_id, &prep.url, profile_title.as_deref())
                };
                let metadata = SourceSubscriptionMetadata {
                    userinfo: userinfo.clone(),
                    profile_title,
                    update_interval_hours,
                    support_url,
                    web_page_url,
                    last_checked_at: Some(now_unix()),
                    last_error: None,
                    manual_name: prep.manual_name,
                };
                let (added, updated, removed) = self
                    .apply_parsed_subscription(
                        prep.expected_revision,
                        source_id,
                        effective_name,
                        Some(prep.url),
                        &body,
                        etag,
                        Some(metadata),
                    )
                    .map_err(ImportFailure::from_runtime)?;
                Ok(SubscriptionChange {
                    not_modified: false,
                    added,
                    updated,
                    removed,
                    transport,
                    userinfo,
                })
            }
        }
    }

    pub(crate) fn prepare_refresh_all(&self, args: &Value) -> Result<PreparedRefreshAll, String> {
        #[derive(Deserialize)]
        struct Args {
            expected_revision: u64,
        }
        let a: Args = serde_json::from_value(args.clone()).map_err(|e| e.to_string())?;
        let rev = self.check_revision(a.expected_revision)?;
        let sources = self
            .doc
            .sources
            .iter()
            .filter(|s| s.enabled)
            .filter_map(|s| {
                let url = s.url.clone().filter(|u| !u.trim().is_empty())?;
                Some(self.prepare_subscription(
                    rev,
                    s.id.clone(),
                    s.name.clone(),
                    url,
                    s.etag.clone(),
                    true,
                ))
            })
            .collect();
        Ok(PreparedRefreshAll {
            expected_revision: rev,
            sources,
        })
    }

    pub(crate) fn commit_refresh_all(
        &mut self,
        expected_revision: Revision,
        fetched: Vec<FetchedSubscription>,
        cancellation: &RefreshCancellation,
    ) -> Result<Value, String> {
        self.check_revision(expected_revision.0)?;
        let mut refreshed = 0;
        let mut not_modified = 0;
        let mut failed = Vec::new();
        let mut failure_codes = Vec::new();
        for (mut prep, outcome) in fetched {
            if let Err(error) = cancellation.check() {
                if self.doc.revision == expected_revision {
                    return Err(error);
                }
                // Уже применённые изменения могут потребовать пересмотра маршрута.
                break;
            }
            // Следующая запись выполняется поверх принятых результатов этой же пачки.
            prep.expected_revision = self.doc.revision;
            let name = prep.source_name.clone();
            match self.apply_subscription_fetch(prep, outcome) {
                Ok(change) if change.not_modified => not_modified += 1,
                Ok(_) => refreshed += 1,
                Err(error) => {
                    failed.push(format!("{name}: {}", error.message));
                    failure_codes.push(error.code);
                }
            }
        }
        serde_json::to_value(RefreshAllResult {
            snapshot: self.snapshot(),
            refreshed,
            not_modified,
            failed,
            failure_codes,
        })
        .map_err(|e| e.to_string())
    }

    const QD_MOBILE_CATEGORIES: [(&'static str, &'static str); 11] = [
    ("ai", "qd:ai"),
    ("streaming", "qd:streaming"),
    ("messengers", "qd:messengers"),
    ("social", "qd:social"),
    ("games", "qd:games"),
    ("geoblock", "qd:geoblock"),
    ("dev", "qd:dev"),
    ("work", "qd:work"),
    ("finance", "qd:finance"),
    ("shopping", "qd:shopping"),
    ("travel", "qd:travel"),
];

    fn get_mobile_routing(&self) -> MobileRoutingState {
        let adblock = self
            .doc
            .active_connection()
            .map(|c| c.vpn_settings.adblock_enabled)
            .unwrap_or(false);
        let rp = self.doc.active_route_profile();
        let mut ru_direct = false;
        let mut lan_direct = true;
        let mut default_direct = false;
        let mut categories = BTreeMap::new();
        let mut site_rules = Vec::new();
        for (cat_key, _) in Self::QD_MOBILE_CATEGORIES {
            categories.insert(cat_key.to_string(), None);
        }

        if let Some(rp) = rp {
            if rp.id == "mobile-routing-direct" || rp.id == "preset-direct-only" {
                default_direct = true;
            }
            if rp.id == "preset-smart-ru" {
                ru_direct = true;
            }
            let has_lan = rp.rules.iter().any(|r| {
                !r.id.starts_with(SITE_RULE_PREFIX)
                    && matches!(&r.matcher, RuleMatcher::Cidr { value, .. } if value == "192.168.0.0/16")
            });
            lan_direct = has_lan;

            for r in &rp.rules {
                if r.id.starts_with(SITE_RULE_PREFIX) {
                    site_rules.extend(SiteExclusionRule::from_route_rule(r));
                    continue;
                }
                match &r.matcher {
                    RuleMatcher::RuleSet { id }
                        if id == "geoip:ru" || id == "geosite:ru" || id == "qd:direct-ru" =>
                    {
                        if matches!(r.action, RuleAction::Direct) {
                            ru_direct = true;
                        }
                    }
                    RuleMatcher::RuleSet { id } if id == "geosite:openai" => {
                        categories.insert("ai".to_string(), action_to_cat_value(&r.action));
                    }
                    RuleMatcher::RuleSet { id } if id == "geosite:youtube" => {
                        categories.insert("streaming".to_string(), action_to_cat_value(&r.action));
                    }
                    RuleMatcher::RuleSet { id } => {
                        if let Some((cat_key, _)) =
                            Self::QD_MOBILE_CATEGORIES.iter().find(|(_, rs)| *rs == id.as_str())
                        {
                            let val = if r.id.starts_with("mob-cat-smart-") {
                                Some("smart".to_string())
                            } else {
                                action_to_cat_value(&r.action)
                            };
                            categories.insert((*cat_key).to_string(), val);
                        }
                    }
                    _ => {}
                }
            }
        }
        MobileRoutingState {
            adblock,
            ru_direct,
            lan_direct,
            default_direct,
            categories,
            site_rules,
        }
    }

    fn apply_mobile_routing(
        &mut self,
        expected: Revision,
        state: MobileRoutingState,
    ) -> Result<(ServiceSnapshot, MobileRoutingState), String> {
        let site_rules = build_site_rules(&state.site_rules)?;
        let mut rules: Vec<Rule> = Vec::new();

        if state.adblock {
            rules.push(Rule {
                id: "mob-adblock".to_string(),
                matcher: RuleMatcher::RuleSet {
                    id: "geosite:category-ads-all".to_string(),
                },
                action: RuleAction::Block,
                only_engines: None,
            });
        }
        if state.lan_direct {
            rules.extend(lan_direct_rules("mob"));
        }
        rules.extend(site_rules);

        // Категории из заготовок QD (если для категории выбран маршрут)
        let default_target = self
            .doc
            .active_connection()
            .and_then(|c| c.active_target.clone())
            .or_else(|| {
                self.doc.nodes.first().map(|n| RuleAction::Node {
                    node_id: n.id.clone(),
                })
            });
        for (cat_key, rs_id) in Self::QD_MOBILE_CATEGORIES {
            if let Some(Some(val)) = state.categories.get(cat_key) {
                let (rule_id, resolved_action) = if val == "direct" {
                    (format!("mob-cat-{cat_key}"), Some(RuleAction::Direct))
                } else if val == "smart" {
                    (format!("mob-cat-smart-{cat_key}"), default_target.clone())
                } else if let Some(nid) = val.strip_prefix("node:") {
                    if self.doc.nodes.iter().any(|n| n.id == nid) {
                        (
                            format!("mob-cat-{cat_key}"),
                            Some(RuleAction::Node {
                                node_id: nid.to_string(),
                            }),
                        )
                    } else {
                        (format!("mob-cat-{cat_key}"), None)
                    }
                } else {
                    (format!("mob-cat-{cat_key}"), None)
                };
                if let Some(action) = resolved_action {
                    rules.push(Rule {
                        id: rule_id,
                        matcher: RuleMatcher::RuleSet {
                            id: rs_id.to_string(),
                        },
                        action,
                        only_engines: None,
                    });
                }
            }
        }

        if state.ru_direct && !state.default_direct {
            rules.push(Rule {
                id: "mob-ru-geosite".to_string(),
                matcher: RuleMatcher::RuleSet {
                    id: "geosite:ru".to_string(),
                },
                action: RuleAction::Direct,
                only_engines: None,
            });
            rules.push(Rule {
                id: "mob-ru-geoip".to_string(),
                matcher: RuleMatcher::RuleSet {
                    id: "geoip:ru".to_string(),
                },
                action: RuleAction::Direct,
                only_engines: None,
            });
        }

        let profile_id = if state.default_direct {
            "mobile-routing-direct".to_string()
        } else {
            "mobile-routing".to_string()
        };
        let rp = RouteProfile {
            id: profile_id.clone(),
            name: if state.default_direct {
                "По умолчанию Direct".to_string()
            } else if state.ru_direct {
                "RU напрямую".to_string()
            } else {
                "Весь трафик через VPN".to_string()
            },
            default_action: RuleAction::Direct,
            rules,
            dns_policy: DnsPolicy::default(),
            dns_authority: DnsAuthority::EngineManaged,
        };

        let mut next = self.doc.clone();
        if let Some(existing) = next
            .route_profiles
            .iter_mut()
            .find(|r| r.id == profile_id)
        {
            *existing = rp;
        } else {
            next.route_profiles.push(rp);
        }

        if let Some(conn) = next
            .connection_profiles
            .iter_mut()
            .find(|c| c.id == next.active_connection_id)
        {
            conn.route_profile_id = profile_id;
            conn.vpn_settings.adblock_enabled = state.adblock;
        }

        next.revision = self
            .store
            .save_profile(expected, next.clone(), "android", "set_mobile_routing")
            .map_err(|e| e.to_string())?;
        self.doc = next;
        Ok((self.snapshot(), self.get_mobile_routing()))
    }

    fn xray_routes(&mut self) -> Result<&mut crate::xray_routing::Drafts, String> {
        if self.xray_routes.is_none() {
            self.xray_routes = Some(crate::xray_routing::Drafts::open(self.data_dir.as_deref())?);
        }
        self.xray_routes.as_mut().ok_or_else(|| "Недоступны правила Xray".into())
    }

    /// Только для адаптера ядра. Не отдавать содержимое правил в WebView.
    pub fn xray_routing_plan(
        &mut self,
        id: i64,
        version: i64,
        session: &crate::xray_routing::SessionRoutes,
        default: crate::xray_routing::DefaultRoute<'_>,
    ) -> Result<Value, String> {
        let profile = self.doc.active_route_profile().ok_or("Нет активного профиля маршрутов")?;
        let local = session.merge(&profile.rules)?;
        self.xray_routes()?.plan(id, version, &local, default)
    }

    pub fn dispatch_json(&mut self, op: &str, args_json: &str) -> String {
        match self.dispatch_inner(op, args_json) {
            Ok(v) => ok_json(v),
            Err(e) if e == ACTIVE_NODE_REMOVED || matches!(op, "import_subscription" | "import_clipboard_nodes") => {
                crate::import_error_envelope(ImportFailure::from_runtime(e))
            }
            Err(e) => err_json(e),
        }
    }

    fn dispatch_inner(&mut self, op: &str, args_json: &str) -> Result<Value, String> {
        let args: Value = if args_json.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str(args_json)
                .map_err(|e| format!("некорректный JSON аргументов для {op}: {e}"))?
        };

        match op {
            "xray_routes" => {
                profiles::edit(self, args)
            }
            "initial_snapshot" => Ok(serde_json::to_value(self.snapshot()).map_err(|e| e.to_string())?),
            "list_nodes" => {
                let views = self.list_nodes();
                let outbounds = xray_config::managed_outbounds(&self.doc);
                let mut summaries = Vec::with_capacity(views.len());
                for (view, node) in views.into_iter().zip(&self.doc.nodes) {
                    let mut summary = serde_json::to_value(view).map_err(|e| e.to_string())?;
                    let reason = match outbounds.get(node.id.as_str()) {
                        Some(Err(reason)) if node.protocol.protocol != "xray-profile" => Some(reason),
                        _ => None,
                    };
                    summary["incompatibility_reason"] = json!(reason);
                    summaries.push(summary);
                }
                Ok(Value::Array(summaries))
            }
            "list_sources" => Ok(serde_json::to_value(self.list_sources()).map_err(|e| e.to_string())?),
            "preview_clipboard_import" => {
                let raw = args["raw_payload"].as_str().ok_or("нет текста буфера обмена")?;
                Ok(self.preview_clipboard_import(raw))
            }
            "import_clipboard_nodes" => {
                #[derive(Deserialize)]
                struct Args {
                    expected_revision: u64,
                    source_id: String,
                    source_name: String,
                    raw_payload: String,
                }
                let a: Args = serde_json::from_value(args)
                    .map_err(|_| "некорректные аргументы импорта из буфера обмена")?;
                let rev = self.check_revision(a.expected_revision)?;
                self.import_clipboard_nodes(rev, a.source_id, a.source_name, &a.raw_payload)
            }
            "import_subscription" => {
                #[derive(Deserialize)]
                struct Args {
                    expected_revision: u64,
                    source_id: String,
                    source_name: String,
                    source_url: Option<String>,
                    raw_payload: String,
                }
                let a: Args = serde_json::from_value(args).map_err(|_| UNSUPPORTED)?;
                let rev = self.check_revision(a.expected_revision)?;
                if let Some(url) = a.source_url.as_deref() {
                    let url = normalized_subscription_url(url).ok_or(UNSUPPORTED)?;
                    if self.doc.sources.iter().any(|s| {
                        s.id != a.source_id
                            && s.url
                                .as_deref()
                                .and_then(normalized_subscription_url)
                                .as_ref()
                                == Some(&url)
                    }) {
                        return Err(DUPLICATE.into());
                    }
                }
                self.apply_parsed_subscription(
                    rev,
                    &a.source_id,
                    a.source_name,
                    a.source_url,
                    &a.raw_payload,
                    None,
                    None,
                )?;
                let mut snapshot =
                    serde_json::to_value(self.snapshot()).map_err(|_| SAVE_FAILED)?;
                let counts = self.import_compatibility(&a.source_id);
                snapshot["compatible_count"] = json!(counts.compatible_count);
                snapshot["incompatible_count"] = json!(counts.incompatible_count);
                snapshot["incompatibility_reasons"] = json!(counts.incompatibility_reasons);
                Ok(snapshot)
            }
            "fetch_subscription_url" | "refresh_subscription" | "replace_source_url" => {
                let prep = match op {
                    "fetch_subscription_url" => self.prepare_fetch_subscription_url(&args),
                    "replace_source_url" => self.prepare_replace_source_url(&args),
                    _ => self.prepare_refresh_subscription(&args),
                }
                .map_err(|error| error.message)?;
                let outcome = prep.fetch();
                self.complete_subscription_fetch(prep, outcome)
                    .map_err(|error| error.message)
            }
            "refresh_all_subscriptions" => {
                let cancellation = RefreshCancellation::start(&args)?;
                let prep = self.prepare_refresh_all(&args)?;
                let revision = prep.expected_revision;
                let fetched = prep.fetch(&cancellation)?;
                cancellation.check()?;
                self.commit_refresh_all(revision, fetched, &cancellation)
            }
            "cancel_refresh_all" => RefreshCancellation::cancel(&args),
            "delete_source" => {
                #[derive(Deserialize)]
                struct Args {
                    expected_revision: u64,
                    source_id: String,
                }
                let a: Args = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let rev = self.check_revision(a.expected_revision)?;
                let mut next = self.doc.clone();
                let before = next.sources.len();
                next.sources.retain(|s| s.id != a.source_id);
                if next.sources.len() == before {
                    return Err(format!("источник «{}» не найден", a.source_id));
                }
                next.nodes.retain(|n| n.source_id != a.source_id);
                let active_id = next.active_connection_id.clone();
                let need_new_target = next
                    .connection_profiles
                    .iter()
                    .find(|c| c.id == active_id)
                    .is_some_and(|conn| match &conn.active_target {
                        Some(RuleAction::Node { node_id }) => {
                            !next.nodes.iter().any(|n| n.id == *node_id)
                        }
                        _ => false,
                    });
                if need_new_target {
                    let outbounds = xray_config::managed_outbounds(&next);
                    let replacement = Self::pick_preferred_target(
                        &next.nodes,
                        &next.sources,
                        &self.smart.settings().lte_filter,
                        &outbounds,
                        None,
                    );
                    if let Some(conn) = next
                        .connection_profiles
                        .iter_mut()
                        .find(|c| c.id == active_id)
                    {
                        conn.active_target = replacement;
                    }
                }
                next.revision = self.store.save_profile(rev, next.clone(), "android", "delete_source")
                    .map_err(|e| e.to_string())?;
                self.doc = next;
                self.subscription_metadata.remove(&a.source_id);
                Ok(serde_json::to_value(self.snapshot()).map_err(|e| e.to_string())?)
            }
            "select_target" => {
                #[derive(Deserialize)]
                struct Args {
                    expected_revision: u64,
                    target: Option<RuleAction>,
                }
                let a: Args = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let rev = self.check_revision(a.expected_revision)?;
                self.save_target(rev, a.target)?;
                Ok(serde_json::to_value(self.snapshot()).map_err(|e| e.to_string())?)
            }
            "list_route_presets" => {
                let active_preset_id = self
                    .doc
                    .active_connection()
                    .map(|c| c.route_profile_id.clone())
                    .unwrap_or_else(|| "route-default".to_string());
                let res = RoutePresetsResult {
                    active_preset_id,
                    presets: builtin_presets(),
                };
                Ok(serde_json::to_value(res).map_err(|e| e.to_string())?)
            }
            "select_route_preset" => {
                #[derive(Deserialize)]
                struct Args {
                    expected_revision: u64,
                    preset_id: String,
                }
                let a: Args = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let rev = self.check_revision(a.expected_revision)?;
                let adblock = self
                    .doc
                    .active_connection()
                    .map(|c| c.vpn_settings.adblock_enabled)
                    .unwrap_or(false);
                let rp = build_builtin_route_profile(&a.preset_id, adblock)
                    .ok_or_else(|| format!("неизвестный пресет маршрутов «{}»", a.preset_id))?;
                if let Some(existing) = self.doc.route_profiles.iter_mut().find(|r| r.id == rp.id) {
                    *existing = rp;
                } else {
                    self.doc.route_profiles.push(rp);
                }
                let active_id = self.doc.active_connection_id.clone();
                if let Some(conn) = self
                    .doc
                    .connection_profiles
                    .iter_mut()
                    .find(|c| c.id == active_id)
                {
                    conn.route_profile_id = a.preset_id;
                }
                self.persist(rev, "select_route_preset")?;
                Ok(serde_json::to_value(self.snapshot()).map_err(|e| e.to_string())?)
            }
            "get_settings" => {
                let conn = self
                    .doc
                    .active_connection()
                    .ok_or_else(|| "отсутствует активный профиль подключения".to_string())?;
                let effective_overrides = compute_effective_overrides(
                    conn.engine,
                    &conn.vpn_settings,
                    &conn.advanced,
                    &self.doc.protection,
                );
                let bundle = SettingsBundle {
                    active_engine: conn.engine,
                    vpn: conn.vpn_settings.clone(),
                    qd: self.doc.qd_settings.clone(),
                    advanced: conn.advanced.clone(),
                    effective_overrides,
                };
                Ok(serde_json::to_value(bundle).map_err(|e| e.to_string())?)
            }
            "update_vpn_settings" => {
                #[derive(Deserialize)]
                struct Args {
                    expected_revision: u64,
                    settings: VpnSettings,
                }
                let mut a: Args = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let rev = self.check_revision(a.expected_revision)?;
                a.settings.intercept_mode = InterceptMode::Tun;
                if a.settings.mixed_port == 0 {
                    a.settings.mixed_port = DEFAULT_ANDROID_MIXED_PORT;
                }
                validate_vpn_settings(&a.settings).map_err(|e| e.to_string())?;
                let active_id = self.doc.active_connection_id.clone();
                if let Some(conn) = self
                    .doc
                    .connection_profiles
                    .iter_mut()
                    .find(|c| c.id == active_id)
                {
                    conn.vpn_settings = a.settings;
                }
                self.persist(rev, "update_vpn_settings")?;
                Ok(serde_json::to_value(self.snapshot()).map_err(|e| e.to_string())?)
            }
            "update_advanced_settings" => {
                #[derive(Deserialize)]
                struct Args {
                    expected_revision: u64,
                    settings: AdvancedEngineSettings,
                }
                let a: Args = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let rev = self.check_revision(a.expected_revision)?;
                validate_advanced_settings(&a.settings).map_err(|e| e.to_string())?;
                let active_id = self.doc.active_connection_id.clone();
                if let Some(conn) = self
                    .doc
                    .connection_profiles
                    .iter_mut()
                    .find(|c| c.id == active_id)
                {
                    conn.advanced = a.settings;
                }
                self.persist(rev, "update_advanced_settings")?;
                Ok(serde_json::to_value(self.snapshot()).map_err(|e| e.to_string())?)
            }
            "ping_nodes" => {
                #[derive(Deserialize)]
                struct Args {
                    #[serde(default)]
                    node_ids: Vec<String>,
                }
                let a: Args = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let (batch, throttled) = self.prepare_ping_targets(&a.node_ids);
                Ok(Self::run_ping_targets_io(batch, throttled))
            }
            "measure_nodes_speed" => {
                #[derive(Deserialize)]
                struct Args {
                    #[serde(default)]
                    node_ids: Vec<String>,
                }
                let a: Args = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let targets = self.prepare_speed_targets(&a.node_ids);
                Ok(Self::run_speed_targets_io(targets))
            }
            "get_mobile_routing" => {
                Ok(serde_json::to_value(self.get_mobile_routing()).map_err(|e| e.to_string())?)
            }
            "set_mobile_routing" => {
                #[derive(Deserialize)]
                struct Args {
                    expected_revision: u64,
                    routing: MobileRoutingState,
                }
                let a: Args = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let rev = self.check_revision(a.expected_revision)?;
                let (snapshot, routing) = self.apply_mobile_routing(rev, a.routing)?;
                Ok(json!({ "snapshot": snapshot, "routing": routing }))
            }
            "export_encrypted_backup" => {
                #[derive(Deserialize)]
                struct Args {
                    password: String,
                }
                let a: Args = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let bytes = self
                    .store
                    .export_encrypted_backup(&a.password, BackupKdfParams::default())
                    .map_err(|e| e.to_string())?;
                Ok(Value::String(BASE64.encode(bytes)))
            }
            "import_encrypted_backup" => {
                #[derive(Deserialize)]
                struct Args {
                    expected_revision: u64,
                    password: String,
                    backup_json: String,
                }
                let a: Args = serde_json::from_value(args).map_err(|e| e.to_string())?;
                self.check_revision(a.expected_revision)?;
                let raw = BASE64
                    .decode(a.backup_json.trim())
                    .map_err(|e| format!("некорректный base64 резервной копии: {e}"))?;
                self.store
                    .restore_encrypted_backup(&raw, &a.password, "android")
                    .map_err(|e| e.to_string())?;
                self.doc = self.store.load_profile().map_err(|e| e.to_string())?;
                self.subscription_metadata.clear();
                if Self::normalize_for_android(&mut self.doc) {
                    let cur = self.doc.revision;
                    self.persist(cur, "android_normalize_after_backup")?;
                }
                Ok(serde_json::to_value(self.snapshot()).map_err(|e| e.to_string())?)
            }
            "preview_config" => {
                let compiled = self.compile_xray_config()?;
                Ok(json!({
                    "engine": "xray",
                    "format": "json",
                    "redacted_preview": xray_config::redacted_preview(&compiled.config_json)?,
                    "disable_engine_firewall": true,
                    "warnings": [],
                }))
            }
            "compile_xray_config" | "internal_smart_bootstrap_target" => {
                let network = if op == "internal_smart_bootstrap_target" {
                    let kind = serde_json::from_value(args["network_kind"].clone()).map_err(|e| e.to_string())?;
                    Some((kind, self.smart_manual_mode()))
                } else {
                    None
                };
                let (compiled, temporary_target) = self.compile_config_for_network(network)?;
                let mut payload = serde_json::to_value(compiled).map_err(|e| e.to_string())?;
                if temporary_target {
                    payload["bootstrap_expected_revision"] = json!(self.doc.revision.0);
                }
                Ok(payload)
            }
            "internal_smart_confirm_bootstrap_target" => {
                let node_id = args["node_id"].as_str().ok_or("нет node_id")?;
                let kind = serde_json::from_value(args["network_kind"].clone()).map_err(|e| e.to_string())?;
                let rev = self.check_revision(args["expected_revision"].as_u64().ok_or("нет ревизии")?)?;
                let manual_mode = self.smart_manual_mode();
                if !self.smart.settings().auto_switch_enabled
                    || !self.lte_node_allowed(node_id, kind, manual_mode)
                {
                    return Err(NODE_SELECTION_REQUIRED.to_owned());
                }
                self.save_target(rev, Some(RuleAction::Node { node_id: node_id.to_owned() }))?;
                Ok(json!({ "revision": self.doc.revision.0 }))
            }
            "set_connection_state" => {
                #[derive(Deserialize)]
                struct Args {
                    connection: ConnectionState,
                    #[serde(default)]
                    proxy_user: Option<String>,
                    #[serde(default)]
                    proxy_pass: Option<String>,
                }
                let a: Args = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let is_connected = matches!(a.connection, ConnectionState::Connected { .. });
                self.connection = a.connection;
                self.session_proxy_auth = match (is_connected, a.proxy_user, a.proxy_pass) {
                    (true, Some(u), Some(p)) if !u.is_empty() && !p.is_empty() => Some((u, p)),
                    (false, _, _) => None,
                    _ => self.session_proxy_auth.clone(),
                };
                Ok(serde_json::to_value(self.snapshot()).map_err(|e| e.to_string())?)
            }
            "internal_bootstrap_domain" => {
                Ok(json!({ "domain": self.internal_bootstrap_domain() }))
            }
            "internal_ping_cold_warm" => {
                #[derive(Deserialize)]
                struct Args {
                    #[serde(default)]
                    node_ids: Vec<String>,
                }
                let a: Args = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let (batch, _) = self.prepare_ping_targets(&a.node_ids);
                Ok(Self::run_ping_cold_warm_io(batch))
            }
            "set_device_identity" => {
                #[derive(Deserialize)]
                struct Args {
                    #[serde(default)]
                    default_hwid: Option<String>,
                    #[serde(default)]
                    device_os: Option<String>,
                    #[serde(default)]
                    ver_os: Option<String>,
                    #[serde(default)]
                    device_model: Option<String>,
                }
                let a: Args = serde_json::from_value(args).map_err(|e| e.to_string())?;
                if let Some(h) = a.default_hwid.as_deref().map(str::trim).filter(|s| is_valid_hwid(s)) {
                    // В debug-сборке с явно заданным UMIRAY_DEV_HWID не перетираем тестовый HWID
                    #[cfg(debug_assertions)]
                    let dev_override = option_env!("UMIRAY_DEV_HWID").is_some_and(is_valid_hwid);
                    #[cfg(not(debug_assertions))]
                    let dev_override = false;
                    if !dev_override {
                        self.default_device.hwid = h.to_string();
                    }
                }
                if let Some(os) = a.device_os.filter(|s| !s.trim().is_empty()) {
                    self.default_device.device_os = os;
                }
                if let Some(ver) = a.ver_os.filter(|s| !s.trim().is_empty()) {
                    self.default_device.ver_os = ver;
                }
                if let Some(model) = a.device_model.filter(|s| !s.trim().is_empty()) {
                    self.default_device.device_model = model;
                }
                let eff = self.effective_device_headers();
                Ok(json!({
                    "effective_hwid": eff.hwid,
                    "custom_hwid": self.custom_hwid,
                    "default_hwid": self.default_device.hwid,
                    "device_os": eff.device_os,
                    "ver_os": eff.ver_os,
                    "device_model": eff.device_model,
                }))
            }
            "get_device_identity" => {
                let eff = self.effective_device_headers();
                Ok(json!({
                    "effective_hwid": eff.hwid,
                    "custom_hwid": self.custom_hwid,
                    "default_hwid": self.default_device.hwid,
                    "device_os": eff.device_os,
                    "ver_os": eff.ver_os,
                    "device_model": eff.device_model,
                }))
            }
            "set_custom_hwid" => {
                #[derive(Deserialize)]
                struct Args {
                    hwid: Option<String>,
                }
                let a: Args = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let next_custom = match a.hwid.as_deref().map(str::trim) {
                    None | Some("") => None,
                    Some(val) => {
                        if !is_valid_hwid(val) {
                            return Err(
                                "некорректный формат HWID: допустимы 10–64 символа [a-zA-Z0-9=-]"
                                    .to_string(),
                            );
                        }
                        Some(val.to_string())
                    }
                };
                if let Some(dir) = &self.data_dir {
                    let path = dir.join("custom_hwid.txt");
                    match &next_custom {
                        Some(val) => {
                            std::fs::write(&path, val)
                                .map_err(|e| format!("не удалось сохранить custom_hwid.txt: {e}"))?;
                        }
                        None => {
                            let _ = std::fs::remove_file(&path);
                        }
                    }
                }
                self.custom_hwid = next_custom;
                let eff = self.effective_device_headers();
                Ok(json!({
                    "effective_hwid": eff.hwid,
                    "custom_hwid": self.custom_hwid,
                    "default_hwid": self.default_device.hwid,
                    "device_os": eff.device_os,
                    "ver_os": eff.ver_os,
                    "device_model": eff.device_model,
                }))
            }
            "set_node_lte_override" => {
                #[derive(Deserialize)]
                struct Args {
                    node_id: String,
                    lte_override: Option<LteNodeOverride>,
                }
                let args: Args = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let mut next = self.doc.clone();
                let node = next.nodes.iter_mut().find(|node| node.id == args.node_id)
                    .ok_or("не найден сервер")?;
                if node.override_cfg.as_ref().and_then(|cfg| cfg.lte_classification) != args.lte_override {
                    let cfg = node.override_cfg.get_or_insert_with(Default::default);
                    cfg.lte_classification = args.lte_override;
                    if cfg.is_empty() {
                        node.override_cfg = None;
                    }
                    next.revision = self.store.save_profile(self.doc.revision, next.clone(), "android", op)
                        .map_err(|e| e.to_string())?;
                    self.doc = next;
                }
                let commands = self.sync_smart_nodes(self.now_monotonic_ms());
                let mut snapshot = json!(self.snapshot());
                snapshot["ok"] = json!(true);
                snapshot["commands"] = json!(commands);
                Ok(snapshot)
            }
            "internal_smart_check_node_allowed" | "internal_smart_filter_ping_nodes" => {
                let kind = serde_json::from_value(args["network_kind"].clone()).map_err(|e| e.to_string())?;
                if op == "internal_smart_filter_ping_nodes" {
                    let ids: Vec<String> = serde_json::from_value(args["node_ids"].clone()).map_err(|e| e.to_string())?;
                    Ok(json!(ids.into_iter().filter(|id| self.lte_node_allowed(id, kind, false))
                        .collect::<Vec<_>>()))
                } else {
                    let node_id = args["target_node_id"].as_str().ok_or("нет target_node_id")?;
                    let manual_mode = args["manual_mode"].as_bool().unwrap_or_else(|| self.smart_manual_mode());
                    Ok(json!(self.lte_node_allowed(node_id, kind, manual_mode)))
                }
            }
            "internal_smart_reserve_comparison" => {
                let service = serde_json::from_value(args["service"].clone())
                    .map_err(|_| "неизвестный сервис Smart")?;
                let now = self.now_monotonic_ms();
                Ok(json!(self.smart.reserve_service_comparison(service, now)))
            }
            "internal_smart_can_apply" => {
                let run = args["run_id"].as_u64().ok_or("нет run_id")?;
                let node = args["node_id"].as_str().ok_or("нет node_id")?;
                Ok(json!(self.synced_smart_revision == Some(self.doc.revision)
                    && args["expected_revision"].as_u64() == Some(self.doc.revision.0)
                    && self.smart.can_apply(run, node, self.now_monotonic_ms())))
            }
            "internal_smart_can_rollback" => {
                let run = args["run_id"].as_u64().ok_or("нет run_id")?;
                let session = args["session_gen"].as_u64().ok_or("нет session_gen")?;
                Ok(json!(self.smart.can_rollback(run, session)))
            }
            "internal_smart_persist" => {
                let run_id = args["run_id"].as_u64().ok_or("нет run_id")?;
                let node_id = args["node_id"].as_str().ok_or("нет node_id")?.to_owned();
                let expected = args["expected_revision"].as_u64().ok_or("нет expected_revision")?;
                let rev = self.check_revision(expected)?;
                if self.synced_smart_revision != Some(rev)
                    || !self.smart.can_persist(run_id, &node_id, expected, self.now_monotonic_ms())
                {
                    return Err("устаревшая операция Smart".into());
                }
                // Проверка прав, запись и подтверждение автомату проходят под одним GLOBAL_RUNTIME.
                self.save_target(rev, Some(RuleAction::Node { node_id: node_id.clone() }))?;
                self.synced_smart_revision = Some(self.doc.revision);
                let now_ms = self.now_monotonic_ms();
                let commands = self.smart.handle_event(SmartEvent::PersistResult {
                    run_id, node_id, new_revision: Some(self.doc.revision.0),
                    success: true, revision_conflict: false, error: None,
                }, now_ms);
                Ok(json!({ "revision": self.doc.revision.0, "commands": commands,
                    "state": self.smart_state_view(now_ms) }))
            }
            "smart_get_settings" => {
                Ok(serde_json::to_value(self.smart.settings()).map_err(|e| e.to_string())?)
            }
            "smart_set_settings" => {
                #[derive(Deserialize)]
                struct Args {
                    settings: SmartSettings,
                    #[serde(default)]
                    now_ms: Option<u64>,
                }
                let a: Args = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let normalized = a.settings.normalized();
                let now_ms = a.now_ms.unwrap_or_else(|| self.now_monotonic_ms());
                let manual_mode = self.smart.state_view(now_ms).manual_mode;
                self.save_smart_settings_file(&normalized, manual_mode)?;
                let filter_changed = self.smart.settings().lte_filter != normalized.lte_filter;
                let mut commands = self.smart.handle_event(
                    SmartEvent::UpdateSettings { settings: normalized.clone() }, now_ms,
                );
                if filter_changed {
                    self.synced_smart_revision = None;
                }
                commands.extend(self.sync_smart_nodes(now_ms));
                let state = self.smart_state_view(now_ms);
                Ok(json!({
                    "settings": normalized,
                    "commands": commands,
                    "state": state,
                }))
            }
            "smart_get_state" => {
                #[derive(Deserialize)]
                struct Args {
                    #[serde(default)]
                    now_ms: Option<u64>,
                }
                let a: Args = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let now_ms = a.now_ms.unwrap_or_else(|| self.now_monotonic_ms());
                let state = self.smart_state_view(now_ms);
                Ok(serde_json::to_value(state).map_err(|e| e.to_string())?)
            }
            "smart_dispatch_event" => {
                #[derive(Deserialize)]
                struct Args {
                    event: SmartEvent,
                    #[serde(default)]
                    commands_only: bool,
                    #[serde(default)]
                    now_ms: Option<u64>,
                }
                let a: Args = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let now_ms = a.now_ms.unwrap_or_else(|| self.now_monotonic_ms());
                if let SmartEvent::ManualModeChanged { manual_mode } = &a.event {
                    self.save_smart_settings_file(self.smart.settings(), *manual_mode)?;
                }
                if let SmartEvent::ManualNodeSelected { node_id, profile_revision } = &a.event {
                    self.check_revision(*profile_revision)?;
                    if self.active_node_id().as_ref() != Some(node_id) {
                        return Err("ручной выбор уже изменён".into());
                    }
                }
                if let SmartEvent::SmartNodeSwitchConfirmed { node_id, profile_revision } = &a.event {
                    self.check_revision(*profile_revision)?;
                    if self.active_node_id().as_ref() != Some(node_id) {
                        return Err("выбранный сервер уже изменён".into());
                    }
                }
                // Выдаём отмену и откат исполнителю только на командном пути.
                // Опрос smart_get_state не изменяет ревизию незавершённой операции.
                let mut commands = self.sync_smart_nodes(now_ms);
                let compact = a.commands_only && matches!(a.event, SmartEvent::TrafficSample { .. });
                commands.extend(self.smart.handle_event(a.event, now_ms));
                if compact {
                    // Наблюдатель читает только команды. Рейтинг нужен окну и исполнителю проб.
                    return Ok(json!({ "commands": commands }));
                }
                let state = self.smart_state_view(now_ms);
                Ok(json!({
                    "commands": commands,
                    "state": state,
                }))
            }
            "smart_shadow_compare" => {
                #[derive(Deserialize)]
                struct Args {
                    observations: Vec<ProbeObservation>,
                    legacy_snapshots: Vec<LegacyCandidateSnapshot>,
                    #[serde(default)]
                    active_node_id: Option<String>,
                    #[serde(default = "default_one")]
                    network_gen: u64,
                    #[serde(default)]
                    depth: EffectiveCheckDepth,
                    #[serde(default)]
                    now_ms: Option<u64>,
                }
                fn default_one() -> u64 {
                    1
                }
                let a: Args = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let now_ms = a.now_ms.unwrap_or_else(|| self.now_monotonic_ms());
                let nodes = self.build_smart_node_descriptors();
                let enabled_services = if a.depth == EffectiveCheckDepth::Enhanced {
                    self.smart.settings().services().enabled_services()
                } else {
                    Vec::new()
                };
                let report = compare_shadow(
                    &nodes,
                    &a.observations,
                    &a.legacy_snapshots,
                    a.active_node_id.as_deref(),
                    a.network_gen,
                    a.depth,
                    &enabled_services,
                    now_ms,
                );
                Ok(serde_json::to_value(report).map_err(|e| e.to_string())?)
            }
            other => Err(format!("неподдерживаемая мобильная операция: {other}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIPBOARD_URI: &str =
        "trojan://clipboard-secret-one@example.com:443#First";
    const CLIPBOARD_URI_OTHER: &str =
        "trojan://clipboard-secret-two@example.com:443#Second";

    fn clipboard_args(revision: Revision, source_id: &str, raw: &str) -> String {
        json!({
            "expected_revision": revision.0,
            "source_id": source_id,
            "source_name": "From clipboard",
            "raw_payload": raw,
        })
        .to_string()
    }

    fn preview_clipboard(rt: &mut MobileRuntime, raw: &str) -> Value {
        rt.dispatch_inner(
            "preview_clipboard_import",
            &json!({ "raw_payload": raw }).to_string(),
        )
        .unwrap()
    }

    #[test]
    fn clipboard_preview_validates_formats_without_disclosing_or_writing_data() {
        let mut rt = MobileRuntime::open_in_memory(PathBuf::from("/tmp/nonexistent-rulesets"))
            .expect("open in memory");
        let revision = rt.snapshot().revision;
        let changes = rt.store.recent_changes(10).unwrap().len();
        let encoded = BASE64.encode(CLIPBOARD_URI);
        for raw in [
            CLIPBOARD_URI,
            &encoded,
            "proxies:\n  - {name: sample, type: trojan, server: example.com, port: 443, password: clipboard-secret}",
            r#"{"outbounds":[{"type":"trojan","tag":"sample","server":"example.com","server_port":443,"password":"clipboard-secret"}]}"#,
        ] {
            assert_eq!(preview_clipboard(&mut rt, raw), json!({ "kind": "nodes", "added": 1, "existing": 0 }));
        }
        assert_eq!(
            preview_clipboard(&mut rt, " https://example.com/sub?token=clipboard-secret "),
            json!({ "kind": "url", "added": 1, "existing": 0 })
        );

        let oversized = format!("{CLIPBOARD_URI}\n#{}", "я".repeat(MAX_CLIPBOARD_BYTES / 2));
        for raw in [
            "",
            "clipboard-secret",
            "trojan://",
            "https://",
            "http:///example.com",
            "https://example.com/token\nhttps://second.example.com",
            r#"{"outbounds":[{"type":"direct"}]}"#,
            &oversized,
        ] {
            assert_eq!(preview_clipboard(&mut rt, raw), json!({ "kind": "invalid", "added": 0, "existing": 0 }));
        }
        assert_eq!(rt.snapshot().revision, revision);
        assert_eq!(rt.store.current_revision().unwrap(), revision);
        assert_eq!(rt.store.recent_changes(10).unwrap().len(), changes);
    }

    #[test]
    fn clipboard_import_filters_renamed_and_repeated_nodes_and_rechecks_revision() {
        let mut rt = MobileRuntime::open_in_memory(PathBuf::from("/tmp/nonexistent-rulesets"))
            .expect("open in memory");
        let initial_revision = rt.snapshot().revision;
        rt.dispatch_inner(
            "import_subscription",
            &clipboard_args(initial_revision, "manual", CLIPBOARD_URI),
        )
        .unwrap();
        let revision = rt.snapshot().revision;
        let renamed = CLIPBOARD_URI.replace("#First", "#Renamed");
        let raw = format!("{renamed}\n{CLIPBOARD_URI_OTHER}\n{CLIPBOARD_URI_OTHER}");
        assert_eq!(
            preview_clipboard(&mut rt, &raw),
            json!({ "kind": "nodes", "added": 1, "existing": 1 })
        );
        assert!(rt.dispatch_inner("import_clipboard_nodes", &clipboard_args(initial_revision, "clipboard", &raw)).is_err());
        assert!(rt.dispatch_inner("import_clipboard_nodes", &clipboard_args(revision, "manual", &raw)).is_err());
        assert!(rt.dispatch_inner("import_clipboard_nodes", &clipboard_args(revision, "invalid", "clipboard-secret")).is_err());
        assert_eq!(rt.snapshot().revision, revision);
        assert_eq!(rt.doc.nodes.len(), 1);

        let result = rt.dispatch_inner("import_clipboard_nodes", &clipboard_args(revision, "clipboard", &raw)).unwrap();
        assert_eq!(result["added"], 1);
        assert_eq!(result["existing"], 1);
        assert_eq!(result["snapshot"]["nodes_count"], 2);
        assert!(!result.to_string().contains("clipboard-secret"));
        assert_eq!(rt.doc.nodes[0].display_name, "First");
        assert_eq!(rt.doc.nodes[1].source_id, "clipboard");
        let saved_revision = rt.snapshot().revision;
        let repeated = rt.dispatch_inner("import_clipboard_nodes", &clipboard_args(saved_revision, "repeat", &raw)).unwrap();
        assert_eq!(repeated["added"], 0);
        assert_eq!(repeated["existing"], 2);
        assert_eq!(rt.snapshot().revision, saved_revision);
        assert_eq!(rt.doc.sources.len(), 2);
        assert!(rt.store.recent_changes(10).unwrap().iter().all(|change| !change.summary.contains("clipboard-secret")));
    }

    #[test]
    fn clipboard_import_does_not_change_runtime_when_store_rejects_write() {
        let mut rt = MobileRuntime::open_in_memory(PathBuf::from("/tmp/nonexistent-rulesets"))
            .expect("open in memory");
        let revision = rt.snapshot().revision;
        rt.store.save_profile(revision, rt.doc.clone(), "test", "concurrent change").unwrap();

        let reply = rt.dispatch_json("import_clipboard_nodes", &clipboard_args(revision, "clipboard", CLIPBOARD_URI));
        assert_eq!(serde_json::from_str::<Value>(&reply).unwrap()["ok"], false);
        assert!(!reply.contains("clipboard-secret-one"));
        assert_eq!(rt.snapshot().revision, revision);
        assert!(rt.doc.nodes.is_empty());
        assert!(rt.doc.sources.is_empty());
    }

    fn subscription_download(body: &str, title: &str) -> SubscriptionFetchOutcome {
        SubscriptionFetchOutcome::Downloaded {
            transport: FetchTransportUsed::Direct,
            body: body.to_owned(),
            etag: Some("test-etag".into()),
            userinfo: Some(SubscriptionUserinfo {
                total_bytes: 4096,
                ..Default::default()
            }),
            update_interval_hours: Some(12),
            profile_title: Some(title.into()),
            support_url: Some("https://help.example/contact".into()),
            web_page_url: Some("https://account.example/".into()),
        }
    }

    #[test]
    fn subscription_metadata_survives_reopen_refresh_and_http_304() {
        let dir = std::env::temp_dir().join(format!(
            "umiray-subscription-metadata-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut rt = MobileRuntime::open(&dir, &dir).unwrap();
        let initial = rt.doc.revision.0;
        let prep = rt
            .prepare_fetch_subscription_url(&json!({
                "expected_revision": initial, "source_id": "test", "source_name": "",
                "url": "https://vpn.example/sub?token=test-token",
            }))
            .unwrap();
        let imported = rt
            .complete_subscription_fetch(
                prep,
                Ok(subscription_download(CLIPBOARD_URI, "Panel title")),
            )
            .unwrap();
        assert_eq!(imported["compatible_count"], 1);
        assert_eq!(imported["incompatible_count"], 0);
        let source = rt.list_sources().pop().unwrap();
        assert_eq!(source.name, "Panel title");
        assert!(!source.subscription.manual_name);
        assert_eq!(source.subscription.update_interval_hours, Some(12));
        assert_eq!(
            source.subscription.support_url.as_deref(),
            Some("https://help.example/contact")
        );
        assert!(!serde_json::to_string(&source)
            .unwrap()
            .contains("test-token"));

        drop(rt);
        let mut rt = MobileRuntime::open(&dir, &dir).unwrap();
        assert_eq!(rt.list_sources()[0], source);
        let prepared = rt
            .prepare_refresh_all(&json!({ "expected_revision": rt.doc.revision.0 }))
            .unwrap();
        let no_cancel = RefreshCancellation::start(&json!({})).unwrap();
        let refreshed = rt
            .commit_refresh_all(
                prepared.expected_revision,
                vec![(
                    prepared.sources[0].clone(),
                    Ok(subscription_download(CLIPBOARD_URI, "New title")),
                )],
                &no_cancel,
            )
            .unwrap();
        assert_eq!(refreshed["refreshed"], 1);
        let source = rt.list_sources().pop().unwrap();
        assert_eq!(source.name, "New title");
        assert_eq!(
            source.subscription.profile_title.as_deref(),
            Some("New title")
        );
        assert_eq!(
            source.subscription.web_page_url.as_deref(),
            Some("https://account.example/")
        );
        assert_eq!(
            source.subscription.userinfo.as_ref().unwrap().total_bytes,
            4096
        );

        let mut stale = source.subscription.clone();
        stale.last_checked_at = Some(1);
        rt.save_subscription_check(&source.id, stale).unwrap();
        let revision = rt.doc.revision;
        let args = json!({ "expected_revision": revision.0, "source_id": source.id });
        let prep = rt.prepare_refresh_subscription(&args).unwrap();
        let error = ImportFailure::from(SubscriptionFetchError::Network {
            reason: "secret".into(),
        });
        assert!(rt.complete_subscription_fetch(prep, Err(error)).is_err());
        let failed = rt.list_sources().pop().unwrap();
        assert_eq!(failed.subscription.last_checked_at, Some(1));
        assert_eq!(failed.subscription.last_error.as_deref(), Some("network"));

        let prepared = rt.prepare_refresh_all(&args).unwrap();
        let repeated = rt
            .commit_refresh_all(
                prepared.expected_revision,
                vec![(
                    prepared.sources[0].clone(),
                    Ok(SubscriptionFetchOutcome::NotModified {
                        transport: FetchTransportUsed::Direct,
                        etag: Some("new-etag".into()),
                        metadata: SourceSubscriptionMetadata {
                            userinfo: Some(SubscriptionUserinfo { total_bytes: 8192, ..Default::default() }),
                            profile_title: Some("Title from 304".into()),
                            update_interval_hours: Some(24),
                            support_url: Some("https://help.example/new".into()),
                            ..Default::default()
                        },
                    }),
                )],
                &no_cancel,
            )
            .unwrap();
        assert_eq!(repeated["not_modified"], 1);
        assert_eq!(rt.doc.revision, revision.next());
        drop(rt);
        let mut rt = MobileRuntime::open(&dir, &dir).unwrap();
        let checked = rt.list_sources().pop().unwrap();
        assert_eq!(checked.updated_at, source.updated_at);
        assert!(checked.subscription.last_checked_at.unwrap() > 1);
        assert_eq!(checked.subscription.last_error, None);
        assert_eq!(checked.subscription.userinfo.unwrap().total_bytes, 8192);
        assert_eq!(checked.etag.as_deref(), Some("new-etag"));
        assert_eq!(checked.name, "Title from 304");
        assert_eq!(checked.subscription.update_interval_hours, Some(24));
        assert_eq!(checked.subscription.support_url.as_deref(), Some("https://help.example/new"));
        assert_eq!(checked.subscription.web_page_url, source.subscription.web_page_url);
        let prep = rt.prepare_replace_source_url(&json!({
            "expected_revision": rt.doc.revision.0, "source_id": source.id,
            "url": "https://www.new-provider.example/sub",
        })).unwrap();
        let mut outcome = subscription_download(CLIPBOARD_URI, "Unused");
        if let SubscriptionFetchOutcome::Downloaded { profile_title, .. } = &mut outcome {
            *profile_title = None;
        }
        rt.complete_subscription_fetch(prep, Ok(outcome)).unwrap();
        assert_eq!(rt.list_sources()[0].name, "new-provider.example");
        drop(rt);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn replacing_subscription_url_preserves_identity_and_ignores_failed_download() {
        let dir = std::env::temp_dir().join(format!(
            "umiray-subscription-manual-{}-{}", std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(),
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut rt = MobileRuntime::open(&dir, &dir).unwrap();
        let prep = rt.prepare_fetch_subscription_url(&json!({
            "expected_revision": rt.doc.revision.0, "source_id": "test", "source_name": "My name",
            "url": "https://vpn.example/first",
        })).unwrap();
        rt.complete_subscription_fetch(
            prep,
            Ok(subscription_download(CLIPBOARD_URI, "Provider name")),
        )
        .unwrap();
        let node_id = rt.doc.nodes[0].id.clone();
        rt.doc.nodes[0].favorite = true;
        rt.doc.sources[0].enabled = false;
        rt.persist(rt.doc.revision, "test settings").unwrap();
        drop(rt);
        let mut rt = MobileRuntime::open(&dir, &dir).unwrap();
        assert!(rt.subscription_metadata_for("test").manual_name);

        let args = json!({
            "expected_revision": rt.doc.revision.0, "source_id": "test", "url": "https://vpn.example/new",
        });
        let prep = rt.prepare_replace_source_url(&args).unwrap();
        assert_eq!(prep.etag, None);
        let failure = rt
            .complete_subscription_fetch(prep, Ok(subscription_download("<html>", "Ignored")))
            .unwrap_err();
        assert_eq!(failure.code, "unsupported_format");
        assert_eq!(
            rt.doc.sources[0].url.as_deref(),
            Some("https://vpn.example/first")
        );

        let prep = rt.prepare_replace_source_url(&args).unwrap();
        rt.complete_subscription_fetch(
            prep,
            Ok(subscription_download(CLIPBOARD_URI, "Replacement title")),
        )
        .unwrap();
        assert_eq!(
            rt.doc.sources[0].url.as_deref(),
            Some("https://vpn.example/new")
        );
        assert_eq!(rt.doc.sources[0].id, "test");
        assert_eq!(rt.doc.sources[0].name, "My name");
        assert!(!rt.doc.sources[0].enabled);
        assert_eq!(rt.doc.nodes[0].id, node_id);
        assert!(rt.doc.nodes[0].favorite);
        drop(rt);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn refresh_or_replacement_cannot_fall_back_to_another_subscription() {
        let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
        for (id, body, url) in [
            ("a", CLIPBOARD_URI, "https://a.example/old"),
            ("b", CLIPBOARD_URI_OTHER, "https://b.example/sub"),
        ] {
            let prep = rt.prepare_fetch_subscription_url(&json!({
                "expected_revision": rt.doc.revision.0, "source_id": id, "url": url,
            })).unwrap();
            rt.complete_subscription_fetch(prep, Ok(subscription_download(body, id))).unwrap();
        }
        let before = rt.store.load_profile().unwrap();
        let active = rt.compile_xray_config().unwrap();
        assert_eq!(rt.doc.nodes[0].source_id, "a");
        assert_eq!(active.active_node_id.as_deref(), Some(rt.doc.nodes[0].id.as_str()));
        let args = json!({
            "expected_revision": before.revision.0, "source_id": "a", "url": "https://a.example/new",
        });
        for prep in [
            rt.prepare_refresh_subscription(&args).unwrap(),
            rt.prepare_replace_source_url(&args).unwrap(),
        ] {
            let failure = rt.complete_subscription_fetch(
                prep, Ok(subscription_download(CLIPBOARD_URI_OTHER, "Changed")),
            ).unwrap_err();
            assert_eq!(failure.code, "active_node_removed");
            let stored = rt.store.load_profile().unwrap();
            assert_eq!(stored.revision, before.revision);
            assert_eq!(stored.nodes, before.nodes);
            assert_eq!(stored.sources, before.sources);
            assert_eq!(stored.active_connection(), before.active_connection());
            assert_eq!(rt.compile_xray_config().unwrap().config_json, active.config_json);
        }
    }

    #[test]
    fn lan_direct_compiles_on_fresh_legacy_and_explicit_mobile_profiles() {
        let dir = std::env::temp_dir().join(format!(
            "umiray-lan-routing-{}-{}", std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(),
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let assert_lan = |rt: &MobileRuntime| {
            assert!(rt.get_mobile_routing().lan_direct);
            let config: Value =
                serde_json::from_str(&rt.compile_xray_config().unwrap().config_json).unwrap();
            let rules = config["routing"]["rules"].as_array().unwrap();
            for cidr in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10"] {
                assert!(rules.iter().any(|rule| {
                    rule["ip"] == json!([cidr]) && rule["outboundTag"] == "umiray.direct"
                }), "missing LAN Direct for {cidr}");
            }
        };
        let mut rt = MobileRuntime::open(&dir, &dir).unwrap();
        rt.apply_parsed_subscription(
            rt.doc.revision, "a", "A".into(), None, CLIPBOARD_URI, None, None,
        ).unwrap();
        assert_lan(&rt);
        rt.doc.route_profiles[0].rules.retain(|rule| {
            matches!(&rule.matcher, RuleMatcher::Cidr { value, .. }
                if matches!(value.as_str(), "10.0.0.0/8" | "192.168.0.0/16"))
        });
        rt.persist(rt.doc.revision, "legacy LAN Direct").unwrap();
        drop(rt);

        let mut rt = MobileRuntime::open(&dir, &dir).unwrap();
        assert_lan(&rt);
        for lan_direct in [false, true] {
            rt.dispatch_inner("set_mobile_routing", &json!({
                "expected_revision": rt.doc.revision.0,
                "routing": {"lan_direct": lan_direct, "adblock": false, "ru_direct": false},
            }).to_string()).unwrap();
            assert_eq!(rt.get_mobile_routing().lan_direct, lan_direct);
        }
        assert_lan(&rt);
        drop(rt);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn import_reports_xray_incompatibility_and_safe_error_codes() {
        let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
        let rev = rt.doc.revision;
        let raw =
            "tuic://11111111-2222-3333-4444-555555555555:example-password@node.example:443#TUIC";
        let result = rt
            .dispatch_inner(
                "import_subscription",
                &clipboard_args(rev, "unsupported", raw),
            )
            .unwrap();
        assert_eq!(result["compatible_count"], 0);
        assert_eq!(result["incompatible_count"], 1);
        assert!(result["incompatibility_reasons"][0]
            .as_str()
            .unwrap()
            .contains("TUIC"));
        assert!(!result.to_string().contains("example-password"));

        let response = rt.dispatch_json(
            "import_subscription",
            &clipboard_args(rt.doc.revision, "invalid", "invalid-secret-payload"),
        );
        let value: Value = serde_json::from_str(&response).unwrap();
        assert_eq!(value["error_code"], "unsupported_format");
        assert!(!response.contains("invalid-secret-payload"));
    }

    #[test]
    fn clipboard_duplicate_url_fails_before_network_and_preserves_refresh() {
        let mut rt = MobileRuntime::open_in_memory(PathBuf::from("/tmp/nonexistent-rulesets"))
            .expect("open in memory");
        let url = "https://example.com/sub?token=clipboard-secret";
        rt.apply_parsed_subscription(
            rt.snapshot().revision,
            "saved",
            "Saved".to_string(),
            Some(url.to_string()),
            CLIPBOARD_URI,
            Some("etag-1".to_string()),
            None,
        )
        .unwrap();
        let revision = rt.snapshot().revision;
        let variant = " HTTPS://EXAMPLE.COM:443/sub?token=clipboard-secret#label ";
        assert_eq!(
            preview_clipboard(&mut rt, variant),
            json!({ "kind": "url", "added": 0, "existing": 1 })
        );
        let duplicate = json!({
            "expected_revision": revision.0, "source_id": "new", "source_name": "New", "url": variant,
        });
        assert_eq!(
            rt.dispatch_inner("fetch_subscription_url", &duplicate.to_string()).unwrap_err(),
            "эта подписка уже добавлена"
        );
        assert_eq!(rt.store.current_revision().unwrap(), revision);
        assert_eq!(rt.doc.sources.len(), 1);
        let mut update = duplicate;
        update["source_id"] = json!("saved");
        assert!(rt.prepare_fetch_subscription_url(&update).is_ok());
        let refresh = rt.prepare_refresh_subscription(&update).unwrap();
        assert_eq!(refresh.url, url);
        assert_eq!(refresh.etag.as_deref(), Some("etag-1"));
    }

    #[test]
    fn mobile_runtime_imports_xhttp_and_tracks_connection() {
        let mut rt = MobileRuntime::open_in_memory(PathBuf::from("/tmp/nonexistent-rulesets"))
            .expect("open in memory");
        let snap = rt.snapshot();
        assert_eq!(snap.active_engine, EngineKind::Xray);
        assert!(!snap.mcp_enabled);

        let import_res: Value = serde_json::from_str(&rt.dispatch_json(
            "import_subscription",
            &json!({
                "expected_revision": snap.revision.0,
                "source_id": "src-test",
                "source_name": "Test Sub",
                "raw_payload": "vless://11111111-2222-3333-4444-555555555555@example.invalid:443?security=reality&sni=front.invalid&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd&type=xhttp&mode=stream-one&path=%2Fprobe%3Fkey%3Ddemo#Finland-1"
            }).to_string(),
        )).unwrap();
        assert_eq!(import_res["ok"], true, "{import_res}");
        assert_eq!(import_res["data"]["nodes_count"], 1);

        let compiled_res: Value =
            serde_json::from_str(&rt.dispatch_json("compile_xray_config", "{}")).unwrap();
        assert_eq!(compiled_res["ok"], true, "{compiled_res}");
        let data = &compiled_res["data"];
        assert_eq!(data["full_profile"], false);
        assert_eq!(data["active_node_tag"], format!("node_{}", rt.doc.nodes[0].id));
        let cfg: Value = serde_json::from_str(data["config_json"].as_str().unwrap()).unwrap();
        assert!(cfg.get("inbounds").is_none());
        assert!(cfg.get("dns").is_none());
        assert_eq!(cfg["outbounds"][0]["protocol"], "blackhole");
        let outbound = &cfg["outbounds"][2];
        assert_eq!(outbound["protocol"], "vless");
        assert_eq!(outbound["settings"]["encryption"], "none");
        assert!(outbound["settings"].get("vnext").is_none());
        assert_eq!(outbound["streamSettings"]["network"], "xhttp");
        assert_eq!(outbound["streamSettings"]["xhttpSettings"]["path"], "/probe?key=demo");
        assert_eq!(outbound["streamSettings"]["xhttpSettings"]["mode"], "stream-one");
        assert_eq!(outbound["streamSettings"]["realitySettings"]["serverName"], "front.invalid");
        assert_eq!(outbound["streamSettings"]["realitySettings"]["shortId"], "abcd");
        assert_eq!(rt.build_smart_node_descriptors().len(), 1);
        assert!(rt.build_smart_node_descriptors()[0].compatible);

        let preview = rt.dispatch_json("preview_config", "{}");
        assert!(!preview.contains("front.invalid"));
        assert!(!preview.contains("key=demo"));
        assert!(!preview.contains("11111111-2222-3333-4444-555555555555"));

        let state_res: Value = serde_json::from_str(&rt.dispatch_json(
            "set_connection_state",
            &json!({
                "connection": {
                    "state": "connected",
                    "engine": "xray",
                    "pid": 1,
                    "mixed_port": 2080,
                    "config_sha256": data["config_sha256"],
                    "rulesets_materialized": false
                }
            }).to_string(),
        )).unwrap();
        assert_eq!(state_res["ok"], true);
        assert_eq!(state_res["data"]["connection"]["state"], "connected");
    }

    #[test]
    fn mobile_runtime_direct_keeps_selected_smart_target_and_splits_local_sets() {
        let dir = std::env::temp_dir().join(format!(
            "umiray-t028-routing-{}-{}",
            std::process::id(),
            UNIX_EPOCH.elapsed().unwrap().as_nanos(),
        ));
        std::fs::create_dir(&dir).unwrap();
        let mut rt = MobileRuntime::open_in_memory(dir.clone()).unwrap();
        let payload = "\
vless://11111111-2222-3333-4444-555555555550@node0.invalid:443?security=tls&type=ws&path=%2Ftunnel&host=front.invalid#Node0
\
vless://11111111-2222-3333-4444-555555555551@node1.invalid:443?security=tls&type=tcp#Node1NoSni
\
vless://11111111-2222-3333-4444-555555555552@node2.invalid:80?security=none&type=tcp#Node2Plain";
        let imported: Value = serde_json::from_str(&rt.dispatch_json(
            "import_subscription",
            &json!({
                "expected_revision": rt.snapshot().revision.0,
                "source_id": "src-test",
                "source_name": "Test",
                "raw_payload": payload
            }).to_string(),
        )).unwrap();
        assert_eq!(imported["ok"], true, "{imported}");
        let nodes = rt.list_nodes();
        assert_eq!(nodes.len(), 3);
        assert!(!serde_json::to_string(&nodes).unwrap().contains("node0.invalid"));
        let selected = rt.dispatch_inner("select_target", &json!({
            "expected_revision": rt.snapshot().revision.0,
            "target": {"kind": "node", "node_id": nodes[1].id},
        }).to_string());
        assert!(selected.is_ok());
        let set = rt.dispatch_inner("set_mobile_routing", &json!({
            "expected_revision": rt.snapshot().revision.0,
            "routing": {
                "adblock": true, "ru_direct": false, "lan_direct": true, "default_direct": true,
                "categories": {"games": "smart"},
            }
        }).to_string()).unwrap();
        assert_eq!(set["routing"]["categories"]["games"], "smart");

        assert!(rt.compile_xray_config().err().unwrap().contains("category-ads-all"));
        std::fs::write(dir.join("geosite:category-ads-all.json"), r#"{"domain":["domain:ads.invalid"],"ip":[]}"#).unwrap();
        std::fs::write(dir.join("qd:games.json"), r#"{"domain":["domain:game.invalid"],"ip":["192.0.2.0/24","2001:db8::/32"]}"#).unwrap();

        let boot_dom = rt.dispatch_inner("internal_bootstrap_domain", "{}").unwrap();
        assert_eq!(boot_dom["domain"], "node1.invalid");
        let compiled = rt.compile_xray_config().expect("compile");
        assert!(compiled.adblock_enabled);
        assert!(compiled.default_direct);
        assert_eq!(compiled.active_node_tag, Some(format!("node_{}", nodes[1].id)));
        let cfg: Value = serde_json::from_str(&compiled.config_json).unwrap();
        let groups = cfg["routing"]["balancers"].as_array().unwrap();
        let selected_tag = format!("umiray.SESSION.node.{}", nodes[1].id);
        assert_eq!(groups.len(), 2);
        for (group, tag) in groups.iter().zip(["umiray.SESSION.live", "umiray.SESSION.probe"]) {
            assert_eq!(group["tag"], tag);
            assert_eq!(group["fallbackTag"], selected_tag);
            assert_eq!(group["selector"], json!(["umiray.SESSION.node."]));
        }
        let by_id = |id: &str| cfg["outbounds"].as_array().unwrap().iter()
            .find(|outbound| outbound["tag"] == format!("umiray.SESSION.node.{id}")).unwrap();
        let ws = &by_id(&nodes[0].id)["streamSettings"];
        assert_eq!(ws["network"], "ws");
        assert_eq!(ws["wsSettings"]["path"], "/tunnel");
        assert_eq!(ws["wsSettings"]["host"], "front.invalid");
        assert_eq!(ws["security"], "tls");
        let no_sni = &by_id(&nodes[1].id)["streamSettings"];
        assert_eq!(no_sni["security"], "tls");
        assert!(no_sni["tlsSettings"].get("serverName").is_none());
        assert_eq!(by_id(&nodes[2].id)["streamSettings"]["security"], "none");

        let rules = cfg["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["outboundTag"], "umiray.block");
        assert_eq!(rules[0]["domain"], json!(["domain:ads.invalid"]));
        for cidr in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10"] {
            assert!(rules.iter().any(|rule| {
                rule["outboundTag"] == "umiray.direct" && rule["ip"] == json!([cidr])
            }), "{cidr} is missing from LAN Direct");
        }
        let game_domain = rules.iter().find(|r| r["domain"] == json!(["domain:game.invalid"])).unwrap();
        let game_ip = rules.iter().find(|r| r["ip"] == json!(["192.0.2.0/24","2001:db8::/32"])).unwrap();
        assert_eq!(game_domain["balancerTag"], "umiray.SESSION.live");
        assert_eq!(game_ip["balancerTag"], "umiray.SESSION.live");
        assert!(game_domain.get("ip").is_none());
        assert!(game_ip.get("domain").is_none());
        assert_eq!(rules.last().unwrap()["outboundTag"], "umiray.direct");
        assert_eq!(rules.last().unwrap()["network"], "tcp,udp");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn incompatible_nodes_stay_visible_and_do_not_enter_smart() {
        let mut rt = MobileRuntime::open_in_memory(PathBuf::from("/tmp/nonexistent-rulesets")).unwrap();
        let payload = "\
tuic://11111111-2222-3333-4444-555555555550@test.invalid:443#TUIC
\
vless://11111111-2222-3333-4444-555555555551@test.invalid:443?security=tls&type=http#Legacy
\
vless://11111111-2222-3333-4444-555555555552@test.invalid:443?security=tls&type=httpupgrade#HTTPUpgrade";
        let prep = rt.prepare_fetch_subscription_url(&json!({
            "expected_revision": rt.doc.revision.0,
            "source_id": "src-test",
            "url": "https://provider.example/sub",
        })).unwrap();
        let result = rt.complete_subscription_fetch(prep, Ok(subscription_download(payload, "Test"))).unwrap();
        assert_eq!(result["compatible_count"], 1);
        assert_eq!(result["incompatible_count"], 2);
        let listed = rt.dispatch_inner("list_nodes", "{}").unwrap();
        let listed = listed.as_array().unwrap();
        assert_eq!(listed.len(), 3);
        let reason = |i: usize| listed[i]["incompatibility_reason"].as_str().unwrap_or("");
        assert!(reason(0).contains("TUIC"));
        assert!(reason(1).contains("HTTP/2"));
        assert!(listed[2]["incompatibility_reason"].is_null());
        let smart = rt.build_smart_node_descriptors();
        assert!(!smart[0].compatible);
        assert!(!smart[1].compatible);
        assert!(smart[2].compatible);
        let compiled = rt.compile_xray_config().expect("choose the first compatible Xray node");
        assert_eq!(compiled.active_node_id.as_deref(), listed[2]["id"].as_str());
    }

    #[test]
    fn t025_ambiguous_legacy_vless_refuses_silent_cleartext_compile() {
        let mut rt = MobileRuntime::open_in_memory(PathBuf::from("/tmp/nonexistent-rulesets"))
            .expect("open in memory");
        let rev = rt.snapshot().revision.0;
        let imp: Value = serde_json::from_str(&rt.dispatch_json(
            "import_subscription",
            &json!({
                "expected_revision": rev,
                "source_id": "src-ambig",
                "source_name": "Ambig",
                "source_url": null,
                "raw_payload": "vless://11111111-2222-3333-4444-555555555559@legacy.example.com:443?type=tcp#LegacyNoSecurity",
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(imp["ok"], true, "{imp}");
        rt.compile_xray_config().expect_err("must reject ambiguous TLS");
        let listed = rt.dispatch_inner("list_nodes", "{}").unwrap();
        let err = listed[0]["incompatibility_reason"].as_str().unwrap();
        assert!(
            err.contains("явный режим защиты") || err.contains("TLS"),
            "unexpected error: {err}"
        );
    }

    fn smart_profile() -> MobileRuntime {
        smart_profile_with_extra_node(false)
    }

    fn smart_profile_with_extra_node(extra_node: bool) -> MobileRuntime {
        let mut rt = MobileRuntime::open_in_memory(PathBuf::from("/tmp/nonexistent-rulesets")).unwrap();
        let mut args = json!({
            "expected_revision": rt.snapshot().revision.0,
            "source_id": "s1", "source_name": "S1",
            "raw_payload": concat!(
                "vless://11111111-2222-3333-4444-555555555551@a.example:443?security=tls#A\n",
                "vless://11111111-2222-3333-4444-555555555552@b.example:443?security=tls#B",
            )
        });
        if extra_node {
            args["raw_payload"] = json!(format!("{}\nvless://11111111-2222-3333-4444-555555555553@c.example:443?security=tls#C",
                args["raw_payload"].as_str().unwrap()));
        }
        rt.dispatch_inner("import_subscription", &args.to_string()).unwrap();
        rt
    }

    #[test]
    fn t029_lte_catalog_override_and_settings_apply_at_the_same_profile_revision() {
        let mut rt = smart_profile();
        let node_id = rt.doc.nodes[0].id.clone();
        let regular_id = rt.doc.nodes[1].id.clone();
        let doc_revision = rt.doc.revision;
        smart_event(&mut rt, json!({"type": "network_changed", "network": {
            "kind": "wifi", "generation": 1, "key": "wifi:test", "validated": true
        }}));

        let settings = rt.dispatch_inner("smart_set_settings", &json!({"settings": {
            "lte_filter": {"policy": "cellular_only", "keywords": ["A"], "match_source_name": false}
        }}).to_string()).unwrap();
        assert_eq!(rt.doc.revision, doc_revision);
        assert_eq!(settings["state"]["excluded_lte_count"], 1);
        let rows = rt.dispatch_inner("list_nodes", "{}").unwrap();
        assert_eq!(rows[0]["is_lte"], true);
        assert_eq!(rows[0]["lte_override"], Value::Null);
        assert_eq!(rows[0]["lte_source"], "keyword");
        assert_eq!(rows[0]["lte_matched_keyword"], "a");
        assert_eq!(rows[1]["lte_source"], "none");
        let (targets, throttled) = rt.prepare_ping_targets(&[]);
        assert_eq!(throttled, 0);
        assert_eq!(targets.into_iter().map(|target| target.0).collect::<Vec<_>>(), vec![regular_id]);
        for op in ["ping_nodes", "internal_ping_cold_warm"] {
            let args = json!({"node_ids": [node_id], "network_kind": "cellular"});
            let response = rt.dispatch_inner(op, &args.to_string()).unwrap();
            let results = if op == "ping_nodes" { &response["results"] } else { &response };
            assert_eq!(results, &json!([]));
        }

        let override_node = |rt: &mut MobileRuntime, classification: Value| {
            rt.dispatch_inner("set_node_lte_override", &json!({
                "node_id": node_id, "lte_override": classification,
            }).to_string()).unwrap()
        };
        let response = override_node(&mut rt, json!("regular"));
        assert_eq!(response["ok"], true);
        assert_eq!(response["revision"], rt.doc.revision.0);
        let saved = rt.store.load_profile().unwrap();
        assert_eq!(saved.nodes[0].override_cfg.as_ref().unwrap().lte_classification,
            Some(LteNodeOverride::Regular));
        assert_eq!(rt.list_nodes()[0].lte_source, LteClassificationSource::ManualRegular);
        assert!(!rt.list_nodes()[0].is_lte);
        assert_eq!(rt.dispatch_inner("smart_get_state", "{}").unwrap()["excluded_lte_count"], 0);
        override_node(&mut rt, Value::Null);
        assert!(rt.store.load_profile().unwrap().nodes[0].override_cfg.is_none());
        assert_eq!(rt.list_nodes()[0].lte_source, LteClassificationSource::Keyword);
        assert_eq!(rt.dispatch_inner("smart_get_state", "{}").unwrap()["excluded_lte_count"], 1);
    }

    #[test]
    fn t029_direct_speed_targets_exclude_lte_under_active_policy() {
        let mut rt = smart_profile();
        let lte_id = rt.doc.nodes[0].id.clone();
        let regular_id = rt.doc.nodes[1].id.clone();
        let ids = [lte_id.clone(), regular_id.clone()];
        smart_event(&mut rt, json!({"type": "network_changed", "network": {
            "kind": "cellular", "generation": 1, "key": "cell:test", "validated": true
        }}));
        for policy in ["cellular_only", "always_exclude", "off"] {
            rt.dispatch_inner(
                "smart_set_settings",
                &json!({"settings": {"lte_filter": {
                    "policy": policy, "keywords": ["a"]
                }}})
                .to_string(),
            )
            .unwrap();
            let targets = rt.prepare_speed_targets(&ids);
            let expected = if policy == "off" {
                vec![
                    (lte_id.clone(), "a.example".to_owned(), 443),
                    (regular_id.clone(), "b.example".to_owned(), 443),
                ]
            } else {
                let args = json!({"node_ids": [lte_id]}).to_string();
                assert_eq!(
                    rt.dispatch_inner("measure_nodes_speed", &args).unwrap(),
                    json!([])
                );
                vec![(regular_id.clone(), "b.example".to_owned(), 443)]
            };
            assert_eq!(targets, expected);
        }
    }

    #[test]
    fn t029_bootstrap_selects_allowed_node_without_persisting_before_verification() {
        let mut rt = smart_profile();
        let (lte, regular) = (rt.doc.nodes[0].id.clone(), rt.doc.nodes[1].id.clone());
        rt.save_target(rt.doc.revision, Some(RuleAction::Node { node_id: lte.clone() })).unwrap();
        let revision = rt.doc.revision;
        let settings = |rt: &mut MobileRuntime, auto_switch, keywords| {
            rt.dispatch_inner("smart_set_settings", &json!({"settings": {
                "auto_switch_enabled": auto_switch,
                "lte_filter": {"policy": "cellular_only", "keywords": keywords}
            }}).to_string()).unwrap()
        };
        settings(&mut rt, true, json!(["a"]));
        let boot = |rt: &mut MobileRuntime, kind| {
            rt.dispatch_inner("internal_smart_bootstrap_target", &json!({"network_kind": kind}).to_string())
        };
        let wifi = boot(&mut rt, "wifi").unwrap();
        assert_eq!(wifi["active_node_id"], regular);
        assert_eq!(wifi["bootstrap_expected_revision"], revision.0);
        let compiled: Value = serde_json::from_str(wifi["config_json"].as_str().unwrap()).unwrap();
        for balancer in compiled["routing"]["balancers"].as_array().unwrap() {
            assert_eq!(balancer["fallbackTag"], format!("umiray.SESSION.node.{regular}"));
        }
        assert_eq!(boot(&mut rt, "cellular").unwrap()["active_node_id"], lte);
        assert_eq!(rt.doc.revision, revision);
        assert_eq!(rt.active_node_id().unwrap(), lte);
        settings(&mut rt, false, json!(["a"]));
        assert_eq!(boot(&mut rt, "wifi").unwrap_err(), NODE_SELECTION_REQUIRED);
        settings(&mut rt, true, json!(["a", "b"]));
        assert_eq!(boot(&mut rt, "wifi").unwrap_err(), NO_ELIGIBLE_NODES);
        smart_event(&mut rt, json!({"type": "manual_mode_changed", "manual_mode": true}));
        assert_eq!(boot(&mut rt, "wifi").unwrap()["active_node_id"], lte);
        smart_event(&mut rt, json!({"type": "manual_mode_changed", "manual_mode": false}));
        settings(&mut rt, true, json!(["a"]));
        let confirmed = rt.dispatch_inner("internal_smart_confirm_bootstrap_target", &json!({
            "node_id": regular, "network_kind": "wifi", "expected_revision": revision.0,
        }).to_string()).unwrap();
        assert_eq!(confirmed["revision"], revision.next().0);
        assert_eq!(rt.active_node_id().unwrap(), regular);
    }

    #[test]
    fn t029_bootstrap_excludes_lte_full_profile_when_always_exclude_or_wifi() {
        let mut rt = smart_profile();
        let regular = rt.doc.nodes[1].id.clone();
        let full_json = json!({
            "remarks": "LTE белые списки",
            "outbounds": [
                {
                    "tag": "edge",
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "lte-prof.invalid", "port": 443, "users": [{"id": "11111111-2222-3333-4444-555555555555", "encryption": "none"}]}]},
                    "streamSettings": {"network": "xhttp", "security": "tls", "xhttpSettings": {"path": "/lte", "mode": "auto"}}
                },
                {"tag": "direct", "protocol": "freedom"}
            ],
            "routing": {
                "balancers": [{"tag": "pool", "selector": ["edge"], "strategy": {"type": "leastPing"}}],
                "rules": [{"network": "tcp,udp", "balancerTag": "pool"}]
            },
            "observatory": {"subjectSelector": ["edge"], "probeURL": "https://lte-prof.invalid", "probeInterval": "30s"}
        });
        rt.dispatch_inner(
            "import_subscription",
            &json!({
                "expected_revision": rt.doc.revision.0,
                "source_id": "src-full-lte",
                "source_name": "FullSub",
                "raw_payload": full_json.to_string(),
            })
            .to_string(),
        )
        .unwrap();
        let lte_profile = rt
            .doc
            .nodes
            .iter()
            .find(|n| n.protocol.protocol == "xray-profile")
            .unwrap()
            .id
            .clone();
        rt.save_target(
            rt.doc.revision,
            Some(RuleAction::Node {
                node_id: lte_profile.clone(),
            }),
        )
        .unwrap();
        let revision = rt.doc.revision;
        let set_policy = |rt: &mut MobileRuntime, policy: &str, auto_switch: bool| {
            rt.dispatch_inner(
                "smart_set_settings",
                &json!({"settings": {
                    "auto_switch_enabled": auto_switch,
                    "lte_filter": {"policy": policy}
                }})
                .to_string(),
            )
            .unwrap()
        };
        let boot = |rt: &mut MobileRuntime, kind: &str| {
            rt.dispatch_inner(
                "internal_smart_bootstrap_target",
                &json!({"network_kind": kind}).to_string(),
            )
        };

        // AlwaysExclude: must never connect to LTE full profile on Wi-Fi OR Cellular.
        set_policy(&mut rt, "always_exclude", true);
        for kind in ["wifi", "cellular"] {
            let compiled = boot(&mut rt, kind).unwrap();
            assert_eq!(compiled["full_profile"], false, "kind={kind}");
            assert_ne!(compiled["active_node_id"], lte_profile, "kind={kind}");
            assert_eq!(compiled["bootstrap_expected_revision"], revision.0, "kind={kind}");
        }

        // CellularOnly: excluded on Wi-Fi, allowed on Cellular.
        set_policy(&mut rt, "cellular_only", true);
        let wifi = boot(&mut rt, "wifi").unwrap();
        assert_eq!(wifi["full_profile"], false);
        assert_ne!(wifi["active_node_id"], lte_profile);
        let cell = boot(&mut rt, "cellular").unwrap();
        assert_eq!(cell["full_profile"], true);
        assert_eq!(cell["active_node_id"], lte_profile);

        // auto_switch_enabled=false must ask user instead of silently connecting to LTE profile.
        set_policy(&mut rt, "always_exclude", false);
        assert_eq!(boot(&mut rt, "wifi").unwrap_err(), NODE_SELECTION_REQUIRED);

        // Manual mode keeps explicit LTE full profile allowed.
        smart_event(&mut rt, json!({"type": "manual_mode_changed", "manual_mode": true}));
        let manual = boot(&mut rt, "wifi").unwrap();
        assert_eq!(manual["full_profile"], true);
        assert_eq!(manual["active_node_id"], lte_profile);

        // Confirming bootstrap target switches active_target away from LTE full profile.
        smart_event(&mut rt, json!({"type": "manual_mode_changed", "manual_mode": false}));
        set_policy(&mut rt, "always_exclude", true);
        let confirmed = rt
            .dispatch_inner(
                "internal_smart_confirm_bootstrap_target",
                &json!({
                    "node_id": regular,
                    "network_kind": "wifi",
                    "expected_revision": revision.0,
                })
                .to_string(),
            )
            .unwrap();
        assert_eq!(confirmed["revision"], revision.next().0);
        assert_eq!(rt.active_node_id().unwrap(), regular);
    }

    #[test]
    fn t029_bidirectional_bootstrap_no_eligible_nodes_and_delete_source_compatibility() {
        let mut rt = MobileRuntime::open_in_memory(PathBuf::from("/tmp/nonexistent-rulesets"))
            .expect("open in memory");
        // 1) Only an excluded LTE full profile -> no_eligible_nodes = true
        let lte_full = json!({
            "remarks": "LTE белые списки",
            "outbounds": [
                {
                    "tag": "edge",
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "lte-only.invalid", "port": 443, "users": [{"id": "11111111-2222-3333-4444-555555555555", "encryption": "none"}]}]},
                    "streamSettings": {"network": "xhttp", "security": "tls", "xhttpSettings": {"path": "/lte", "mode": "auto"}}
                },
                {"tag": "direct", "protocol": "freedom"}
            ],
            "routing": {
                "balancers": [{"tag": "pool", "selector": ["edge"], "strategy": {"type": "leastPing"}}],
                "rules": [{"network": "tcp,udp", "balancerTag": "pool"}]
            },
            "observatory": {"subjectSelector": ["edge"], "probeURL": "https://lte-only.invalid", "probeInterval": "30s"}
        });
        rt.dispatch_inner(
            "import_subscription",
            &json!({
                "expected_revision": rt.doc.revision.0,
                "source_id": "src-lte-full",
                "source_name": "LteFull",
                "raw_payload": lte_full.to_string(),
            })
            .to_string(),
        )
        .unwrap();
        rt.dispatch_inner(
            "smart_set_settings",
            &json!({"settings": {"lte_filter": {"policy": "always_exclude"}}}).to_string(),
        )
        .unwrap();
        assert_eq!(
            rt.dispatch_inner("smart_get_state", "{}").unwrap()["no_eligible_nodes"],
            true
        );

        // 2) Add a managed LTE node + a regular full profile -> managed LTE bootstraps to regular full profile,
        // and no_eligible_nodes becomes false.
        rt.dispatch_inner(
            "import_subscription",
            &json!({
                "expected_revision": rt.doc.revision.0,
                "source_id": "src-managed-lte",
                "source_name": "ManagedLte",
                "raw_payload": "trojan://pw@lte-managed.invalid:443#LTE-Managed",
            })
            .to_string(),
        )
        .unwrap();
        let regular_full = json!({
            "remarks": "Sweden Full",
            "outbounds": [
                {
                    "tag": "edge",
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "se-full.invalid", "port": 443, "users": [{"id": "11111111-2222-3333-4444-555555555556", "encryption": "none"}]}]},
                    "streamSettings": {"network": "xhttp", "security": "tls", "xhttpSettings": {"path": "/se", "mode": "auto"}}
                },
                {"tag": "direct", "protocol": "freedom"}
            ],
            "routing": {
                "balancers": [{"tag": "pool", "selector": ["edge"], "strategy": {"type": "leastPing"}}],
                "rules": [{"network": "tcp,udp", "balancerTag": "pool"}]
            },
            "observatory": {"subjectSelector": ["edge"], "probeURL": "https://se-full.invalid", "probeInterval": "30s"}
        });
        rt.dispatch_inner(
            "import_subscription",
            &json!({
                "expected_revision": rt.doc.revision.0,
                "source_id": "src-reg-full",
                "source_name": "RegFull",
                "raw_payload": regular_full.to_string(),
            })
            .to_string(),
        )
        .unwrap();
        let managed_lte_id = rt
            .doc
            .nodes
            .iter()
            .find(|n| n.source_id == "src-managed-lte")
            .unwrap()
            .id
            .clone();
        let reg_full_id = rt
            .doc
            .nodes
            .iter()
            .find(|n| n.source_id == "src-reg-full")
            .unwrap()
            .id
            .clone();
        rt.save_target(
            rt.doc.revision,
            Some(RuleAction::Node {
                node_id: managed_lte_id.clone(),
            }),
        )
        .unwrap();
        assert_eq!(
            rt.dispatch_inner("smart_get_state", "{}").unwrap()["no_eligible_nodes"],
            false
        );
        let compiled = rt
            .dispatch_inner(
                "internal_smart_bootstrap_target",
                &json!({"network_kind": "wifi"}).to_string(),
            )
            .unwrap();
        assert_eq!(compiled["full_profile"], true);
        assert_eq!(compiled["active_node_id"], reg_full_id);

        // With auto_switch_enabled=false, must return NODE_SELECTION_REQUIRED (not NO_ELIGIBLE_NODES).
        rt.dispatch_inner(
            "smart_set_settings",
            &json!({"settings": {"auto_switch_enabled": false, "lte_filter": {"policy": "always_exclude"}}}).to_string(),
        )
        .unwrap();
        assert_eq!(
            rt.dispatch_inner(
                "internal_smart_bootstrap_target",
                &json!({"network_kind": "wifi"}).to_string(),
            )
            .unwrap_err(),
            NODE_SELECTION_REQUIRED
        );

        // 3) delete_source skips incompatible TUIC and LTE, choosing compatible regular VLESS.
        let mut rt2 = MobileRuntime::open_in_memory(PathBuf::from("/tmp/nonexistent-rulesets"))
            .expect("open in memory");
        rt2.dispatch_inner(
            "smart_set_settings",
            &json!({"settings": {"lte_filter": {"policy": "always_exclude"}}}).to_string(),
        )
        .unwrap();
        rt2.dispatch_inner(
            "import_subscription",
            &json!({
                "expected_revision": rt2.doc.revision.0,
                "source_id": "src-active",
                "source_name": "Active",
                "raw_payload": "trojan://pw@active.invalid:443#Germany-Active",
            })
            .to_string(),
        )
        .unwrap();
        rt2.dispatch_inner(
            "import_subscription",
            &json!({
                "expected_revision": rt2.doc.revision.0,
                "source_id": "src-rest",
                "source_name": "Rest",
                "raw_payload": "\
trojan://pw@lte.invalid:443#LTE-Node\n\
tuic://11111111-2222-3333-4444-555555555555:pw@tuic.invalid:443#Regular-TUIC\n\
trojan://pw@reg.invalid:443#Finland-Regular",
            })
            .to_string(),
        )
        .unwrap();
        let finland_id = rt2
            .doc
            .nodes
            .iter()
            .find(|n| n.display_name == "Finland-Regular")
            .unwrap()
            .id
            .clone();
        rt2.dispatch_inner(
            "delete_source",
            &json!({
                "expected_revision": rt2.doc.revision.0,
                "source_id": "src-active",
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(rt2.active_node_id().unwrap(), finland_id);
    }

    #[test]
    fn t027_revision_tracks_effective_protocol_and_credentials_not_label() {
        let rt = smart_profile();
        let mut node = rt.doc.nodes[0].clone();
        let rev = MobileRuntime::node_param_revision;
        let original = rev(&node);
        node.display_name = "LTE alternate".into();
        assert_eq!(original, rev(&node));
        assert!(!MobileRuntime::is_ru_node_name(&node.display_name));
        node.protocol.alpn.push("h2".into());
        let alpn = rev(&node);
        assert_ne!(original, alpn);
        node.protocol.utls_fingerprint = Some("chrome".into());
        let fp = rev(&node);
        assert_ne!(fp, alpn);
        node.protocol.secrets.insert("uuid".into(), "changed".into());
        assert_ne!(fp, rev(&node));
    }

    fn smart_event(rt: &mut MobileRuntime, event: Value) -> Value {
        rt.dispatch_inner("smart_dispatch_event", &json!({ "event": event }).to_string()).unwrap()
    }

    #[test]
    fn t027_comparison_accounts_without_switch_or_ranking() {
        let mut rt = smart_profile();
        let active = rt.active_node_id().unwrap();
        let revision = rt.snapshot().revision.0;
        smart_event(&mut rt, json!({"type":"network_changed",
            "network":{"kind":"cellular","generation":1,"validated":true}}));
        smart_event(&mut rt, json!({"type":"vpn_connected", "session_gen":1,
            "active_node_id":active, "profile_revision":revision}));
        let before = rt.dispatch_inner("smart_get_state", "{}").unwrap();
        let op = "internal_smart_reserve_comparison";
        assert!(rt.dispatch_inner(op, r#"{"service":"custom"}"#).is_err());
        assert_eq!(rt.dispatch_inner(op, r#"{"service":"telegram"}"#).unwrap(), true);
        let after = rt.dispatch_inner("smart_get_state", "{}").unwrap();
        assert_eq!(after["bytes_spent_hour"], 131_072);
        for key in ["ranked_nodes", "active_node_id", "run_id", "phase"] {
            assert_eq!(before[key], after[key]);
        }
        assert_eq!(rt.snapshot().revision.0, revision);
    }

    #[test]
    fn t027_compact_traffic_reply_preserves_commands_and_full_state() {
        let mut rt = smart_profile();
        let active = rt.active_node_id().unwrap();
        let revision = rt.snapshot().revision.0;
        smart_event(&mut rt, json!({"type":"network_changed",
            "network":{"kind":"cellular","generation":1,"validated":true}}));
        smart_event(&mut rt, json!({"type":"vpn_connected", "session_gen":1,
            "active_node_id":active, "profile_revision":revision}));
        for i in 1..=3 {
            let input = json!({"event":{"type":"traffic_sample","counters":{
                "rx_bytes":0, "tx_bytes":900*i, "active_connections":1}},
                "commands_only":true, "now_ms":i*5000});
            let out = rt.dispatch_inner("smart_dispatch_event", &input.to_string()).unwrap();
            assert!(out.get("state").is_none());
            assert_eq!(out["commands"].as_array().unwrap().iter()
                .any(|c| c["type"] == "run_probe"), i == 3);
        }
        let state = rt.dispatch_inner("smart_get_state", "{}").unwrap();
        assert_eq!(state["ranked_nodes"].as_array().unwrap().len(), 2);
        let out = smart_event(&mut rt, json!({"type":"traffic_sample",
            "counters":{"rx_bytes":1,"tx_bytes":3000}}));
        assert!(out.get("state").is_some());
    }

    // Вместо прямого вызова автомата передаём исполнителю те же JSON-команды, что на Android.
    fn ready_to_commit(rt: &mut MobileRuntime) -> Value {
        switch_command_at(rt, "persist_selected_node")
    }

    fn switch_command_at(rt: &mut MobileRuntime, stop_at: &str) -> Value {
        let active = rt.active_node_id().unwrap();
        let revision = rt.snapshot().revision.0;
        smart_event(rt, json!({"type": "network_changed",
            "network": {"kind": "wifi", "generation": 1, "validated": true}}));
        smart_event(rt, json!({"type": "vpn_connected", "session_gen": 1,
            "active_node_id": active, "profile_revision": revision}));
        let mut reply = smart_event(rt, json!({"type":"start_selection","trigger":"initial-verify-failed"}));
        for expected in ["run_probe", "run_probe", "apply_outbound", "verify_active_route", "persist_selected_node"] {
            let cmd = reply["commands"].as_array().unwrap().iter()
                .find(|cmd| cmd["type"] == expected).unwrap_or_else(|| panic!("{expected}: {reply}"));
            assert_ne!(cmd["node_id"], active);
            if expected == stop_at {
                return cmd.clone();
            }
            if expected == "apply_outbound" {
                assert_eq!(rt.dispatch_inner("internal_smart_can_apply", &cmd.to_string()).unwrap(), true);
                reply = smart_event(rt, json!({"type":"switch_applied", "node_id":cmd["node_id"],
                    "run_id":cmd["run_id"], "success":true}));
                continue;
            }
            reply = smart_event(rt, successful_transfer_event(cmd));
        }
        panic!("unknown switch phase: {stop_at}");
    }

    fn successful_transfer_event(cmd: &Value) -> Value {
        assert!(cmd["node_revision"].is_string());
        let mut obs = cmd.clone();
        obs["verified"] = json!(true);
        obs["http_status"] = json!(200);
        obs["elapsed_ms"] = json!(900);
        obs["max_idle_ms"] = json!(150);
        obs["target_bytes"] = json!(65536);
        obs["bytes_read"] = json!(65536);
        if cmd["type"] == "verify_active_route" {
            obs["target"] = json!({"kind":"verify-active-route"});
            json!({"type":"post_switch_verify_result","run_id":cmd["run_id"],
                "node_id":cmd["node_id"],"observation":obs})
        } else {
            json!({"type":"probe_result","observation":obs})
        }
    }

    #[test]
    fn t027_manual_target_survives_late_switch_commands() {
        for phase in ["apply_outbound", "verify_active_route", "persist_selected_node"] {
            let mut rt = smart_profile_with_extra_node(true);
            let original = rt.active_node_id().unwrap();
            let pending = switch_command_at(&mut rt, phase);
            let chosen = rt.doc.nodes.iter()
                .find(|node| node.id != original && pending["node_id"] != node.id)
                .unwrap().id.clone();
            let select = json!({"expected_revision": rt.doc.revision.0,
                "target": {"kind":"node", "node_id":chosen}});
            rt.dispatch_inner("select_target", &select.to_string()).unwrap();
            let revision = rt.doc.revision.0;
            let manual = smart_event(&mut rt, json!({"type":"manual_node_selected",
                "node_id":chosen, "profile_revision":revision}));
            assert_eq!(manual["state"]["active_node_id"], chosen);
            let rollback = manual["commands"].as_array().unwrap().iter()
                .find(|cmd| cmd["type"] == "rollback_outbound").unwrap();
            assert_eq!(rollback["to_node_id"], chosen);
            assert_eq!(rollback["expected_revision"], revision);
            assert_eq!(rt.dispatch_inner("internal_smart_can_rollback", &rollback.to_string()).unwrap(), true);
            let late_event = match phase {
                "apply_outbound" => json!({"type":"switch_applied", "node_id":pending["node_id"],
                    "run_id":pending["run_id"], "success":true}),
                "verify_active_route" => successful_transfer_event(&pending),
                _ => json!({"type":"persist_result", "node_id":pending["node_id"],
                    "run_id":pending["run_id"], "success":true, "new_revision":revision + 1}),
            };
            let late = smart_event(&mut rt, late_event);
            assert_eq!(late["commands"], json!([]));
            assert_eq!(late["state"]["active_node_id"], chosen);
            if phase == "apply_outbound" {
                assert_eq!(rt.dispatch_inner("internal_smart_can_apply", &pending.to_string()).unwrap(), false);
            }
            assert!(rt.dispatch_inner("internal_smart_persist", &json!({
                "run_id":pending["run_id"], "node_id":pending["node_id"],
                "expected_revision":revision
            }).to_string()).is_err());
            let restored = smart_event(&mut rt, json!({"type":"rollback_result",
                "run_id":rollback["run_id"], "restored_node_id":chosen, "success":true}));
            assert_eq!(restored["state"]["last_decision"]["kind"], "rolled-back");
            assert_eq!(restored["state"]["active_node_id"], chosen);
            assert_eq!(rt.active_node_id().as_deref(), Some(chosen.as_str()));
            assert_eq!(rt.doc.revision.0, revision);
            assert_eq!(rt.store.load_profile().unwrap(), rt.doc);
        }
    }

    #[test]
    fn t027_ffi_commit_is_atomic_rejects_replay_cancellation_and_changed_profile() {
        let mut rt = smart_profile();
        let cmd = ready_to_commit(&mut rt);
        let result = rt.dispatch_inner("internal_smart_persist", &cmd.to_string()).unwrap();
        assert_eq!(result["state"]["last_decision"]["kind"], "switched");
        assert_eq!(result["state"]["active_node_id"], cmd["node_id"]);
        assert_eq!(result["revision"], rt.doc.revision.0);
        assert_eq!(rt.store.load_profile().unwrap(), rt.doc);
        assert!(rt.dispatch_inner("internal_smart_persist", &cmd.to_string()).is_err());

        for manual in [true, false] {
            let mut rt = smart_profile();
            let cmd = ready_to_commit(&mut rt);
            let active = rt.active_node_id();
            if manual {
                let cancel = smart_event(&mut rt, json!({"type":"manual_mode_changed","manual_mode":true}));
                let rollback = cancel["commands"].as_array().unwrap().iter()
                    .find(|cmd| cmd["type"] == "rollback_outbound").unwrap();
                assert_eq!(rt.dispatch_inner("internal_smart_can_rollback", &rollback.to_string()).unwrap(), true);
            } else {
                rt.persist(rt.doc.revision, "other_change").unwrap();
                let state = rt.dispatch_inner("smart_get_state", "{}").unwrap();
                assert_eq!(state["phase"], "persisting_switch");
            }
            assert!(rt.dispatch_inner("internal_smart_persist", &cmd.to_string()).is_err());
            assert_eq!(rt.active_node_id(), active);
            if !manual {
                let result = smart_event(&mut rt, json!({"type":"persist_result", "run_id":cmd["run_id"],
                    "node_id":cmd["node_id"], "success":false,"revision_conflict":true}));
                assert!(result["commands"].as_array().unwrap().iter()
                    .any(|c| c["type"] == "rollback_outbound"));
            }
        }
    }

    #[test]
    fn t027_expired_commit_is_rejected_without_a_timer_tick() {
        let mut rt = smart_profile();
        let cmd = ready_to_commit(&mut rt);
        let before = rt.doc.clone();
        rt.monotonic_origin -= std::time::Duration::from_secs(30);
        assert!(rt.dispatch_inner("internal_smart_persist", &cmd.to_string()).is_err());
        assert_eq!(rt.store.load_profile().unwrap(), before);
        let result = smart_event(&mut rt, json!({
            "type":"persist_result", "run_id":cmd["run_id"], "node_id":cmd["node_id"],
            "success":false, "revision_conflict":false
        }));
        assert_eq!(result["commands"][0]["type"], "rollback_outbound");
    }

    #[test]
    fn t027_smart_ffi_persists_check_depth_defaults_legacy_and_runs_shadow_compare() {
        let dir = std::env::temp_dir().join(format!(
            "umiray-smart-ffi-test-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        // Legacy smart_settings.json without check_depth
        std::fs::write(
            dir.join("smart_settings.json"),
            r#"{"auto_check_enabled":true,"interval_min":15,"auto_switch_enabled":false,"check_telegram":true}"#,
        )
        .unwrap();

        {
            let mut rt = MobileRuntime::open(&dir, &dir).expect("open on disk");
            let loaded: Value =
                serde_json::from_str(&rt.dispatch_json("smart_get_settings", "{}")).unwrap();
            assert_eq!(loaded["ok"], true);
            assert_eq!(loaded["data"]["check_depth"], "auto");
            assert_eq!(loaded["data"]["interval_min"], 15);
            assert_eq!(loaded["data"]["auto_switch_enabled"], false);

            let manual = json!({"event": {"type": "manual_mode_changed", "manual_mode": true}});
            rt.dispatch_inner("smart_dispatch_event", &manual.to_string()).unwrap();

            // Persist check_depth = "always"
            let mut next = loaded["data"].clone();
            next["check_depth"] = json!("always");
            let saved: Value = serde_json::from_str(
                &rt.dispatch_json("smart_set_settings", &json!({"settings": next}).to_string()),
            )
            .unwrap();
            assert_eq!(saved["ok"], true);
            assert_eq!(saved["data"]["settings"]["check_depth"], "always");
        }

        // Reopen runtime -> check_depth = "always" preserved!
        {
            let mut rt = MobileRuntime::open(&dir, &dir).expect("reopen on disk");
            let loaded: Value =
                serde_json::from_str(&rt.dispatch_json("smart_get_settings", "{}")).unwrap();
            assert_eq!(loaded["data"]["check_depth"], "always");
            assert_eq!(loaded["data"]["interval_min"], 15);

            assert_eq!(rt.dispatch_inner("smart_get_state", "{}").unwrap()["manual_mode"], true);

            // Import two nodes & verify network/depth transitions via FFI
            let rev = rt.snapshot().revision.0;
            let _ = rt.dispatch_json(
                "import_subscription",
                &json!({
                    "expected_revision": rev,
                    "source_id": "s1",
                    "source_name": "S1",
                    "source_url": null,
                    "raw_payload": "\
vless://11111111-2222-3333-4444-555555555551@n1.example.com:443?security=tls&sni=n1.example.com&type=tcp#DE-1\n\
vless://11111111-2222-3333-4444-555555555552@n2.example.com:443?security=tls&sni=n2.example.com&type=tcp#FI-2"
                })
                .to_string(),
            );
            let nodes = rt.list_nodes();
            let ev_res: Value = serde_json::from_str(
                &rt.dispatch_json(
                    "smart_dispatch_event",
                    &json!({
                        "now_ms": 1000,
                        "event": {
                            "type": "network_changed",
                            "network": {
                                "kind": "wifi",
                                "generation": 1,
                                "key": "wifi:wlan0:test",
                                "validated": true,
                                "metered": false
                            }
                        }
                    })
                    .to_string(),
                ),
            )
            .unwrap();
            assert_eq!(ev_res["ok"], true, "{ev_res}");
            // Because check_depth == "always", Wi-Fi gets "enhanced"
            assert_eq!(ev_res["data"]["state"]["effective_depth"], "enhanced");

            // Shadow comparison via FFI does not expose servers or switch active node
            let shadow: Value = serde_json::from_str(
                &rt.dispatch_json(
                    "smart_shadow_compare",
                    &json!({
                        "now_ms": 2000,
                        "network_gen": 1,
                        "depth": "basic",
                        "observations": [
                            {
                                "session_gen": 1, "network_gen": 1, "run_id": 1,
                                "node_id": nodes[0].id, "node_revision": rt.build_smart_node_descriptors()[0].revision,
                                "attempt": 1, "target": {"kind": "transfer64-k"},
                                "verified": true, "http_status": 200, "bytes_read": 16384, "target_bytes": 65536,
                                "elapsed_ms": 6000, "max_idle_ms": 5000
                            },
                            {
                                "session_gen": 1, "network_gen": 1, "run_id": 1,
                                "node_id": nodes[1].id, "node_revision": rt.build_smart_node_descriptors()[1].revision,
                                "attempt": 1, "target": {"kind": "transfer64-k"},
                                "verified": true, "http_status": 200, "bytes_read": 65536, "target_bytes": 65536,
                                "elapsed_ms": 900, "max_idle_ms": 30
                            }
                        ],
                        "legacy_snapshots": [
                            {"node_id": nodes[0].id, "is_ru": false, "ping_ms": 40, "services_passed": 2, "services_total": 2, "legacy_speed_mbps": null},
                            {"node_id": nodes[1].id, "is_ru": false, "ping_ms": 180, "services_passed": 2, "services_total": 2, "legacy_speed_mbps": null}
                        ]
                    })
                    .to_string(),
                ),
            )
            .unwrap();
            assert_eq!(shadow["ok"], true, "{shadow}");
            assert_eq!(shadow["data"]["legacy_startup_pick"], nodes[0].id);
            assert_eq!(shadow["data"]["smart_pick"], nodes[1].id);
            assert_eq!(shadow["data"]["legacy_false_admission"], true);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
