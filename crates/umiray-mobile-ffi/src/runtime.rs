//! Единый мобильный runtime профиля Umiray поверх `umiray-core` (D-013, D-016, T-018).
//!
//! Владеет локальной SQLite-базой (`StorageCipher::Plaintext`, `allowBackup="false"`),
//! общим компилятором `sing-box 1.14+`, загрузчиком подписок и пресетами маршрутов.
//! Вызывается через JNI из Kotlin `UmirayVpnService` (без WebView) и `UmirayAndroidPlugin` (Tauri UI).

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use umiray_core::compiler::ruleset::RuleSetCatalog;
use umiray_core::compiler::{compile_profile, CompileOptions};
use umiray_core::crypto::{BackupKdfParams, StorageCipher};
use umiray_core::domain::{
    DnsAuthority, DnsPolicy, EngineKind, ProfileDocument, Revision, RouteProfile, Rule, RuleAction,
    RuleMatcher, Source, SourceKind, SubscriptionUserinfo,
};
use umiray_core::parser::{
    compute_node_fingerprint, parse_untrusted_payload, reconcile_source_nodes, ParsedNode,
};
use umiray_core::presets::{build_builtin_route_profile, builtin_presets, BuiltinPresetInfo};
use umiray_core::redaction::RedactedProtocolConfig;
use umiray_core::settings::{
    compute_effective_overrides, validate_advanced_settings, validate_vpn_settings,
    AdvancedEngineSettings, DnsMode, InterceptMode, SettingsBundle, VpnSettings,
};
use umiray_core::smart::{
    compare_shadow, EffectiveCheckDepth, LegacyCandidateSnapshot, NodeDescriptor, ProbeObservation,
    SmartCommand, SmartEngine, SmartEvent, SmartSettings,
};
use umiray_core::storage::ProfileStore;
use umiray_core::subscription::{
    default_device_headers, fetch_subscription_auto_with_options, is_valid_hwid,
    FetchTransportUsed, SubscriptionDeviceHeaders, SubscriptionFetchOutcome,
};
use umiray_core::verify::sha256_hex;
use umiray_core::view::{
    ConnectionState, NodePingResult, RedactedNodeView, RedactedSourceView, ServiceSnapshot,
};
use url::Url;

const MAX_PING_BATCH: usize = 24;
const MAX_CLIPBOARD_BYTES: usize = 512 * 1024;
const PING_TIMEOUT: Duration = Duration::from_millis(1800);
const DEFAULT_ANDROID_MIXED_PORT: u16 = 2080;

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
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeSpeedResult {
    pub node_id: String,
    pub latency_ms: Option<u32>,
    pub speed_mbps: Option<f32>,
    pub error: Option<String>,
}

#[derive(Default, Deserialize, Serialize)]
struct StoredSmartSettings {
    #[serde(default)]
    manual_mode: bool,
    #[serde(flatten)]
    settings: SmartSettings,
}

pub struct MobileRuntime {
    store: ProfileStore,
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
    monotonic_origin: Instant,
}

#[derive(Debug, Serialize)]
struct SubscriptionRefreshResult {
    snapshot: ServiceSnapshot,
    not_modified: bool,
    added: usize,
    updated: usize,
    removed: usize,
    transport: FetchTransportUsed,
    userinfo: Option<SubscriptionUserinfo>,
}

#[derive(Debug, Serialize)]
struct RefreshAllResult {
    snapshot: ServiceSnapshot,
    refreshed: usize,
    not_modified: usize,
    failed: Vec<String>,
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
pub struct CompiledSingBoxPayload {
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
}

#[derive(Debug, Clone)]
pub(crate) struct PreparedSubscriptionFetch {
    pub expected_revision: Revision,
    pub source_id: String,
    pub source_name: String,
    pub url: String,
    pub etag: Option<String>,
    pub active_proxy_port: Option<u16>,
    pub proxy_auth: Option<(String, String)>,
    pub device_headers: SubscriptionDeviceHeaders,
}

#[derive(Debug, Clone)]
pub(crate) struct PreparedRefreshAll {
    pub expected_revision: Revision,
    pub sources: Vec<(String, String, String, Option<String>)>,
    pub active_proxy_port: Option<u16>,
    pub proxy_auth: Option<(String, String)>,
    pub device_headers: SubscriptionDeviceHeaders,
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
        data_dir
            .and_then(|d| std::fs::read(d.join("smart_settings.json")).ok())
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default()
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

    fn is_singbox_compatible(proto: &str, transport: Option<&str>) -> bool {
        let p = proto.to_ascii_lowercase();
        let tr = transport.unwrap_or("").to_ascii_lowercase();
        if tr == "xhttp" {
            return false;
        }
        !matches!(p.as_str(), "amneziawg" | "qd" | "snell" | "mieru" | "ssr")
    }

    fn node_param_revision(node: &umiray_core::domain::Node) -> u64 {
        // Хешируем все эффективные поля, включая смену учётных данных.
        // В команду исполнителя попадает только непрозрачная ревизия.
        let encoded = serde_json::to_vec(&(node.effective_protocol(), &node.dialer_node_id))
            .expect("ProtocolConfig contains only JSON-compatible fields");
        let hex = sha256_hex(&encoded);
        u64::from_str_radix(&hex[..16], 16).expect("SHA-256 hex prefix")
    }

    fn build_smart_node_descriptors(&self) -> Vec<NodeDescriptor> {
        self.doc
            .nodes
            .iter()
            .map(|n| {
                let eff = n.effective_protocol();
                NodeDescriptor {
                    id: n.id.clone(),
                    revision: Self::node_param_revision(n),
                    is_ru: Self::is_ru_node_name(n.effective_display_name()),
                    compatible: Self::is_singbox_compatible(
                        &eff.protocol,
                        eff.transport.as_deref(),
                    ),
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
        let mut runtime = Self {
            store,
            doc,
            data_dir,
            rulesets_dir,
            connection: ConnectionState::Disconnected,
            session_proxy_auth: None,
            default_device: default_device_headers(),
            custom_hwid,
            smart: SmartEngine::new(smart_settings.settings.normalized()),
            synced_smart_revision: None,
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

    /// Гарантирует мобильные инварианты D-013: единственное ядро `sing-box`, режим `TUN`, без MCP/KillSwitch ПК.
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
            if conn.engine != EngineKind::SingBox {
                conn.engine = EngineKind::SingBox;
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
        self.doc
            .nodes
            .iter()
            .map(|n| {
                let effective = n.effective_protocol();
                RedactedNodeView {
                    id: n.id.clone(),
                    source_id: n.source_id.clone(),
                    display_name: n.display_name.clone(),
                    favorite: n.favorite,
                    protocol: RedactedProtocolConfig::from(&effective),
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
            })
            .collect()
    }

    fn partition_clipboard_nodes(&self, raw: &str) -> Option<(Vec<ParsedNode>, usize)> {
        if raw.len() > MAX_CLIPBOARD_BYTES {
            return None;
        }
        let mut nodes = parse_untrusted_payload(raw).ok()?.nodes;
        if nodes.is_empty() {
            return None;
        }

        let known: BTreeSet<_> = self
            .doc
            .nodes
            .iter()
            .map(|node| {
                node.external_key
                    .clone()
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
        let (nodes, existing) = self.partition_clipboard_nodes(raw)
            .ok_or("в буфере обмена не найдено поддерживаемых узлов")?;
        let added = nodes.len();
        if added > 0 {
            if self.doc.sources.iter().any(|source| source.id == source_id) {
                return Err("источник с таким идентификатором уже существует".into());
            }
            self.save_parsed_subscription(expected, source_id, source_name, None, &nodes, None)
                .map_err(|_| "не удалось сохранить узлы из буфера обмена")?;
        }
        Ok(json!({ "snapshot": self.snapshot(), "added": added, "existing": existing }))
    }

    fn apply_parsed_subscription(
        &mut self,
        expected: Revision,
        source_id: String,
        source_name: String,
        source_url: Option<String>,
        raw_payload: &str,
        etag: Option<String>,
    ) -> Result<(usize, usize, usize), String> {
        let parsed = parse_untrusted_payload(raw_payload)
            .map_err(|e| format!("ошибка разбора подписки: {e}"))?;
        if parsed.nodes.is_empty() {
            return Err("в подписке не найдено ни одного поддерживаемого узла".to_string());
        }

        self.save_parsed_subscription(
            expected,
            source_id,
            source_name,
            source_url,
            &parsed.nodes,
            etag,
        )
    }

    fn save_parsed_subscription(
        &mut self,
        expected: Revision,
        source_id: String,
        source_name: String,
        source_url: Option<String>,
        nodes: &[ParsedNode],
        etag: Option<String>,
    ) -> Result<(usize, usize, usize), String> {
        let mut next_doc = self.doc.clone();
        let kind = if source_url.as_deref().is_some_and(|u| !u.trim().is_empty()) {
            SourceKind::SubscriptionUrl
        } else {
            SourceKind::LocalManual
        };

        if let Some(src) = next_doc.sources.iter_mut().find(|s| s.id == source_id) {
            if !source_name.trim().is_empty() {
                src.name = source_name;
            }
            if source_url.is_some() {
                src.url = source_url;
            }
            src.updated_at = Some(now_unix());
            if etag.is_some() {
                src.etag = etag;
            }
        } else {
            next_doc.sources.push(Source {
                id: source_id.clone(),
                name: if source_name.trim().is_empty() {
                    source_id.clone()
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
        let existing_source_nodes: Vec<_> = next_doc
            .nodes
            .iter()
            .filter(|n| n.source_id == source_id)
            .cloned()
            .collect();
        let plan = reconcile_source_nodes(
            &source_id,
            &existing_source_nodes,
            nodes,
            active_node_id.as_deref(),
        );
        let removed_count = plan.removed_ids.len();
        next_doc.nodes.retain(|n| n.source_id != source_id);
        next_doc.nodes.extend(plan.resulting_nodes);

        let active_id = next_doc.active_connection_id.clone();
        if let Some(conn) = next_doc
            .connection_profiles
            .iter_mut()
            .find(|c| c.id == active_id)
        {
            let target_valid = match &conn.active_target {
                Some(RuleAction::Node { node_id }) => {
                    next_doc.nodes.iter().any(|n| n.id == *node_id)
                }
                Some(RuleAction::Group { group_id }) => {
                    next_doc.groups.iter().any(|g| g.id == *group_id)
                }
                Some(RuleAction::Direct) => true,
                _ => false,
            };
            if !target_valid {
                if let Some(first_node) = next_doc.nodes.first() {
                    conn.active_target = Some(RuleAction::Node {
                        node_id: first_node.id.clone(),
                    });
                }
            }
        }

        let next_revision = self
            .store
            .save_profile(expected, next_doc.clone(), "android", "import_subscription")
            .map_err(|error| error.to_string())?;
        next_doc.revision = next_revision;
        self.doc = next_doc;
        Ok((plan.added_count, plan.updated_count, removed_count))
    }

    pub fn compile_singbox_config(&self) -> Result<CompiledSingBoxPayload, String> {
        if self.doc.nodes.is_empty() {
            return Err("нет импортированных узлов — добавьте подписку или конфиг".to_string());
        }

        let catalog = RuleSetCatalog::default().with_base_dir(&self.rulesets_dir);
        let rulesets_materialized = catalog
            .iter()
            .all(|spec| Path::new(&spec.singbox_path).is_file());

        let opts = CompileOptions {
            engine_override: Some(EngineKind::SingBox),
            mixed_port_override: None,
            enable_tun_override: Some(true),
            android_libbox: true,
            ruleset_catalog: catalog,
        };

        let compiled = compile_profile(&self.doc, &opts)
            .map_err(|e| format!("не удалось скомпилировать конфиг sing-box: {e}"))?;
        let mixed_port = self
            .doc
            .active_connection()
            .map(|c| c.vpn_settings.mixed_port)
            .filter(|&p| p > 0)
            .unwrap_or(DEFAULT_ANDROID_MIXED_PORT);
        let config_sha256 = sha256_hex(compiled.rendered.as_bytes());
        let active_node_label = self.active_target_label();
        let adblock_enabled = self
            .doc
            .active_connection()
            .map(|c| c.vpn_settings.adblock_enabled)
            .unwrap_or(false);
        let default_direct = self.get_mobile_routing().default_direct;
        let parsed_cfg: Value = serde_json::from_str(&compiled.rendered).unwrap_or(Value::Null);
        let active_node_tag = parsed_cfg
            .get("outbounds")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .find(|o| o.get("tag").and_then(Value::as_str) == Some("smart_auto"))
            })
            .and_then(|o| o.get("default"))
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let active_node_id = active_node_tag
            .as_deref()
            .and_then(|t| t.strip_prefix("node_"))
            .map(ToString::to_string)
            .or_else(|| {
                self.doc
                    .active_connection()
                    .and_then(|c| match &c.active_target {
                        Some(RuleAction::Node { node_id }) => Some(node_id.clone()),
                        _ => None,
                    })
            });

        Ok(CompiledSingBoxPayload {
            config_json: compiled.rendered,
            config_sha256,
            mixed_port,
            rulesets_materialized,
            active_node_label,
            active_node_revision: self.doc.nodes.iter()
                .find(|node| Some(&node.id) == active_node_id.as_ref())
                .map(|node| Self::node_param_revision(node).to_string()),
            active_node_id,
            active_node_tag,
            adblock_enabled,
            default_direct,
        })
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

    pub(crate) fn prepare_ping_targets(&self, node_ids: &[String]) -> (Vec<(String, String, u16)>, usize) {
        let targets: Vec<(String, String, u16)> = self
            .doc
            .nodes
            .iter()
            .filter(|n| node_ids.is_empty() || node_ids.iter().any(|id| id == &n.id))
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
        self.doc
            .nodes
            .iter()
            .filter(|n| node_ids.iter().any(|id| id == &n.id))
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

    pub(crate) fn prepare_fetch_subscription_url(
        &self,
        args: &Value,
    ) -> Result<PreparedSubscriptionFetch, String> {
        #[derive(Deserialize)]
        struct Args {
            expected_revision: u64,
            source_id: String,
            source_name: String,
            url: String,
        }
        let a: Args = serde_json::from_value(args.clone()).map_err(|e| e.to_string())?;
        let rev = self.check_revision(a.expected_revision)?;
        let url = a.url.trim();
        if !self.doc.sources.iter().any(|source| source.id == a.source_id)
            && normalized_subscription_url(url).is_some_and(|url| self.has_subscription_url(&url))
        {
            return Err("эта подписка уже добавлена".into());
        }
        Ok(PreparedSubscriptionFetch {
            expected_revision: rev,
            source_id: a.source_id,
            source_name: a.source_name,
            url: url.to_owned(),
            etag: None,
            active_proxy_port: self.active_proxy_port(),
            proxy_auth: self.active_proxy_auth(),
            device_headers: self.effective_device_headers(),
        })
    }

    pub(crate) fn prepare_refresh_subscription(
        &self,
        args: &Value,
    ) -> Result<PreparedSubscriptionFetch, String> {
        #[derive(Deserialize)]
        struct Args {
            expected_revision: u64,
            source_id: String,
        }
        let a: Args = serde_json::from_value(args.clone()).map_err(|e| e.to_string())?;
        let rev = self.check_revision(a.expected_revision)?;
        let src = self
            .doc
            .sources
            .iter()
            .find(|s| s.id == a.source_id)
            .cloned()
            .ok_or_else(|| format!("источник «{}» не найден", a.source_id))?;
        let url = src
            .url
            .clone()
            .filter(|u| !u.trim().is_empty())
            .ok_or_else(|| "у этого источника нет URL подписки".to_string())?;
        Ok(PreparedSubscriptionFetch {
            expected_revision: rev,
            source_id: src.id,
            source_name: src.name,
            url,
            etag: src.etag,
            active_proxy_port: self.active_proxy_port(),
            proxy_auth: self.active_proxy_auth(),
            device_headers: self.effective_device_headers(),
        })
    }

    pub(crate) fn commit_subscription_fetch(
        &mut self,
        prep: PreparedSubscriptionFetch,
        outcome: SubscriptionFetchOutcome,
    ) -> Result<Value, String> {
        // Повторно сверяем ревизию перед записью после завершения сетевого I/O вне mutex!
        let rev = self.check_revision(prep.expected_revision.0)?;
        match outcome {
            SubscriptionFetchOutcome::NotModified { transport, .. } => {
                let res = SubscriptionRefreshResult {
                    snapshot: self.snapshot(),
                    not_modified: true,
                    added: 0,
                    updated: 0,
                    removed: 0,
                    transport,
                    userinfo: None,
                };
                serde_json::to_value(res).map_err(|e| e.to_string())
            }
            SubscriptionFetchOutcome::Downloaded {
                transport,
                body,
                etag,
                userinfo,
                profile_title,
                ..
            } => {
                let effective_name = if prep.source_name.trim().is_empty() {
                    profile_title.unwrap_or_else(|| prep.source_id.clone())
                } else {
                    prep.source_name
                };
                let (added, updated, removed) = self.apply_parsed_subscription(
                    rev,
                    prep.source_id,
                    effective_name,
                    Some(prep.url),
                    &body,
                    etag,
                )?;
                let res = SubscriptionRefreshResult {
                    snapshot: self.snapshot(),
                    not_modified: false,
                    added,
                    updated,
                    removed,
                    transport,
                    userinfo,
                };
                serde_json::to_value(res).map_err(|e| e.to_string())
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
        let sources: Vec<_> = self
            .doc
            .sources
            .iter()
            .filter_map(|s| {
                let url = s.url.clone().filter(|u| !u.trim().is_empty())?;
                if !s.enabled {
                    return None;
                }
                Some((s.id.clone(), s.name.clone(), url, s.etag.clone()))
            })
            .collect();
        Ok(PreparedRefreshAll {
            expected_revision: rev,
            sources,
            active_proxy_port: self.active_proxy_port(),
            proxy_auth: self.active_proxy_auth(),
            device_headers: self.effective_device_headers(),
        })
    }

    pub(crate) fn commit_refresh_all(
        &mut self,
        expected_revision: Revision,
        fetched: Vec<(String, String, String, Result<SubscriptionFetchOutcome, String>)>,
    ) -> Result<Value, String> {
        self.check_revision(expected_revision.0)?;
        let mut refreshed = 0usize;
        let mut not_modified = 0usize;
        let mut failed = Vec::new();
        for (src_id, src_name, url, outcome) in fetched {
            match outcome {
                Ok(SubscriptionFetchOutcome::NotModified { .. }) => {
                    not_modified += 1;
                }
                Ok(SubscriptionFetchOutcome::Downloaded { body, etag, .. }) => {
                    let cur_rev = self.doc.revision;
                    if let Err(e) = self.apply_parsed_subscription(
                        cur_rev,
                        src_id,
                        src_name.clone(),
                        Some(url),
                        &body,
                        etag,
                    ) {
                        failed.push(format!("{src_name}: {e}"));
                    } else {
                        refreshed += 1;
                    }
                }
                Err(e) => failed.push(format!("{src_name}: {e}")),
            }
        }
        let res = RefreshAllResult {
            snapshot: self.snapshot(),
            refreshed,
            not_modified,
            failed,
        };
        serde_json::to_value(res).map_err(|e| e.to_string())
    }

    fn active_target_label(&self) -> String {
        let Some(target) = self
            .doc
            .active_connection()
            .and_then(|c| c.active_target.as_ref())
        else {
            return "AUTO".to_string();
        };
        match target {
            RuleAction::Direct => "DIRECT".to_string(),
            RuleAction::Block => "BLOCK".to_string(),
            RuleAction::Group { group_id } => self
                .doc
                .groups
                .iter()
                .find(|g| g.id == *group_id)
                .map(|g| g.name.clone())
                .unwrap_or_else(|| "AUTO".to_string()),
            RuleAction::Node { node_id } => self
                .doc
                .nodes
                .iter()
                .find(|n| n.id == *node_id)
                .map(|n| n.display_name.clone())
                .unwrap_or_else(|| node_id.clone()),
        }
    }

    fn ping_nodes_impl(&self, node_ids: &[String]) -> NodesPingResult {
        let targets: Vec<(String, String, u16)> = self
            .doc
            .nodes
            .iter()
            .filter(|n| node_ids.is_empty() || node_ids.iter().any(|id| id == &n.id))
            .map(|n| {
                let eff = n.effective_protocol();
                (n.id.clone(), eff.server, eff.port)
            })
            .collect();

        let throttled = targets.len().saturating_sub(MAX_PING_BATCH);
        let batch: Vec<_> = targets.into_iter().take(MAX_PING_BATCH).collect();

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

        NodesPingResult { results, throttled }
    }

    /// Быстрый конвейерный замер качества канала по отобранным узлам (2 TCP-пробы + стабильность).
    fn measure_nodes_speed_impl(&self, node_ids: &[String]) -> Vec<NodeSpeedResult> {
        let targets: Vec<(String, String, u16)> = self
            .doc
            .nodes
            .iter()
            .filter(|n| node_ids.iter().any(|id| id == &n.id))
            .take(8)
            .map(|n| {
                let eff = n.effective_protocol();
                (n.id.clone(), eff.server, eff.port)
            })
            .collect();

        std::thread::scope(|s| {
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
                        // Оценка пропускной способности по модели BDP (окно ~512 КиБ / RTT с учётом джиттера)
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
        })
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
                matches!(&r.matcher, RuleMatcher::Cidr { value, .. } if value == "192.168.0.0/16")
            });
            lan_direct = has_lan || rp.rules.is_empty();

            for r in &rp.rules {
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
        }
    }

    fn apply_mobile_routing(
        &mut self,
        expected: Revision,
        state: MobileRoutingState,
    ) -> Result<(ServiceSnapshot, MobileRoutingState), String> {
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
            rules.push(Rule {
                id: "mob-lan-10".to_string(),
                matcher: RuleMatcher::Cidr {
                    value: "10.0.0.0/8".to_string(),
                    no_resolve: true,
                },
                action: RuleAction::Direct,
                only_engines: None,
            });
            rules.push(Rule {
                id: "mob-lan-192".to_string(),
                matcher: RuleMatcher::Cidr {
                    value: "192.168.0.0/16".to_string(),
                    no_resolve: true,
                },
                action: RuleAction::Direct,
                only_engines: None,
            });
        }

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

        if let Some(existing) = self
            .doc
            .route_profiles
            .iter_mut()
            .find(|r| r.id == profile_id)
        {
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
            conn.route_profile_id = profile_id;
            conn.vpn_settings.adblock_enabled = state.adblock;
        }

        self.persist(expected, "set_mobile_routing")?;
        Ok((self.snapshot(), self.get_mobile_routing()))
    }

    pub fn dispatch_json(&mut self, op: &str, args_json: &str) -> String {
        match self.dispatch_inner(op, args_json) {
            Ok(v) => ok_json(v),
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
            "initial_snapshot" => Ok(serde_json::to_value(self.snapshot()).map_err(|e| e.to_string())?),
            "list_nodes" => Ok(serde_json::to_value(self.list_nodes()).map_err(|e| e.to_string())?),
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
                let a: Args = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let rev = self.check_revision(a.expected_revision)?;
                self.apply_parsed_subscription(
                    rev,
                    a.source_id,
                    a.source_name,
                    a.source_url,
                    &a.raw_payload,
                    None,
                )?;
                Ok(serde_json::to_value(self.snapshot()).map_err(|e| e.to_string())?)
            }
            "fetch_subscription_url" => {
                let prep = self.prepare_fetch_subscription_url(&args)?;
                let auth_ref = prep
                    .proxy_auth
                    .as_ref()
                    .map(|(u, p)| (u.as_str(), p.as_str()));
                let outcome = fetch_subscription_auto_with_options(
                    &prep.url,
                    prep.etag.as_deref(),
                    prep.active_proxy_port,
                    auth_ref,
                    Some(&prep.device_headers),
                )
                .map_err(|e| e.to_string())?;
                self.commit_subscription_fetch(prep, outcome)
            }
            "refresh_subscription" => {
                let prep = self.prepare_refresh_subscription(&args)?;
                let auth_ref = prep
                    .proxy_auth
                    .as_ref()
                    .map(|(u, p)| (u.as_str(), p.as_str()));
                let outcome = fetch_subscription_auto_with_options(
                    &prep.url,
                    prep.etag.as_deref(),
                    prep.active_proxy_port,
                    auth_ref,
                    Some(&prep.device_headers),
                )
                .map_err(|e| e.to_string())?;
                self.commit_subscription_fetch(prep, outcome)
            }
            "refresh_all_subscriptions" => {
                let prep = self.prepare_refresh_all(&args)?;
                let auth_ref = prep
                    .proxy_auth
                    .as_ref()
                    .map(|(u, p)| (u.as_str(), p.as_str()));
                let mut fetched = Vec::with_capacity(prep.sources.len());
                for (id, name, url, etag) in prep.sources {
                    let res = fetch_subscription_auto_with_options(
                        &url,
                        etag.as_deref(),
                        prep.active_proxy_port,
                        auth_ref,
                        Some(&prep.device_headers),
                    )
                    .map_err(|e| e.to_string());
                    fetched.push((id, name, url, res));
                }
                self.commit_refresh_all(prep.expected_revision, fetched)
            }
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
                if let Some(conn) = next
                    .connection_profiles
                    .iter_mut()
                    .find(|c| c.id == active_id)
                {
                    if let Some(RuleAction::Node { node_id }) = &conn.active_target {
                        if !next.nodes.iter().any(|n| n.id == *node_id) {
                            conn.active_target = next.nodes.first().map(|n| RuleAction::Node {
                                node_id: n.id.clone(),
                            });
                        }
                    }
                }
                self.doc = next;
                self.persist(rev, "delete_source")?;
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
                let res = self.ping_nodes_impl(&a.node_ids);
                Ok(serde_json::to_value(res).map_err(|e| e.to_string())?)
            }
            "measure_nodes_speed" => {
                #[derive(Deserialize)]
                struct Args {
                    #[serde(default)]
                    node_ids: Vec<String>,
                }
                let a: Args = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let res = self.measure_nodes_speed_impl(&a.node_ids);
                Ok(serde_json::to_value(res).map_err(|e| e.to_string())?)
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
                if Self::normalize_for_android(&mut self.doc) {
                    let cur = self.doc.revision;
                    self.persist(cur, "android_normalize_after_backup")?;
                }
                Ok(serde_json::to_value(self.snapshot()).map_err(|e| e.to_string())?)
            }
            "preview_config" => {
                let catalog = RuleSetCatalog::default().with_base_dir(&self.rulesets_dir);
                let compiled = compile_profile(
                    &self.doc,
                    &CompileOptions {
                        engine_override: Some(EngineKind::SingBox),
                        mixed_port_override: None,
                        enable_tun_override: Some(true),
                        android_libbox: true,
                        ruleset_catalog: catalog,
                    },
                )
                .map_err(|e| e.to_string())?;
                Ok(json!({
                    "engine": compiled.plan.engine,
                    "format": compiled.format,
                    "redacted_preview": compiled.redacted_preview,
                    "disable_engine_firewall": compiled.plan.disable_engine_firewall,
                    "warnings": compiled.plan.warnings,
                }))
            }
            "compile_singbox_config" => {
                let compiled = self.compile_singbox_config()?;
                Ok(serde_json::to_value(compiled).map_err(|e| e.to_string())?)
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
                    "state": self.smart.state_view(now_ms) }))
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
                let mut commands = self.sync_smart_nodes(now_ms);
                commands.extend(self.smart.handle_event(
                    SmartEvent::UpdateSettings { settings: normalized.clone() }, now_ms,
                ));
                let state = self.smart.state_view(now_ms);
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
                let state = self.smart.state_view(now_ms);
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
                let state = self.smart.state_view(now_ms);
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

    #[test]
    fn clipboard_duplicate_url_fails_before_network_and_preserves_refresh() {
        let mut rt = MobileRuntime::open_in_memory(PathBuf::from("/tmp/nonexistent-rulesets"))
            .expect("open in memory");
        let url = "https://example.com/sub?token=clipboard-secret";
        rt.apply_parsed_subscription(
            rt.snapshot().revision,
            "saved".to_string(),
            "Saved".to_string(),
            Some(url.to_string()),
            CLIPBOARD_URI,
            Some("etag-1".to_string()),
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
    fn mobile_runtime_imports_compiles_singbox_tun_and_tracks_connection() {
        let mut rt = MobileRuntime::open_in_memory(PathBuf::from("/tmp/nonexistent-rulesets"))
            .expect("open in memory");
        let snap = rt.snapshot();
        assert_eq!(snap.active_engine, EngineKind::SingBox);
        assert!(!snap.mcp_enabled);

        let import_res: Value = serde_json::from_str(&rt.dispatch_json(
            "import_subscription",
            &json!({
                "expected_revision": snap.revision.0,
                "source_id": "src-test",
                "source_name": "Test Sub",
                "source_url": null,
                "raw_payload": "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&sni=example.com&fp=chrome&pbk=abc123&type=tcp#Finland-1"
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(import_res["ok"], true, "{import_res}");
        assert_eq!(import_res["data"]["nodes_count"], 1);

        let compiled_res: Value =
            serde_json::from_str(&rt.dispatch_json("compile_singbox_config", "{}")).unwrap();
        assert_eq!(compiled_res["ok"], true, "{compiled_res}");
        let cfg: Value =
            serde_json::from_str(compiled_res["data"]["config_json"].as_str().unwrap()).unwrap();
        let inbounds = cfg["inbounds"].as_array().unwrap();
        let tun = inbounds.iter().find(|i| i["type"] == "tun").expect("tun inbound");
        assert_eq!(tun["auto_route"], true);
        assert_eq!(tun["auto_redirect"], false);
        assert!(tun.get("interface_name").is_none());

        let state_res: Value = serde_json::from_str(&rt.dispatch_json(
            "set_connection_state",
            &json!({
                "connection": {
                    "state": "connected",
                    "engine": "sing-box",
                    "pid": 1,
                    "mixed_port": 2080,
                    "config_sha256": compiled_res["data"]["config_sha256"],
                    "rulesets_materialized": false
                }
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(state_res["ok"], true);
        assert_eq!(state_res["data"]["connection"]["state"], "connected");
    }

    #[test]
    fn mobile_runtime_default_direct_inverted_routing_uses_smart_auto_for_categories_and_proxy_dns() {
        let mut rt = MobileRuntime::open_in_memory(PathBuf::from("/tmp/nonexistent-rulesets"))
            .expect("open in memory");
        let snap = rt.snapshot();
        let imp: Value = serde_json::from_str(&rt.dispatch_json(
            "import_subscription",
            &json!({
                "expected_revision": snap.revision.0,
                "source_id": "src-test",
                "source_name": "Test Sub",
                "source_url": null,
                "raw_payload": "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&sni=example.com&fp=chrome&pbk=abc123&type=tcp#NL-1"
            })
            .to_string(),
        ))
        .unwrap();
        let rev = imp["data"]["revision"].as_u64().unwrap();

        let set_res: Value = serde_json::from_str(&rt.dispatch_json(
            "set_mobile_routing",
            &json!({
                "expected_revision": rev,
                "routing": {
                    "adblock": true,
                    "ru_direct": true,
                    "lan_direct": true,
                    "default_direct": true,
                    "categories": {
                        "ai": "smart"
                    }
                }
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(set_res["ok"], true, "{set_res}");
        assert_eq!(set_res["data"]["routing"]["default_direct"], true);
        assert_eq!(set_res["data"]["routing"]["categories"]["ai"], "smart");

        let compiled_res: Value =
            serde_json::from_str(&rt.dispatch_json("compile_singbox_config", "{}")).unwrap();
        assert_eq!(compiled_res["ok"], true, "{compiled_res}");
        let cfg: Value =
            serde_json::from_str(compiled_res["data"]["config_json"].as_str().unwrap()).unwrap();
        assert_eq!(cfg["route"]["final"], "direct");
        assert_eq!(cfg["dns"]["final"], "direct-dns");

        let proxy_dns = cfg["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == "proxy-dns")
            .expect("proxy-dns");
        assert_eq!(proxy_dns["detour"], "smart_auto");

        let expected_ai_tag = RuleSetCatalog::safe_tag("qd:ai");
        let ai_rule = cfg["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| {
                r.get("rule_set")
                    .and_then(Value::as_array)
                    .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(expected_ai_tag.as_str())))
            })
            .expect("qd:ai route rule");
        assert_eq!(ai_rule["outbound"], "smart_auto");
        assert_eq!(compiled_res["data"]["adblock_enabled"], true);
        assert_eq!(compiled_res["data"]["default_direct"], true);
    }

    #[test]
    fn t025_direct_preserves_second_node_ws_host_tls_no_sni_and_fakeip_rules() {
        let mut rt = MobileRuntime::open_in_memory(PathBuf::from("/tmp/nonexistent-rulesets"))
            .expect("open in memory");
        let snap = rt.snapshot();
        let payload = "\
vless://11111111-2222-3333-4444-555555555550@node0.example.com:443?security=tls&type=ws&path=%2Ftunnel&host=ws-cdn.example.com#Node0\n\
vless://11111111-2222-3333-4444-555555555551@node1.example.com:443?security=tls&type=tcp#Node1NoSni\n\
vless://11111111-2222-3333-4444-555555555552@node2.example.com:80?security=none&type=tcp#Node2Plain";
        let imp: Value = serde_json::from_str(&rt.dispatch_json(
            "import_subscription",
            &json!({
                "expected_revision": snap.revision.0,
                "source_id": "src-t025",
                "source_name": "T025",
                "source_url": null,
                "raw_payload": payload,
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(imp["ok"], true, "{imp}");
        let nodes = rt.list_nodes();
        assert_eq!(nodes.len(), 3);
        // list_nodes не раскрывает server
        let nodes_json = serde_json::to_string(&nodes).unwrap();
        assert!(!nodes_json.contains("node0.example.com"));

        // Выбираем 2-й узел (без SNI, но с security=tls) и включаем Direct по умолчанию
        let rev = rt.snapshot().revision.0;
        let sel: Value = serde_json::from_str(&rt.dispatch_json(
            "select_target",
            &json!({
                "expected_revision": rev,
                "target": {"kind": "node", "node_id": nodes[1].id},
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(sel["ok"], true, "{sel}");

        let rev = rt.snapshot().revision.0;
        let route_res: Value = serde_json::from_str(&rt.dispatch_json(
            "set_mobile_routing",
            &json!({
                "expected_revision": rev,
                "routing": {
                    "adblock": true,
                    "ru_direct": true,
                    "lan_direct": true,
                    "default_direct": true,
                    "categories": {"ai": "smart", "games": "smart"}
                }
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(route_res["ok"], true, "{route_res}");

        // internal_bootstrap_domain отдаёт домен ТОЛЬКО активного узла
        let boot_dom: Value =
            serde_json::from_str(&rt.dispatch_json("internal_bootstrap_domain", "{}")).unwrap();
        assert_eq!(boot_dom["data"]["domain"], "node1.example.com");

        let compiled = rt.compile_singbox_config().expect("compile");
        assert!(compiled.adblock_enabled);
        assert!(compiled.default_direct);
        let expected_tag = format!("node_{}", nodes[1].id);
        assert_eq!(compiled.active_node_tag.as_deref(), Some(expected_tag.as_str()));

        let cfg: Value = serde_json::from_str(&compiled.config_json).unwrap();
        let outbounds = cfg["outbounds"].as_array().unwrap();
        // smart_auto и probe_sel сохранили второй узел в режиме Direct!
        let smart_auto = outbounds.iter().find(|o| o["tag"] == "smart_auto").unwrap();
        assert_eq!(smart_auto["default"], expected_tag);
        let probe_sel = outbounds.iter().find(|o| o["tag"] == "probe_sel").unwrap();
        assert_eq!(probe_sel["default"], expected_tag);

        // Node0 WS Host перенесён в transport.headers.Host
        let n0 = outbounds
            .iter()
            .find(|o| o["tag"] == format!("node_{}", nodes[0].id))
            .unwrap();
        assert_eq!(n0["transport"]["type"], "ws");
        assert_eq!(n0["transport"]["path"], "/tunnel");
        assert_eq!(n0["transport"]["headers"]["Host"], "ws-cdn.example.com");
        assert_eq!(n0["tls"]["enabled"], true);

        // Node1 без SNI имеет tls.enabled = true
        let n1 = outbounds.iter().find(|o| o["tag"] == expected_tag).unwrap();
        assert_eq!(n1["tls"]["enabled"], true);

        // Node2 контрольный security=none не имеет tls
        let n2 = outbounds
            .iter()
            .find(|o| o["tag"] == format!("node_{}", nodes[2].id))
            .unwrap();
        assert!(n2.get("tls").is_none());

        // Смешанный qd:games использует отдельный доменный rs_qd_games_domain в dns.rules
        let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
        assert!(dns_rules.iter().any(|r| {
            r.get("rule_set")
                .and_then(Value::as_array)
                .is_some_and(|a| a.iter().any(|v| v == "rs_qd_games_domain"))
        }));

        // Включаем Fake-IP + IPv6 и проверяем правила fakeip в dns.rules
        let rev = rt.snapshot().revision.0;
        let mut settings: Value = serde_json::from_str(&rt.dispatch_json("get_settings", "{}")).unwrap();
        settings["data"]["vpn"]["ipv6"] = json!(true);
        let _ = rt.dispatch_json(
            "update_vpn_settings",
            &json!({"expected_revision": rev, "settings": settings["data"]["vpn"]}).to_string(),
        );
        let rev = rt.snapshot().revision.0;
        settings["data"]["advanced"]["dns_mode"] = json!("fake-ip");
        let _ = rt.dispatch_json(
            "update_advanced_settings",
            &json!({"expected_revision": rev, "settings": settings["data"]["advanced"]}).to_string(),
        );
        let fip_cfg: Value =
            serde_json::from_str(&rt.compile_singbox_config().unwrap().config_json).unwrap();
        assert!(fip_cfg["dns"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["server"] == "fakeip"));
        let fip_srv = fip_cfg["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == "fakeip")
            .unwrap();
        assert_eq!(fip_srv["inet6_range"], "fc00::/18");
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
        let err = rt.compile_singbox_config().expect_err("must reject ambiguous TLS");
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
