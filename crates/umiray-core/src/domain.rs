//! Базовые доменные сущности Umiray 2.0 (`docs/architecture/domain.md`, D-013…D-016).

use crate::compiler::{validate_native_override_keys, CompileError};
use crate::settings::{
    validate_advanced_settings, validate_qd_settings, validate_vpn_settings,
    AdvancedEngineSettings, QdSettings, VpnSettings,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Устойчивый идентификатор ревизии состояния профиля.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
pub struct Revision(pub u64);

impl Revision {
    pub fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

/// Поддерживаемые семейства сетевых движков.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EngineKind {
    Mihomo,
    Miray,
    SingBox,
    /// Встроенное ядро Android (D-022).
    Xray,
    /// Автономный режим QuickDive (MIT, только ПК, отдельная `client.db`).
    Qd,
}

impl EngineKind {
    /// Движок разрешён на Android (D-022).
    pub fn supported_on_android(self) -> bool {
        matches!(self, Self::Xray)
    }

    /// Движок входит в поставку `Desktop Full` (D-015: только `Mihomo`).
    pub fn bundled_in_desktop_full(self) -> bool {
        matches!(self, Self::Mihomo)
    }

    /// Движок поддерживается на текущей ОС (D-196: на macOS отключены `Miray` и `Qd`).
    pub fn supported_on_current_os(self) -> bool {
        #[cfg(target_os = "macos")]
        {
            matches!(self, Self::Mihomo | Self::SingBox)
        }
        #[cfg(target_os = "android")]
        {
            self.supported_on_android()
        }
        #[cfg(not(any(target_os = "macos", target_os = "android")))]
        {
            !matches!(self, Self::Xray)
        }
    }
}

/// Тип стратегии выбора узла в группе.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GroupStrategy {
    Select,
    UrlTest,
    Fallback,
    LoadBalance,
}

/// Сведения о трафике и сроке подписки из заголовка `Subscription-Userinfo`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SubscriptionUserinfo {
    #[serde(default)]
    pub upload_bytes: u64,
    #[serde(default)]
    pub download_bytes: u64,
    #[serde(default)]
    pub total_bytes: u64,
    #[serde(default)]
    pub expire_unix: Option<u64>,
}

/// Метаданные HTTP-подписки, связанные с источником и его текущим адресом.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SourceSubscriptionMetadata {
    pub userinfo: Option<SubscriptionUserinfo>,
    pub profile_title: Option<String>,
    pub update_interval_hours: Option<u32>,
    pub support_url: Option<String>,
    pub web_page_url: Option<String>,
    pub last_checked_at: Option<u64>,
    pub last_error: Option<String>,
    /// На Android хранится отдельным столбцом SQLite.
    #[serde(skip)]
    pub manual_name: bool,
}

/// Ссылка на источник или локальную коллекцию узлов.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    pub id: String,
    pub name: String,
    pub kind: SourceKind,
    /// Исходный URL подписки (хранится в зашифрованном виде на ПК, никогда не попадает в открытый экспорт).
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub updated_at: Option<u64>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SourceKind {
    SubscriptionUrl,
    LocalManual,
    ImportedFile,
}

/// Ключ в `ProtocolConfig.extra` для явного режима транспортной защиты (`none` | `tls` | `reality` | `ambiguous:*`).
pub const PROTOCOL_EXTRA_SECURITY_KEY: &str = "security";

/// Итоговый разрешённый режим TLS/REALITY для генераторов ядер (P0, T-025).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedTls {
    None,
    Tls,
    Reality,
}

/// Параметры протокола узла с разделением технических и секретных полей (D-016).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolConfig {
    pub protocol: String,
    pub transport: Option<String>,
    pub server: String,
    pub port: u16,
    pub sni: Option<String>,
    pub utls_fingerprint: Option<String>,
    pub alpn: Vec<String>,
    pub flow: Option<String>,
    pub mux_enabled: bool,
    pub mtu: Option<u16>,
    /// Несекретные протокол-специфичные поля (`security`, `address` для WG, `ws_path`, `ws_host`, `grpc_service_name`, `congestion_control`).
    #[serde(default)]
    pub extra: BTreeMap<String, String>,
    /// Чувствительные поля (UUID, password, privateKey, shortId, token) — никогда не выдаются в MCP.
    pub secrets: BTreeMap<String, String>,
}

impl ProtocolConfig {
    /// Безопасно разрешает режим транспортной защиты узла.
    ///
    /// Гарантии (P0, T-025):
    /// - явный `security=tls` всегда включает TLS даже без `sni`, `fp`, `alpn` и `public_key`;
    /// - обязательные TLS-протоколы (`trojan`, `hysteria2`, `tuic`) не допускают отката на открытое соединение;
    /// - для `vless`/`vmess` при отсутствии явного `security` и отсутствии TLS-признаков (включая ранее
    ///   сохранённые профили до T-025) или при противоречивом значении возвращается ошибка вместо
    ///   тихого перехода на открытое соединение;
    /// - открытый контрольный профиль работает только при явном `security=none`.
    pub fn resolve_tls_security(&self) -> Result<ResolvedTls, String> {
        let proto = self.protocol.to_ascii_lowercase();
        if matches!(proto.as_str(), "shadowsocks" | "wireguard") {
            return Ok(ResolvedTls::None);
        }

        let has_pbk = self
            .secrets
            .get("public_key")
            .is_some_and(|s| !s.trim().is_empty());
        let has_tls_hints = self.sni.as_deref().is_some_and(|s| !s.trim().is_empty())
            || self
                .utls_fingerprint
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || !self.alpn.is_empty()
            || self.flow.as_deref().is_some_and(|s| !s.trim().is_empty());
        let explicit = self
            .extra
            .get(PROTOCOL_EXTRA_SECURITY_KEY)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        if matches!(proto.as_str(), "trojan" | "hysteria2" | "tuic") {
            return match explicit.as_deref() {
                Some("none") | Some("plain") => Err(format!(
                    "протокол {proto} требует TLS, отключение защиты (security=none) запрещено"
                )),
                Some("reality") => {
                    if has_pbk {
                        Ok(ResolvedTls::Reality)
                    } else {
                        Err("указан security=reality, но отсутствует ключ public_key".to_string())
                    }
                }
                Some("tls") | None => {
                    if has_pbk {
                        Ok(ResolvedTls::Reality)
                    } else {
                        Ok(ResolvedTls::Tls)
                    }
                }
                Some(other) => Err(format!(
                    "неоднозначный режим защиты «{other}» для {proto} — тихий переход без TLS запрещён"
                )),
            };
        }

        if matches!(proto.as_str(), "vless" | "vmess") {
            return match explicit.as_deref() {
                Some("tls") => {
                    if has_pbk {
                        Ok(ResolvedTls::Reality)
                    } else {
                        Ok(ResolvedTls::Tls)
                    }
                }
                Some("reality") => {
                    if has_pbk {
                        Ok(ResolvedTls::Reality)
                    } else {
                        Err("указан security=reality, но отсутствует ключ public_key".to_string())
                    }
                }
                Some("none") | Some("plain") => {
                    if has_pbk || has_tls_hints {
                        Err("противоречивая защита: security=none при наличии TLS/REALITY-полей".to_string())
                    } else {
                        Ok(ResolvedTls::None)
                    }
                }
                Some(other) => Err(format!(
                    "неоднозначный режим защиты «{other}» — тихий переход на открытое соединение запрещён"
                )),
                None => {
                    if has_pbk {
                        Ok(ResolvedTls::Reality)
                    } else if has_tls_hints {
                        Ok(ResolvedTls::Tls)
                    } else {
                        Err(format!(
                            "для {proto} не указан явный режим защиты (TLS/REALITY/none); возможен ранее сохранённый профиль — тихий переход на открытое соединение запрещён"
                        ))
                    }
                }
            };
        }

        if has_pbk {
            Ok(ResolvedTls::Reality)
        } else if has_tls_hints || explicit.as_deref() == Some("tls") {
            Ok(ResolvedTls::Tls)
        } else {
            Ok(ResolvedTls::None)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LteNodeOverride {
    Lte,
    Regular,
}

/// Локальные правки узла, переживающие обновление подписки (T-005).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NodeOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lte_classification: Option<LteNodeOverride>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub utls_fingerprint: Option<String>,
    #[serde(default)]
    pub alpn: Option<Vec<String>>,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default)]
    pub mux_enabled: Option<bool>,
    #[serde(default)]
    pub mtu: Option<u16>,
}

impl NodeOverride {
    pub fn is_empty(&self) -> bool {
        self.lte_classification.is_none()
            && self.display_name.is_none()
            && self.sni.is_none()
            && self.utls_fingerprint.is_none()
            && self.alpn.is_none()
            && self.flow.is_none()
            && self.mux_enabled.is_none()
            && self.mtu.is_none()
    }
}

/// Логический узел VPN в каталоге.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub source_id: String,
    /// Стабильный криптографический отпечаток узла (не зависит от переименования `display_name`).
    #[serde(default)]
    pub external_key: Option<String>,
    pub display_name: String,
    pub favorite: bool,
    pub protocol: ProtocolConfig,
    #[serde(default)]
    pub override_cfg: Option<NodeOverride>,
    /// Цепочка прокси (`dialer-proxy` в Mihomo ↔ `detour` в sing-box): ID узла-прокладки.
    #[serde(default)]
    pub dialer_node_id: Option<String>,
}

impl Node {
    /// Итоговое отображаемое имя узла с учётом локальной правки.
    pub fn effective_display_name(&self) -> &str {
        self.override_cfg
            .as_ref()
            .and_then(|o| o.display_name.as_deref())
            .unwrap_or(&self.display_name)
    }

    /// Итоговые параметры протокола с наложенными локальными правками.
    pub fn effective_protocol(&self) -> ProtocolConfig {
        let mut cfg = self.protocol.clone();
        if let Some(ov) = &self.override_cfg {
            if let Some(sni) = &ov.sni {
                cfg.sni = Some(sni.clone());
            }
            if let Some(fp) = &ov.utls_fingerprint {
                cfg.utls_fingerprint = Some(fp.clone());
            }
            if let Some(alpn) = &ov.alpn {
                cfg.alpn = alpn.clone();
            }
            if let Some(flow) = &ov.flow {
                cfg.flow = Some(flow.clone());
            }
            if let Some(mux) = ov.mux_enabled {
                cfg.mux_enabled = mux;
            }
            if let Some(mtu) = ov.mtu {
                cfg.mtu = Some(mtu);
            }
        }
        cfg
    }
}

/// Группа выбора/балансировки узлов с поддержкой динамических источников и вложенности.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub id: String,
    pub name: String,
    pub strategy: GroupStrategy,
    #[serde(default)]
    pub node_ids: Vec<String>,
    #[serde(default)]
    pub source_ids: Vec<String>,
    #[serde(default)]
    pub nested_group_ids: Vec<String>,
}

/// Действие правила маршрутизации.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum RuleAction {
    Direct,
    Block,
    Group { group_id: String },
    Node { node_id: String },
}

/// Условие правила маршрутизации.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum RuleMatcher {
    Domain { value: String },
    DomainSuffix { value: String },
    Cidr { value: String, no_resolve: bool },
    RuleSet { id: String },
    Process { name: String },
}

/// Правило маршрутизации с областью применимости.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub matcher: RuleMatcher,
    pub action: RuleAction,
    pub only_engines: Option<Vec<EngineKind>>,
}

/// Политика DNS, связанная с профилем маршрутов.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsPolicy {
    pub bootstrap_servers: Vec<String>,
    pub direct_servers: Vec<String>,
    pub proxy_servers: Vec<String>,
    pub fake_ip_enabled: bool,
}

impl Default for DnsPolicy {
    fn default() -> Self {
        Self {
            bootstrap_servers: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
            direct_servers: vec!["https://dns.google/dns-query".to_string()],
            proxy_servers: vec!["https://cloudflare-dns.com/dns-query".to_string()],
            fake_ip_enabled: true,
        }
    }
}

/// Абстракция владельца DNS (D-016): в 2.0 активен `EngineManaged`,
/// `ClientManaged` зарезервирован под будущий встроенный Smart DNS уровня AdGuard Home.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum DnsAuthority {
    EngineManaged,
    ClientManaged {
        listen_addr: String,
        bypass_domains: Vec<String>,
    },
}

impl Default for DnsAuthority {
    fn default() -> Self {
        Self::EngineManaged
    }
}

/// Цель генерации DNS-секции конкретного ядра.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum DnsTarget {
    Native(DnsPolicy),
    LocalUpstream {
        addr: String,
        bootstrap_servers: Vec<String>,
        bypass_domains: Vec<String>,
    },
}

impl DnsAuthority {
    pub fn resolve_target(&self, policy: &DnsPolicy) -> DnsTarget {
        match self {
            Self::EngineManaged => DnsTarget::Native(policy.clone()),
            Self::ClientManaged {
                listen_addr,
                bypass_domains,
            } => DnsTarget::LocalUpstream {
                addr: listen_addr.clone(),
                bootstrap_servers: policy.bootstrap_servers.clone(),
                bypass_domains: bypass_domains.clone(),
            },
        }
    }
}

/// Профиль маршрутизации, владеющий порядком правил и связанной политикой DNS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteProfile {
    pub id: String,
    pub name: String,
    pub default_action: RuleAction,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub dns_policy: DnsPolicy,
    #[serde(default)]
    pub dns_authority: DnsAuthority,
}

impl Default for RouteProfile {
    fn default() -> Self {
        Self {
            id: "route-default".to_string(),
            name: "Базовый профиль".to_string(),
            default_action: RuleAction::Direct,
            rules: Vec::new(),
            dns_policy: DnsPolicy::default(),
            dns_authority: DnsAuthority::EngineManaged,
        }
    }
}

/// Профиль подключения: связывает выбранный движок, профиль маршрутов, активную цель
/// и разделённые настройки (`vpn_settings` в обычном режиме, `advanced` в расширенном).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionProfile {
    pub id: String,
    pub name: String,
    pub engine: EngineKind,
    pub route_profile_id: String,
    #[serde(default)]
    pub active_target: Option<RuleAction>,
    /// Общие настройки VPN (Обычный режим) — переносимы между Mihomo/Miray и sing-box.
    #[serde(default)]
    pub vpn_settings: VpnSettings,
    /// Расширенный режим: `dns_mode` + отдельные типизированные блоки `mihomo` и `singbox`.
    #[serde(default)]
    pub advanced: AdvancedEngineSettings,
    /// Устаревшее поле совместимости с v1 (сливается с `raw_overrides` активного движка).
    #[serde(default)]
    pub engine_settings: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub manual: BTreeMap<EngineKind, BTreeMap<String, serde_json::Value>>,
}

impl Default for ConnectionProfile {
    fn default() -> Self {
        Self {
            id: "conn-default".to_string(),
            name: "Основное подключение".to_string(),
            engine: EngineKind::Mihomo,
            route_profile_id: "route-default".to_string(),
            active_target: None,
            vpn_settings: VpnSettings::default(),
            advanced: AdvancedEngineSettings::default(),
            engine_settings: BTreeMap::new(),
            manual: BTreeMap::new(),
        }
    }
}

/// Метка исходящих сокетов ядра для Linux Kill Switch (D-014).
pub const LINUX_CORE_FWMARK: u32 = 0x1010;

/// Режим взаимодействия Kill Switch со встроенным `strict-route`/`auto_redirect` ядра (D-014).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum KillSwitchMode {
    /// По умолчанию: файрволом ОС владеет только `System Helper`, файрвол ядра отключён.
    #[default]
    SingleOwner,
    /// Экспериментальный режим: не отключать `strict-route` ядра,
    /// `System Helper` держит упрощённую страховку на случай падения/отсутствия TUN.
    ExperimentalFallbackGuard,
}

/// Политика постоянной защиты ПК (D-014).
/// Запрет на явный `DIRECT` снят; обязательны опции Service Network и bootstrap DNS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionPolicy {
    pub kill_switch_enabled: bool,
    pub mode: KillSwitchMode,
    pub allow_lan: bool,
    pub allow_service_network: bool,
    pub allow_bootstrap_dns: bool,
}

impl Default for ProtectionPolicy {
    fn default() -> Self {
        Self {
            kill_switch_enabled: false,
            mode: KillSwitchMode::SingleOwner,
            allow_lan: true,
            allow_service_network: true,
            allow_bootstrap_dns: true,
        }
    }
}

impl ProtectionPolicy {
    /// Нужно ли генератору отключать встроенный файрвол ядра (`auto_redirect`/`strict-route`).
    pub fn should_disable_engine_firewall(&self) -> bool {
        self.kill_switch_enabled && matches!(self.mode, KillSwitchMode::SingleOwner)
    }
}

/// Целостный снимок пользовательского профиля Umiray (без базы `client.db` автономного QD).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileDocument {
    pub revision: Revision,
    pub sources: Vec<Source>,
    pub nodes: Vec<Node>,
    pub groups: Vec<Group>,
    pub route_profiles: Vec<RouteProfile>,
    pub connection_profiles: Vec<ConnectionProfile>,
    pub active_connection_id: String,
    pub protection: ProtectionPolicy,
    #[serde(default)]
    pub qd_settings: QdSettings,
    pub mcp_enabled: bool,
}

impl Default for ProfileDocument {
    fn default() -> Self {
        let default_route = RouteProfile::default();
        let default_conn = ConnectionProfile::default();
        Self {
            revision: Revision(1),
            sources: Vec::new(),
            nodes: Vec::new(),
            groups: Vec::new(),
            route_profiles: vec![default_route],
            active_connection_id: default_conn.id.clone(),
            connection_profiles: vec![default_conn],
            protection: ProtectionPolicy::default(),
            qd_settings: QdSettings::default(),
            mcp_enabled: false,
        }
    }
}

impl ProfileDocument {
    pub fn active_connection(&self) -> Option<&ConnectionProfile> {
        self.connection_profiles
            .iter()
            .find(|c| c.id == self.active_connection_id)
    }

    pub fn active_connection_mut(&mut self) -> Option<&mut ConnectionProfile> {
        let id = self.active_connection_id.clone();
        self.connection_profiles.iter_mut().find(|c| c.id == id)
    }

    pub fn active_route_profile(&self) -> Option<&RouteProfile> {
        let route_id = &self.active_connection()?.route_profile_id;
        self.route_profiles.iter().find(|r| &r.id == route_id)
    }
}

/// Ошибки целостности связей и ограничений доменной модели.
#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValidationError {
    #[error("дублирующийся идентификатор сущности {entity}: «{id}»")]
    DuplicateId { entity: String, id: String },
    #[error("узел «{node_id}» ссылается на несуществующий источник «{source_id}»")]
    MissingSource { node_id: String, source_id: String },
    #[error("объект «{owner}» ссылается на несуществующий узел «{node_id}»")]
    MissingNode { owner: String, node_id: String },
    #[error("объект «{owner}» ссылается на несуществующую группу «{group_id}»")]
    MissingGroup { owner: String, group_id: String },
    #[error("профиль подключения «{connection_id}» ссылается на несуществующий профиль маршрутов «{route_profile_id}»")]
    MissingRouteProfile {
        connection_id: String,
        route_profile_id: String,
    },
    #[error("активный профиль подключения «{connection_id}» не найден")]
    MissingActiveConnection { connection_id: String },
    #[error("обнаружен цикл вложенных групп: {cycle}")]
    GroupCycle { cycle: String },
    #[error("обнаружен цикл цепочки прокси (dialer-proxy/detour): {cycle}")]
    DialerCycle { cycle: String },
    #[error("профиль подключения «{connection_id}» нарушает запрещённое нативное поле «{key}»")]
    ProtectedEngineSetting { connection_id: String, key: String },
    #[error("некорректные настройки ({scope}): {reason}")]
    InvalidSettings { scope: String, reason: String },
}

/// Описание входящей ссылки на сущность (для проверки перед удалением).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncomingReference {
    pub owner_kind: String,
    pub owner_id: String,
    pub detail: String,
}

/// Проверяет ссылочную целостность, уникальность ID, циклы групп и защищённые нативные ключи.
pub fn validate_profile(doc: &ProfileDocument) -> Result<(), Vec<ValidationError>> {
    let mut errors = Vec::new();

    let source_ids = collect_unique_ids(
        "source",
        doc.sources.iter().map(|s| s.id.as_str()),
        &mut errors,
    );
    let node_ids = collect_unique_ids("node", doc.nodes.iter().map(|n| n.id.as_str()), &mut errors);
    let group_ids = collect_unique_ids(
        "group",
        doc.groups.iter().map(|g| g.id.as_str()),
        &mut errors,
    );
    let route_ids = collect_unique_ids(
        "route_profile",
        doc.route_profiles.iter().map(|r| r.id.as_str()),
        &mut errors,
    );
    let conn_ids = collect_unique_ids(
        "connection_profile",
        doc.connection_profiles.iter().map(|c| c.id.as_str()),
        &mut errors,
    );

    for node in &doc.nodes {
        if !source_ids.contains(node.source_id.as_str()) {
            errors.push(ValidationError::MissingSource {
                node_id: node.id.clone(),
                source_id: node.source_id.clone(),
            });
        }
        if let Some(dialer_id) = &node.dialer_node_id {
            if !node_ids.contains(dialer_id.as_str()) {
                errors.push(ValidationError::MissingNode {
                    owner: format!("node:{}:dialer", node.id),
                    node_id: dialer_id.clone(),
                });
            }
        }
    }
    detect_dialer_cycles(&doc.nodes, &mut errors);

    for group in &doc.groups {
        for nid in &group.node_ids {
            if !node_ids.contains(nid.as_str()) {
                errors.push(ValidationError::MissingNode {
                    owner: format!("group:{}", group.id),
                    node_id: nid.clone(),
                });
            }
        }
        for sid in &group.source_ids {
            if !source_ids.contains(sid.as_str()) {
                errors.push(ValidationError::MissingSource {
                    node_id: format!("group:{}", group.id),
                    source_id: sid.clone(),
                });
            }
        }
        for nested in &group.nested_group_ids {
            if !group_ids.contains(nested.as_str()) {
                errors.push(ValidationError::MissingGroup {
                    owner: format!("group:{}", group.id),
                    group_id: nested.clone(),
                });
            }
        }
    }

    detect_group_cycles(&doc.groups, &mut errors);

    for rp in &doc.route_profiles {
        check_rule_action(
            &format!("route_profile:{}:default", rp.id),
            &rp.default_action,
            &node_ids,
            &group_ids,
            &mut errors,
        );
        for rule in &rp.rules {
            check_rule_action(
                &format!("rule:{}", rule.id),
                &rule.action,
                &node_ids,
                &group_ids,
                &mut errors,
            );
        }
    }

    for conn in &doc.connection_profiles {
        for (&engine, changes) in &conn.manual {
            if let Err(reason) = crate::manual::validate(engine, changes, false) {
                errors.push(ValidationError::InvalidSettings {
                    scope: format!("manual/{engine:?}"),
                    reason,
                });
            }
        }
        if !route_ids.contains(conn.route_profile_id.as_str()) {
            errors.push(ValidationError::MissingRouteProfile {
                connection_id: conn.id.clone(),
                route_profile_id: conn.route_profile_id.clone(),
            });
        }
        if let Some(target) = &conn.active_target {
            check_rule_action(
                &format!("connection:{}", conn.id),
                target,
                &node_ids,
                &group_ids,
                &mut errors,
            );
        }
        if let Err(CompileError::ProtectedNativeKey { key }) =
            validate_native_override_keys(conn.engine_settings.keys().map(String::as_str))
        {
            errors.push(ValidationError::ProtectedEngineSetting {
                connection_id: conn.id.clone(),
                key,
            });
        }
        if let Err(e) = validate_vpn_settings(&conn.vpn_settings) {
            errors.push(ValidationError::InvalidSettings {
                scope: format!("connection:{}:vpn", conn.id),
                reason: e.to_string(),
            });
        }
        if let Err(e) = validate_advanced_settings(&conn.advanced) {
            errors.push(ValidationError::InvalidSettings {
                scope: format!("connection:{}:advanced", conn.id),
                reason: e.to_string(),
            });
        }
    }

    if let Err(e) = validate_qd_settings(&doc.qd_settings) {
        errors.push(ValidationError::InvalidSettings {
            scope: "qd".to_string(),
            reason: e.to_string(),
        });
    }

    if !conn_ids.contains(doc.active_connection_id.as_str()) {
        errors.push(ValidationError::MissingActiveConnection {
            connection_id: doc.active_connection_id.clone(),
        });
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Возвращает все входящие ссылки на узел (для проверки перед удалением).
pub fn incoming_references_for_node(
    doc: &ProfileDocument,
    node_id: &str,
) -> Vec<IncomingReference> {
    let mut refs = Vec::new();
    for other in &doc.nodes {
        if other.dialer_node_id.as_deref() == Some(node_id) {
            refs.push(IncomingReference {
                owner_kind: "node".to_string(),
                owner_id: other.id.clone(),
                detail: format!(
                    "узел «{}» использует узел как dialer-proxy/detour",
                    other.display_name
                ),
            });
        }
    }
    for g in &doc.groups {
        if g.node_ids.iter().any(|id| id == node_id) {
            refs.push(IncomingReference {
                owner_kind: "group".to_string(),
                owner_id: g.id.clone(),
                detail: format!("группа «{}» включает узел", g.name),
            });
        }
    }
    for rp in &doc.route_profiles {
        if matches!(&rp.default_action, RuleAction::Node { node_id: id } if id == node_id) {
            refs.push(IncomingReference {
                owner_kind: "route_profile".to_string(),
                owner_id: rp.id.clone(),
                detail: format!("действие по умолчанию профиля «{}»", rp.name),
            });
        }
        for r in &rp.rules {
            if matches!(&r.action, RuleAction::Node { node_id: id } if id == node_id) {
                refs.push(IncomingReference {
                    owner_kind: "rule".to_string(),
                    owner_id: r.id.clone(),
                    detail: format!("правило «{}» в профиле «{}»", r.id, rp.name),
                });
            }
        }
    }
    for conn in &doc.connection_profiles {
        if matches!(&conn.active_target, Some(RuleAction::Node { node_id: id }) if id == node_id) {
            refs.push(IncomingReference {
                owner_kind: "connection_profile".to_string(),
                owner_id: conn.id.clone(),
                detail: format!("активная цель подключения «{}»", conn.name),
            });
        }
    }
    refs
}

/// Возвращает все входящие ссылки на группу (для проверки перед удалением).
pub fn incoming_references_for_group(
    doc: &ProfileDocument,
    group_id: &str,
) -> Vec<IncomingReference> {
    let mut refs = Vec::new();
    for g in &doc.groups {
        if g.nested_group_ids.iter().any(|id| id == group_id) {
            refs.push(IncomingReference {
                owner_kind: "group".to_string(),
                owner_id: g.id.clone(),
                detail: format!("вложенная ссылка из группы «{}»", g.name),
            });
        }
    }
    for rp in &doc.route_profiles {
        if matches!(&rp.default_action, RuleAction::Group { group_id: id } if id == group_id) {
            refs.push(IncomingReference {
                owner_kind: "route_profile".to_string(),
                owner_id: rp.id.clone(),
                detail: format!("действие по умолчанию профиля «{}»", rp.name),
            });
        }
        for r in &rp.rules {
            if matches!(&r.action, RuleAction::Group { group_id: id } if id == group_id) {
                refs.push(IncomingReference {
                    owner_kind: "rule".to_string(),
                    owner_id: r.id.clone(),
                    detail: format!("правило «{}» в профиле «{}»", r.id, rp.name),
                });
            }
        }
    }
    for conn in &doc.connection_profiles {
        if matches!(&conn.active_target, Some(RuleAction::Group { group_id: id }) if id == group_id)
        {
            refs.push(IncomingReference {
                owner_kind: "connection_profile".to_string(),
                owner_id: conn.id.clone(),
                detail: format!("активная цель подключения «{}»", conn.name),
            });
        }
    }
    refs
}

fn collect_unique_ids<'a>(
    entity: &str,
    ids: impl Iterator<Item = &'a str>,
    errors: &mut Vec<ValidationError>,
) -> BTreeSet<&'a str> {
    let mut set = BTreeSet::new();
    for id in ids {
        if !set.insert(id) {
            errors.push(ValidationError::DuplicateId {
                entity: entity.to_string(),
                id: id.to_string(),
            });
        }
    }
    set
}

fn check_rule_action(
    owner: &str,
    action: &RuleAction,
    node_ids: &BTreeSet<&str>,
    group_ids: &BTreeSet<&str>,
    errors: &mut Vec<ValidationError>,
) {
    match action {
        RuleAction::Node { node_id } => {
            if !node_ids.contains(node_id.as_str()) {
                errors.push(ValidationError::MissingNode {
                    owner: owner.to_string(),
                    node_id: node_id.clone(),
                });
            }
        }
        RuleAction::Group { group_id } => {
            if !group_ids.contains(group_id.as_str()) {
                errors.push(ValidationError::MissingGroup {
                    owner: owner.to_string(),
                    group_id: group_id.clone(),
                });
            }
        }
        RuleAction::Direct | RuleAction::Block => {}
    }
}

fn detect_group_cycles(groups: &[Group], errors: &mut Vec<ValidationError>) {
    let adj: BTreeMap<&str, &[String]> = groups
        .iter()
        .map(|g| (g.id.as_str(), g.nested_group_ids.as_slice()))
        .collect();
    let mut state: BTreeMap<&str, u8> = BTreeMap::new(); // 0=unvisited, 1=visiting, 2=done
    let mut stack: Vec<&str> = Vec::new();

    for group in groups {
        if state.get(group.id.as_str()).copied().unwrap_or(0) == 0 {
            dfs_group(group.id.as_str(), &adj, &mut state, &mut stack, errors);
        }
    }
}

fn dfs_group<'a>(
    node: &'a str,
    adj: &BTreeMap<&'a str, &'a [String]>,
    state: &mut BTreeMap<&'a str, u8>,
    stack: &mut Vec<&'a str>,
    errors: &mut Vec<ValidationError>,
) {
    state.insert(node, 1);
    stack.push(node);

    if let Some(neighbors) = adj.get(node) {
        for next in *neighbors {
            let next_str = next.as_str();
            if !adj.contains_key(next_str) {
                continue;
            }
            match state.get(next_str).copied().unwrap_or(0) {
                0 => dfs_group(next_str, adj, state, stack, errors),
                1 => {
                    let pos = stack.iter().position(|&x| x == next_str).unwrap_or(0);
                    let mut cycle_nodes: Vec<&str> = stack[pos..].to_vec();
                    cycle_nodes.push(next_str);
                    errors.push(ValidationError::GroupCycle {
                        cycle: cycle_nodes.join(" -> "),
                    });
                }
                _ => {}
            }
        }
    }

    stack.pop();
    state.insert(node, 2);
}

fn detect_dialer_cycles(nodes: &[Node], errors: &mut Vec<ValidationError>) {
    let next_map: BTreeMap<&str, &str> = nodes
        .iter()
        .filter_map(|n| n.dialer_node_id.as_deref().map(|d| (n.id.as_str(), d)))
        .collect();
    let mut visited_global: BTreeSet<&str> = BTreeSet::new();
    for node in nodes {
        if visited_global.contains(node.id.as_str()) {
            continue;
        }
        let mut path: Vec<&str> = Vec::new();
        let mut cur = node.id.as_str();
        loop {
            if let Some(pos) = path.iter().position(|&x| x == cur) {
                let mut cycle: Vec<&str> = path[pos..].to_vec();
                cycle.push(cur);
                errors.push(ValidationError::DialerCycle {
                    cycle: cycle.join(" -> "),
                });
                break;
            }
            if !visited_global.insert(cur) {
                break;
            }
            path.push(cur);
            match next_map.get(cur) {
                Some(&next) => cur = next,
                None => break,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_delivery_and_android_rules_match_decisions() {
        assert!(!EngineKind::SingBox.supported_on_android());
        assert!(EngineKind::Xray.supported_on_android());
        assert!(!EngineKind::Xray.bundled_in_desktop_full());
        assert!(!EngineKind::Qd.supported_on_android());
        assert!(!EngineKind::Mihomo.supported_on_android());

        assert!(EngineKind::Mihomo.bundled_in_desktop_full());
        assert!(!EngineKind::SingBox.bundled_in_desktop_full());
        assert!(!EngineKind::Qd.bundled_in_desktop_full());
    }

    #[test]
    fn protection_policy_modes_toggle_engine_firewall() {
        let mut policy = ProtectionPolicy::default();
        assert!(!policy.should_disable_engine_firewall());

        policy.kill_switch_enabled = true;
        assert!(policy.should_disable_engine_firewall());

        policy.mode = KillSwitchMode::ExperimentalFallbackGuard;
        assert!(!policy.should_disable_engine_firewall());
    }

    #[test]
    fn dns_authority_resolves_native_and_smart_dns_stub() {
        let policy = DnsPolicy::default();
        assert_eq!(
            DnsAuthority::EngineManaged.resolve_target(&policy),
            DnsTarget::Native(policy.clone())
        );

        let smart = DnsAuthority::ClientManaged {
            listen_addr: "127.0.0.1:5353".to_string(),
            bypass_domains: vec!["vpn.invalid".to_string()],
        };
        assert_eq!(
            smart.resolve_target(&policy),
            DnsTarget::LocalUpstream {
                addr: "127.0.0.1:5353".to_string(),
                bootstrap_servers: policy.bootstrap_servers,
                bypass_domains: vec!["vpn.invalid".to_string()],
            }
        );
    }

    #[test]
    fn validate_profile_detects_nested_group_cycles_and_dangling_refs() {
        let mut doc = ProfileDocument::default();
        doc.groups.push(Group {
            id: "g-a".to_string(),
            name: "A".to_string(),
            strategy: GroupStrategy::Select,
            node_ids: vec!["missing-node".to_string()],
            source_ids: Vec::new(),
            nested_group_ids: vec!["g-b".to_string()],
        });
        doc.groups.push(Group {
            id: "g-b".to_string(),
            name: "B".to_string(),
            strategy: GroupStrategy::UrlTest,
            node_ids: Vec::new(),
            source_ids: Vec::new(),
            nested_group_ids: vec!["g-a".to_string()],
        });

        let errs = validate_profile(&doc).expect_err("must detect cycle and missing node");
        assert!(errs
            .iter()
            .any(|e| matches!(e, ValidationError::GroupCycle { .. })));
        assert!(errs
            .iter()
            .any(|e| matches!(e, ValidationError::MissingNode { node_id, .. } if node_id == "missing-node")));
    }

    #[test]
    fn incoming_references_report_groups_rules_and_active_connection() {
        let mut doc = ProfileDocument::default();
        doc.sources.push(Source {
            id: "src-1".to_string(),
            name: "Test".to_string(),
            kind: SourceKind::LocalManual,
            url: None,
            etag: None,
            updated_at: None,
            enabled: true,
        });
        doc.nodes.push(Node {
            id: "node-1".to_string(),
            source_id: "src-1".to_string(),
            external_key: Some("fp-1".to_string()),
            display_name: "DE-1".to_string(),
            favorite: true,
            protocol: ProtocolConfig {
                protocol: "vless".to_string(),
                transport: Some("tcp".to_string()),
                server: "edge.invalid".to_string(),
                port: 443,
                sni: None,
                utls_fingerprint: None,
                alpn: Vec::new(),
                flow: None,
                mux_enabled: false,
                mtu: None,
                extra: BTreeMap::new(),
                secrets: BTreeMap::new(),
            },
            override_cfg: None,
            dialer_node_id: None,
        });
        doc.groups.push(Group {
            id: "grp-1".to_string(),
            name: "Main".to_string(),
            strategy: GroupStrategy::Select,
            node_ids: vec!["node-1".to_string()],
            source_ids: Vec::new(),
            nested_group_ids: Vec::new(),
        });
        doc.connection_profiles[0].active_target = Some(RuleAction::Node {
            node_id: "node-1".to_string(),
        });

        assert!(validate_profile(&doc).is_ok());
        let refs = incoming_references_for_node(&doc, "node-1");
        assert_eq!(refs.len(), 2);
    }

    #[test]
    fn validate_profile_detects_dialer_cycles_missing_dialer_and_incoming_chain_ref() {
        let mut doc = ProfileDocument::default();
        doc.sources.push(Source {
            id: "src-1".to_string(),
            name: "Test".to_string(),
            kind: SourceKind::LocalManual,
            url: None,
            etag: None,
            updated_at: None,
            enabled: true,
        });
        let proto = || ProtocolConfig {
            protocol: "vless".to_string(),
            transport: Some("tcp".to_string()),
            server: "edge.invalid".to_string(),
            port: 443,
            sni: None,
            utls_fingerprint: None,
            alpn: Vec::new(),
            flow: None,
            mux_enabled: false,
            mtu: None,
            extra: BTreeMap::new(),
            secrets: BTreeMap::new(),
        };
        doc.nodes.push(Node {
            id: "hop-a".to_string(),
            source_id: "src-1".to_string(),
            external_key: None,
            display_name: "Hop-A".to_string(),
            favorite: false,
            protocol: proto(),
            override_cfg: None,
            dialer_node_id: Some("hop-b".to_string()),
        });
        doc.nodes.push(Node {
            id: "hop-b".to_string(),
            source_id: "src-1".to_string(),
            external_key: None,
            display_name: "Hop-B".to_string(),
            favorite: false,
            protocol: proto(),
            override_cfg: None,
            dialer_node_id: Some("hop-a".to_string()),
        });
        doc.nodes.push(Node {
            id: "hop-c".to_string(),
            source_id: "src-1".to_string(),
            external_key: None,
            display_name: "Hop-C".to_string(),
            favorite: false,
            protocol: proto(),
            override_cfg: None,
            dialer_node_id: Some("ghost-hop".to_string()),
        });

        let errs = validate_profile(&doc).expect_err("must catch dialer cycle and missing dialer");
        assert!(errs
            .iter()
            .any(|e| matches!(e, ValidationError::DialerCycle { .. })));
        assert!(errs.iter().any(
            |e| matches!(e, ValidationError::MissingNode { node_id, .. } if node_id == "ghost-hop")
        ));

        let refs = incoming_references_for_node(&doc, "hop-a");
        assert!(refs
            .iter()
            .any(|r| r.owner_kind == "node" && r.owner_id == "hop-b"));
    }
}
