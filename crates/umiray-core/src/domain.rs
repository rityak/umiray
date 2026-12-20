//! Базовые доменные сущности Umiray 2.0 (`docs/architecture/domain.md`, D-013…D-016).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Устойчивый идентификатор ревизии состояния профиля.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default)]
pub struct Revision(pub u64);

impl Revision {
    pub fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

/// Поддерживаемые семейства сетевых движков.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EngineKind {
    Mihomo,
    Miray,
    SingBox,
    /// Автономный режим QuickDive (MIT, только ПК, отдельная `client.db`).
    Qd,
}

impl EngineKind {
    /// Движок разрешён на Android (D-013: только `sing-box` через `libbox`).
    pub fn supported_on_android(self) -> bool {
        matches!(self, Self::SingBox)
    }

    /// Движок входит в поставку `Desktop Full` (D-015: только `Mihomo`).
    pub fn bundled_in_desktop_full(self) -> bool {
        matches!(self, Self::Mihomo)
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

/// Ссылка на источник или локальную коллекцию узлов.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    pub id: String,
    pub name: String,
    pub kind: SourceKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SourceKind {
    SubscriptionUrl,
    LocalManual,
    ImportedFile,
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
    /// Чувствительные поля (UUID, password, privateKey, shortId, token) — никогда не выдаются в MCP.
    pub secrets: BTreeMap<String, String>,
}

/// Логический узел VPN в каталоге.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub source_id: String,
    pub display_name: String,
    pub favorite: bool,
    pub protocol: ProtocolConfig,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_delivery_and_android_rules_match_decisions() {
        assert!(EngineKind::SingBox.supported_on_android());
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
}
