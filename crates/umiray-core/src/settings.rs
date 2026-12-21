//! Структурированная 3-слойная упаковка настроек движков Umiray 2.0 (D-018, T-007, T-012):
//!
//! 1. `VpnSettings` — **Обычный режим**: общие переносимые настройки для всех VPN-движков
//!    (`Mihomo`/`Miray` и `sing-box`): режим перехвата, IPv6, `strict_route`, TUN MTU,
//!    sniffer, перехват DNS, локальный порт, `allow_lan`, уровень логов и health-check.
//! 2. `QdSettings` — **Отдельный блок QD** (только ПК, вне Android): MTU, DNS на TUN,
//!    число потоков захвата (`-readers`), путь к отдельной `client.db` и управление внешней службой.
//! 3. `AdvancedEngineSettings` — **Расширенный режим**: выбор `DnsMode` (`FakeIp` / `RealIp`),
//!    специфичные поля `MihomoAdvancedSettings` и `SingBoxAdvancedSettings` + защищённые `raw_overrides`.
//!    При смене активного движка настройки неактивного движка сохраняются нетронутыми.

use crate::compiler::{validate_native_override_keys, CompileError};
use crate::domain::{EngineKind, KillSwitchMode, ProtectionPolicy};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

pub const MIN_MTU: u16 = 576;
pub const MAX_MTU: u16 = 9000;
pub const MIN_MIXED_PORT: u16 = 1024;
pub const MIN_HEALTH_INTERVAL_SEC: u32 = 30;
pub const MAX_HEALTH_INTERVAL_SEC: u32 = 3600;
pub const MAX_QD_READERS: u8 = 8;

/// Режим перехвата трафика на ПК (на Android всегда используется `Tun` через `VpnService`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InterceptMode {
    /// Локальный HTTP/SOCKS5 порт без прав администратора.
    #[default]
    LocalProxy,
    /// Локальный порт + системный прокси ОС (без прав администратора).
    SystemProxy,
    /// Виртуальный интерфейс TUN через `System Helper` (или Android `VpnService`).
    Tun,
}

/// Уровень подробности лога сетевого ядра.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CoreLogLevel {
    Silent,
    Error,
    Warn,
    #[default]
    Info,
    Debug,
}

/// Режим разрешения DNS в ядре (живёт в расширенном режиме, по умолчанию `FakeIp`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsMode {
    #[default]
    FakeIp,
    RealIp,
}

/// Общие настройки VPN — **Обычный режим** (одинаково транслируются в `Mihomo`/`Miray` и `sing-box`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnSettings {
    #[serde(default)]
    pub intercept_mode: InterceptMode,
    #[serde(default)]
    pub ipv6: bool,
    #[serde(default = "default_true")]
    pub strict_route: bool,
    #[serde(default)]
    pub tun_mtu: Option<u16>,
    #[serde(default = "default_true")]
    pub sniffer_enabled: bool,
    #[serde(default = "default_true")]
    pub dns_hijack: bool,
    #[serde(default = "default_mixed_port")]
    pub mixed_port: u16,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default)]
    pub log_level: CoreLogLevel,
    #[serde(default = "default_health_url")]
    pub health_check_url: String,
    #[serde(default = "default_health_interval")]
    pub health_check_interval_sec: u32,
    /// Включена ли маршрутизация по правилам пресета (выкл — весь трафик идёт в выбранный выход).
    #[serde(default = "default_true")]
    pub routing_enabled: bool,
    /// Включена ли блокировка рекламы (AdBlock).
    #[serde(default)]
    pub adblock_enabled: bool,
}

fn default_true() -> bool {
    true
}

fn default_mixed_port() -> u16 {
    crate::paths::DEFAULT_MIXED_PORT
}

fn default_health_url() -> String {
    "https://www.gstatic.com/generate_204".to_string()
}

fn default_health_interval() -> u32 {
    300
}

impl Default for VpnSettings {
    fn default() -> Self {
        Self {
            intercept_mode: InterceptMode::LocalProxy,
            ipv6: false,
            strict_route: true,
            tun_mtu: None,
            sniffer_enabled: true,
            dns_hijack: true,
            mixed_port: default_mixed_port(),
            allow_lan: false,
            log_level: CoreLogLevel::Info,
            health_check_url: default_health_url(),
            health_check_interval_sec: default_health_interval(),
            routing_enabled: true,
            adblock_enabled: false,
        }
    }
}

/// Настройки автономного режима `QD` (отдельный блок ПК, не смешивается с `VpnSettings`, D-015).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QdSettings {
    #[serde(default = "default_qd_mtu")]
    pub mtu: u16,
    #[serde(default = "default_true")]
    pub dns_enabled: bool,
    #[serde(default = "default_qd_readers")]
    pub capture_readers: u8,
    #[serde(default)]
    pub state_db_path: Option<String>,
    #[serde(default = "default_true")]
    pub manage_external_service: bool,
}

fn default_qd_mtu() -> u16 {
    1500
}

fn default_qd_readers() -> u8 {
    1
}

impl Default for QdSettings {
    fn default() -> Self {
        Self {
            mtu: default_qd_mtu(),
            dns_enabled: true,
            capture_readers: default_qd_readers(),
            state_db_path: None,
            manage_external_service: true,
        }
    }
}

/// Стек TUN в `Mihomo` / `Miray` (`mips` = `mipstack`, дефолт в v1.19.31+).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MihomoTunStack {
    #[default]
    Mixed,
    Mips,
    System,
    Gvisor,
}

impl MihomoTunStack {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mixed => "mixed",
            Self::Mips => "mips",
            Self::System => "system",
            Self::Gvisor => "gvisor",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MihomoProcessMode {
    #[default]
    Strict,
    Always,
    Off,
}

impl MihomoProcessMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Always => "always",
            Self::Off => "off",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MihomoGeoLoader {
    #[default]
    MemConservative,
    Standard,
}

impl MihomoGeoLoader {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MemConservative => "memconservative",
            Self::Standard => "standard",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MihomoDnsCache {
    #[default]
    Arc,
    Lru,
}

impl MihomoDnsCache {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Arc => "arc",
            Self::Lru => "lru",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MihomoFakeIpFilterMode {
    #[default]
    Blacklist,
    Whitelist,
    Rule,
}

impl MihomoFakeIpFilterMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blacklist => "blacklist",
            Self::Whitelist => "whitelist",
            Self::Rule => "rule",
        }
    }
}

/// Специфичные расширенные настройки `Mihomo` и `Miray`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MihomoAdvancedSettings {
    #[serde(default)]
    pub stack: MihomoTunStack,
    #[serde(default)]
    pub device_name: Option<String>,
    #[serde(default)]
    pub endpoint_independent_nat: bool,
    #[serde(default)]
    pub udp_timeout_sec: Option<u32>,
    #[serde(default)]
    pub find_process_mode: MihomoProcessMode,
    #[serde(default)]
    pub tcp_concurrent: bool,
    #[serde(default = "default_true")]
    pub unified_delay: bool,
    #[serde(default)]
    pub geodata_loader: MihomoGeoLoader,
    #[serde(default)]
    pub prefer_h3: bool,
    #[serde(default)]
    pub cache_algorithm: MihomoDnsCache,
    #[serde(default)]
    pub fake_ip_filter_mode: MihomoFakeIpFilterMode,
    #[serde(default)]
    pub extra_fake_ip_filters: Vec<String>,
    /// Безопасный текстовый escape hatch (проверяется по `PROTECTED_NATIVE_KEYS`).
    #[serde(default)]
    pub raw_overrides: BTreeMap<String, serde_json::Value>,
}

impl Default for MihomoAdvancedSettings {
    fn default() -> Self {
        Self {
            stack: MihomoTunStack::Mixed,
            device_name: None,
            endpoint_independent_nat: false,
            udp_timeout_sec: None,
            find_process_mode: MihomoProcessMode::Strict,
            tcp_concurrent: false,
            unified_delay: true,
            geodata_loader: MihomoGeoLoader::MemConservative,
            prefer_h3: false,
            cache_algorithm: MihomoDnsCache::Arc,
            fake_ip_filter_mode: MihomoFakeIpFilterMode::Blacklist,
            extra_fake_ip_filters: Vec::new(),
            raw_overrides: BTreeMap::new(),
        }
    }
}

/// Стек TUN в `sing-box` (`Auto` опускает поле `stack`, т.к. оно deprecated в 1.15+).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SingBoxTunStack {
    #[default]
    Auto,
    System,
    Mixed,
    Gvisor,
}

impl SingBoxTunStack {
    pub fn as_opt_str(self) -> Option<&'static str> {
        match self {
            Self::Auto => None,
            Self::System => Some("system"),
            Self::Mixed => Some("mixed"),
            Self::Gvisor => Some("gvisor"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SingBoxDnsStrategy {
    PreferIpv4,
    PreferIpv6,
    Ipv4Only,
    Ipv6Only,
}

impl SingBoxDnsStrategy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PreferIpv4 => "prefer_ipv4",
            Self::PreferIpv6 => "prefer_ipv6",
            Self::Ipv4Only => "ipv4_only",
            Self::Ipv6Only => "ipv6_only",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SingBoxRejectMethod {
    #[default]
    Default,
    Drop,
}

/// Взаимоисключающий режим TLS-фрагментации в `sing-box 1.14+` (`tls_fragment` vs `tls_record_fragment`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SingBoxTlsFragmentMode {
    #[default]
    Off,
    /// Фрагментация TLS ClientHello (`tls_fragment: true`, поддерживает `tls_fragment_fallback_delay`).
    ClientHello,
    /// Фрагментация TLS-записей (`tls_record_fragment: true`).
    TlsRecord,
}

/// Специфичные расширенные настройки `sing-box 1.14+` (ПК и Android).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SingBoxAdvancedSettings {
    /// Linux nftables/iptables перенаправление (автоматически подавляется при `KillSwitchMode::SingleOwner`).
    #[serde(default)]
    pub auto_redirect: bool,
    #[serde(default)]
    pub stack: SingBoxTunStack,
    #[serde(default)]
    pub interface_name: Option<String>,
    #[serde(default)]
    pub endpoint_independent_nat: bool,
    #[serde(default)]
    pub udp_timeout_sec: Option<u32>,
    /// Нативный обход DPI в `sing-box`: взаимоисключающий выбор (`Off` / `ClientHello` / `TlsRecord`).
    #[serde(default)]
    pub tls_fragment_mode: SingBoxTlsFragmentMode,
    #[serde(default)]
    pub tls_fragment_fallback_delay_ms: Option<u32>,
    #[serde(default)]
    pub dns_strategy: Option<SingBoxDnsStrategy>,
    #[serde(default)]
    pub independent_dns_cache: bool,
    #[serde(default)]
    pub dns_disable_cache: bool,
    #[serde(default)]
    pub dns_disable_expire: bool,
    #[serde(default)]
    pub reject_method: SingBoxRejectMethod,
    #[serde(default)]
    pub sniff_timeout_ms: Option<u32>,
    /// Безопасный текстовый escape hatch (проверяется по `PROTECTED_NATIVE_KEYS`).
    #[serde(default)]
    pub raw_overrides: BTreeMap<String, serde_json::Value>,
}

impl Default for SingBoxAdvancedSettings {
    fn default() -> Self {
        Self {
            auto_redirect: false,
            stack: SingBoxTunStack::Auto,
            interface_name: None,
            endpoint_independent_nat: false,
            udp_timeout_sec: None,
            tls_fragment_mode: SingBoxTlsFragmentMode::Off,
            tls_fragment_fallback_delay_ms: None,
            dns_strategy: None,
            independent_dns_cache: false,
            dns_disable_cache: false,
            dns_disable_expire: false,
            reject_method: SingBoxRejectMethod::Default,
            sniff_timeout_ms: None,
            raw_overrides: BTreeMap::new(),
        }
    }
}

/// Контейнер расширенного режима в `ConnectionProfile`:
/// хранит общий расширенный `dns_mode` и отдельные блоки каждого ядра без потери при переключении.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvancedEngineSettings {
    #[serde(default)]
    pub dns_mode: DnsMode,
    #[serde(default)]
    pub mihomo: MihomoAdvancedSettings,
    #[serde(default)]
    pub singbox: SingBoxAdvancedSettings,
}

/// Пояснение, когда политика безопасности (например, Kill Switch `SingleOwner`) перекрыла
/// эффективное значение настройки без изменения сохранённой галочки пользователя.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveSettingOverride {
    pub field: String,
    pub saved_value: String,
    pub effective_value: String,
    pub reason: String,
}

/// Снимок всех настроек для GUI / CLI / MCP с эффективными перекрытиями.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsBundle {
    pub active_engine: EngineKind,
    pub vpn: VpnSettings,
    pub qd: QdSettings,
    pub advanced: AdvancedEngineSettings,
    pub effective_overrides: Vec<EffectiveSettingOverride>,
}

/// Вычисляет эффективные перекрытия настроек ядра с учётом политики защиты (D-014).
pub fn compute_effective_overrides(
    engine: EngineKind,
    vpn: &VpnSettings,
    advanced: &AdvancedEngineSettings,
    protection: &ProtectionPolicy,
) -> Vec<EffectiveSettingOverride> {
    let mut out = Vec::new();
    let disable_fw = protection.should_disable_engine_firewall();

    if disable_fw && vpn.strict_route {
        out.push(EffectiveSettingOverride {
            field: "vpn.strict_route".to_string(),
            saved_value: "true".to_string(),
            effective_value: "false".to_string(),
            reason: "Файрволом ОС управляет System Helper (режим Kill Switch SingleOwner). Чтобы использовать strict-route ядра, включите экспериментальный Fallback Guard.".to_string(),
        });
    }

    if disable_fw && matches!(engine, EngineKind::SingBox) && advanced.singbox.auto_redirect {
        out.push(EffectiveSettingOverride {
            field: "advanced.singbox.auto_redirect".to_string(),
            saved_value: "true".to_string(),
            effective_value: "false".to_string(),
            reason: "В режиме Kill Switch SingleOwner встроенный auto_redirect sing-box отключён во избежание конфликта таблиц nftables.".to_string(),
        });
    }

    if !disable_fw
        && protection.kill_switch_enabled
        && matches!(protection.mode, KillSwitchMode::ExperimentalFallbackGuard)
        && !vpn.strict_route
    {
        out.push(EffectiveSettingOverride {
            field: "vpn.strict_route".to_string(),
            saved_value: "false".to_string(),
            effective_value: "false".to_string(),
            reason: "Включён экспериментальный Fallback Guard, но strict_route ядра выключен вручную.".to_string(),
        });
    }

    out
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SettingsValidationError {
    #[error("недопустимый TUN MTU {actual} (допустимо {MIN_MTU}..={MAX_MTU})")]
    InvalidMtu { actual: u16 },
    #[error("недопустимый локальный порт {actual} (допустимо {MIN_MIXED_PORT}..=65535)")]
    InvalidMixedPort { actual: u16 },
    #[error("недопустимый интервал проверки узлов {actual} с (допустимо {MIN_HEALTH_INTERVAL_SEC}..={MAX_HEALTH_INTERVAL_SEC})")]
    InvalidHealthInterval { actual: u32 },
    #[error("URL проверки узлов должен начинаться с http:// или https://")]
    InvalidHealthUrl,
    #[error("недопустимое число потоков захвата QD {actual} (допустимо 1..={MAX_QD_READERS})")]
    InvalidQdReaders { actual: u8 },
    #[error("недопустимое защищённое поле в raw_overrides ({engine}): «{key}»")]
    ProtectedRawKey { engine: String, key: String },
}

pub fn validate_vpn_settings(s: &VpnSettings) -> Result<(), SettingsValidationError> {
    if let Some(mtu) = s.tun_mtu {
        if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
            return Err(SettingsValidationError::InvalidMtu { actual: mtu });
        }
    }
    if s.mixed_port < MIN_MIXED_PORT {
        return Err(SettingsValidationError::InvalidMixedPort {
            actual: s.mixed_port,
        });
    }
    if !(MIN_HEALTH_INTERVAL_SEC..=MAX_HEALTH_INTERVAL_SEC).contains(&s.health_check_interval_sec) {
        return Err(SettingsValidationError::InvalidHealthInterval {
            actual: s.health_check_interval_sec,
        });
    }
    if !s.health_check_url.starts_with("http://") && !s.health_check_url.starts_with("https://") {
        return Err(SettingsValidationError::InvalidHealthUrl);
    }
    Ok(())
}

pub fn validate_qd_settings(s: &QdSettings) -> Result<(), SettingsValidationError> {
    if !(MIN_MTU..=MAX_MTU).contains(&s.mtu) {
        return Err(SettingsValidationError::InvalidMtu { actual: s.mtu });
    }
    if s.capture_readers == 0 || s.capture_readers > MAX_QD_READERS {
        return Err(SettingsValidationError::InvalidQdReaders {
            actual: s.capture_readers,
        });
    }
    Ok(())
}

pub fn validate_advanced_settings(
    s: &AdvancedEngineSettings,
) -> Result<(), SettingsValidationError> {
    if let Err(CompileError::ProtectedNativeKey { key }) =
        validate_native_override_keys(s.mihomo.raw_overrides.keys().map(String::as_str))
    {
        return Err(SettingsValidationError::ProtectedRawKey {
            engine: "mihomo".to_string(),
            key,
        });
    }
    if let Err(CompileError::ProtectedNativeKey { key }) =
        validate_native_override_keys(s.singbox.raw_overrides.keys().map(String::as_str))
    {
        return Err(SettingsValidationError::ProtectedRawKey {
            engine: "sing-box".to_string(),
            key,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_vpn_qd_and_advanced_settings_bounds() {
        assert!(validate_vpn_settings(&VpnSettings::default()).is_ok());
        assert!(validate_qd_settings(&QdSettings::default()).is_ok());
        assert!(validate_advanced_settings(&AdvancedEngineSettings::default()).is_ok());

        let bad_mtu = VpnSettings {
            tun_mtu: Some(100),
            ..VpnSettings::default()
        };
        assert!(matches!(
            validate_vpn_settings(&bad_mtu),
            Err(SettingsValidationError::InvalidMtu { actual: 100 })
        ));

        let bad_port = VpnSettings {
            mixed_port: 80,
            ..VpnSettings::default()
        };
        assert!(matches!(
            validate_vpn_settings(&bad_port),
            Err(SettingsValidationError::InvalidMixedPort { actual: 80 })
        ));

        let bad_qd = QdSettings {
            capture_readers: 0,
            ..QdSettings::default()
        };
        assert!(matches!(
            validate_qd_settings(&bad_qd),
            Err(SettingsValidationError::InvalidQdReaders { actual: 0 })
        ));

        let mut bad_adv = AdvancedEngineSettings::default();
        bad_adv
            .singbox
            .raw_overrides
            .insert("inbounds".to_string(), serde_json::json!([]));
        assert!(matches!(
            validate_advanced_settings(&bad_adv),
            Err(SettingsValidationError::ProtectedRawKey { .. })
        ));
    }

    #[test]
    fn effective_overrides_report_killswitch_single_owner_without_mutating_saved_values() {
        let vpn = VpnSettings {
            strict_route: true,
            ..VpnSettings::default()
        };
        let mut adv = AdvancedEngineSettings::default();
        adv.singbox.auto_redirect = true;

        let ks = ProtectionPolicy {
            kill_switch_enabled: true,
            mode: KillSwitchMode::SingleOwner,
            ..ProtectionPolicy::default()
        };

        let overrides = compute_effective_overrides(EngineKind::SingBox, &vpn, &adv, &ks);
        assert_eq!(overrides.len(), 2);
        assert!(vpn.strict_route);
        assert!(adv.singbox.auto_redirect);
    }
}
