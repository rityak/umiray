//! Платформенные генераторы Kill Switch (T-008, D-014, `docs/architecture/security.md`).
//!
//! Поддерживают:
//! - Linux: выделенная таблица `table inet umiray_ks` (`nftables`), не трогает чужие таблицы;
//! - Windows: выделенный WFP sublayer (`UMIRAY_WFP_SUBLAYER_GUID`) с фильтрами по AppID/TUN;
//! - macOS: якорь PF `com.umiray` с refcount (`pfctl -E` / `pfctl -X`), без Network Extension.
//!
//! Оба режима (D-014):
//! - `KillSwitchMode::SingleOwner` (по умолчанию): файрволом ОС владеет только `System Helper`;
//! - `KillSwitchMode::ExperimentalFallbackGuard`: совместим со `strict-route` ядра, страхует падение TUN.
//! Явный `DIRECT` через процесс ядра разрешён; `Service Network` и `Bootstrap DNS` — отдельные опции.

use serde::{Deserialize, Serialize};
use umiray_core::domain::{KillSwitchMode, ProtectionPolicy};

pub const LINUX_NFT_TABLE: &str = "umiray_ks";
pub const MACOS_PF_ANCHOR: &str = "com.umiray";
pub const WINDOWS_WFP_SUBLAYER_GUID: &str = "7f8b1c40-6b4d-4d8e-9b2a-3f5a91d20001";

/// Конечный автомат состояния постоянного Kill Switch (`docs/architecture/security.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum KillSwitchState {
    #[default]
    Disabled,
    Applying,
    Blocked,
    Connecting,
    Protected,
    Switching,
    Degraded { reason: String },
}

/// Контекст системных параметров, необходимый для генерации правил ОС.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallContext {
    pub tun_interfaces: Vec<String>,
    pub core_fwmark: u32,
    pub service_fwmark: u32,
    /// Метка трафика QD на Linux (`SO_MARK = 0x5d71`, D-206).
    pub qd_fwmark: u32,
    pub core_uid: Option<u32>,
    pub service_uid: Option<u32>,
    pub core_app_paths: Vec<String>,
    pub service_app_paths: Vec<String>,
    pub bootstrap_dns_ips: Vec<String>,
}

impl Default for FirewallContext {
    fn default() -> Self {
        Self {
            tun_interfaces: vec![
                "tun*".to_string(),
                "utun*".to_string(),
                "umiray*".to_string(),
                "qd*".to_string(),
            ],
            core_fwmark: umiray_core::domain::LINUX_CORE_FWMARK,
            service_fwmark: 0x1020,
            qd_fwmark: 0x5d71,
            core_uid: None,
            service_uid: None,
            core_app_paths: vec![
                r"C:\Program Files\Umiray\cores\mihomo.exe".to_string(),
                r"C:\Program Files\Umiray\cores\sing-box.exe".to_string(),
            ],
            service_app_paths: vec![r"C:\Program Files\Umiray\umiray-service.exe".to_string()],
            bootstrap_dns_ips: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
        }
    }
}

/// Генерирует правила Linux `nftables` в выделенной таблице `table inet umiray_ks`.
///
/// Не использует `flush ruleset` — управляет исключительно собственной таблицей.
pub fn render_linux_nftables(policy: &ProtectionPolicy, ctx: &FirewallContext) -> String {
    if !policy.kill_switch_enabled {
        return render_linux_nftables_teardown();
    }

    let priority = match policy.mode {
        KillSwitchMode::SingleOwner => "0",
        // В экспериментальном Fallback Guard ставим приоритет чуть ниже стандартного filter,
        // чтобы не конфликтовать со strict-route пока TUN активен, но отсекать утечки при его исчезновении.
        KillSwitchMode::ExperimentalFallbackGuard => "10",
    };

    let mut lines = vec![
        format!("# Umiray 2.0 Kill Switch ({:?})", policy.mode),
        format!("table inet {LINUX_NFT_TABLE}"),
        format!("delete table inet {LINUX_NFT_TABLE}"),
        format!("table inet {LINUX_NFT_TABLE} {{"),
        "  chain output {".to_string(),
        format!("    type filter hook output priority {priority}; policy drop;"),
        "    oifname \"lo\" accept".to_string(),
        "    ct state established,related accept".to_string(),
    ];

    // Трафик в TUN-интерфейс всегда разрешён
    for iface in &ctx.tun_interfaces {
        lines.push(format!("    oifname \"{}\" accept", sanitize_token(iface)));
    }

    // Трафик самого процесса ядра (включая явные DIRECT-правила D-014 и исходящий VPN-туннель)
    lines.push(format!("    meta mark 0x{:x} accept", ctx.core_fwmark));
    if let Some(uid) = ctx.core_uid {
        lines.push(format!("    meta skuid {uid} accept"));
    }

    // Опция локальной сети (IPv4 + IPv6)
    if policy.allow_lan {
        lines.push(
            "    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept"
                .to_string(),
        );
        lines.push("    ip6 daddr { fc00::/7, fe80::/10 } accept".to_string());
    }

    // Опция Service Network (скачивание ядер, обновлений, подписок, QD без самоблокировки, D-206)
    if policy.allow_service_network {
        lines.push(format!("    meta mark 0x{:x} accept", ctx.service_fwmark));
        lines.push(format!("    meta mark 0x{:x} accept", ctx.qd_fwmark));
        if let Some(uid) = ctx.service_uid {
            lines.push(format!("    meta skuid {uid} accept"));
        }
    }

    // Опция Bootstrap DNS (разрешение адресов VPN-серверов в состоянии Blocked/Connecting)
    if policy.allow_bootstrap_dns {
        let (v4, v6) = split_ip_families(&ctx.bootstrap_dns_ips);
        if !v4.is_empty() {
            let set = v4.join(", ");
            lines.push(format!("    ip daddr {{ {set} }} udp dport {{ 53, 443 }} accept"));
            lines.push(format!("    ip daddr {{ {set} }} tcp dport {{ 53, 443, 853 }} accept"));
        }
        if !v6.is_empty() {
            let set = v6.join(", ");
            lines.push(format!("    ip6 daddr {{ {set} }} udp dport {{ 53, 443 }} accept"));
            lines.push(format!("    ip6 daddr {{ {set} }} tcp dport {{ 53, 443, 853 }} accept"));
        }
    }

    lines.push("    counter drop".to_string());
    lines.push("  }".to_string());
    lines.push("}".to_string());
    lines.join("\n")
}

/// Безопасное аварийное снятие Kill Switch на Linux без затрагивания чужих правил.
pub fn render_linux_nftables_teardown() -> String {
    format!("table inet {LINUX_NFT_TABLE}\ndelete table inet {LINUX_NFT_TABLE}")
}

/// Описание фильтра Windows Filtering Platform (WFP) в выделенном sublayer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WfpFilterSpec {
    pub name: String,
    pub action: String,
    pub weight: u16,
    pub match_detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsWfpPlan {
    pub sublayer_guid: String,
    pub mode: KillSwitchMode,
    pub active: bool,
    pub filters: Vec<WfpFilterSpec>,
}

/// Строит декларативный план WFP-фильтров для Windows Service `UmirayHelper`.
pub fn build_windows_wfp_plan(policy: &ProtectionPolicy, ctx: &FirewallContext) -> WindowsWfpPlan {
    if !policy.kill_switch_enabled {
        return WindowsWfpPlan {
            sublayer_guid: WINDOWS_WFP_SUBLAYER_GUID.to_string(),
            mode: policy.mode,
            active: false,
            filters: Vec::new(),
        };
    }

    let base_weight = match policy.mode {
        KillSwitchMode::SingleOwner => 1000,
        KillSwitchMode::ExperimentalFallbackGuard => 500,
    };

    let mut filters = vec![
        WfpFilterSpec {
            name: "umiray-permit-loopback".to_string(),
            action: "FWP_ACTION_PERMIT".to_string(),
            weight: base_weight + 90,
            match_detail: "loopback v4/v6".to_string(),
        },
        WfpFilterSpec {
            name: "umiray-permit-tun".to_string(),
            action: "FWP_ACTION_PERMIT".to_string(),
            weight: base_weight + 80,
            match_detail: format!("interfaces={:?}", ctx.tun_interfaces),
        },
    ];

    for (idx, app) in ctx.core_app_paths.iter().enumerate() {
        filters.push(WfpFilterSpec {
            name: format!("umiray-permit-core-{idx}"),
            action: "FWP_ACTION_PERMIT".to_string(),
            weight: base_weight + 70,
            match_detail: format!("AppID={app} (allows VPN tunnel & explicit DIRECT)"),
        });
    }

    if policy.allow_lan {
        filters.push(WfpFilterSpec {
            name: "umiray-permit-lan".to_string(),
            action: "FWP_ACTION_PERMIT".to_string(),
            weight: base_weight + 60,
            match_detail: "RFC1918 + link-local + IPv6 ULA".to_string(),
        });
    }

    if policy.allow_service_network {
        for (idx, app) in ctx.service_app_paths.iter().enumerate() {
            filters.push(WfpFilterSpec {
                name: format!("umiray-permit-service-network-{idx}"),
                action: "FWP_ACTION_PERMIT".to_string(),
                weight: base_weight + 50,
                match_detail: format!("AppID={app}"),
            });
        }
    }

    if policy.allow_bootstrap_dns && !ctx.bootstrap_dns_ips.is_empty() {
        filters.push(WfpFilterSpec {
            name: "umiray-permit-bootstrap-dns".to_string(),
            action: "FWP_ACTION_PERMIT".to_string(),
            weight: base_weight + 40,
            match_detail: format!("dst={:?} ports=53,443,853", ctx.bootstrap_dns_ips),
        });
    }

    filters.push(WfpFilterSpec {
        name: "umiray-block-all-v4".to_string(),
        action: "FWP_ACTION_BLOCK".to_string(),
        weight: base_weight,
        match_detail: "ALE_AUTH_CONNECT_V4 all".to_string(),
    });
    filters.push(WfpFilterSpec {
        name: "umiray-block-all-v6".to_string(),
        action: "FWP_ACTION_BLOCK".to_string(),
        weight: base_weight,
        match_detail: "ALE_AUTH_CONNECT_V6 all".to_string(),
    });

    WindowsWfpPlan {
        sublayer_guid: WINDOWS_WFP_SUBLAYER_GUID.to_string(),
        mode: policy.mode,
        active: true,
        filters,
    }
}

/// Генерирует правила якоря PF `com.umiray` для macOS (`LaunchDaemon`, без Network Extension).
pub fn render_macos_pf_anchor(policy: &ProtectionPolicy, ctx: &FirewallContext) -> String {
    if !policy.kill_switch_enabled {
        return format!("# Anchor {MACOS_PF_ANCHOR} disabled (run: pfctl -a {MACOS_PF_ANCHOR} -F all)");
    }

    let mut lines = vec![
        format!("# Umiray 2.0 macOS PF anchor {MACOS_PF_ANCHOR} ({:?})", policy.mode),
        "pass out quick on lo0 all".to_string(),
        "pass out quick on { utun0, utun1, utun2, utun3, utun4, utun5, utun6, utun7, utun8, utun9, utun10, utun11, utun12, utun13, utun14, utun15 } all"
            .to_string(),
    ];

    if let Some(uid) = ctx.core_uid {
        lines.push(format!("pass out quick proto {{ tcp, udp }} user {uid} keep state"));
    }
    if policy.allow_lan {
        lines.push(
            "pass out quick inet to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }"
                .to_string(),
        );
        lines.push("pass out quick inet6 to { fc00::/7, fe80::/10 }".to_string());
    }
    if policy.allow_service_network {
        if let Some(uid) = ctx.service_uid {
            lines.push(format!("pass out quick proto {{ tcp, udp }} user {uid} keep state"));
        }
    }
    if policy.allow_bootstrap_dns {
        let (v4, v6) = split_ip_families(&ctx.bootstrap_dns_ips);
        if !v4.is_empty() {
            lines.push(format!(
                "pass out quick inet proto {{ udp, tcp }} to {{ {} }} port {{ 53, 443, 853 }}",
                v4.join(", ")
            ));
        }
        if !v6.is_empty() {
            lines.push(format!(
                "pass out quick inet6 proto {{ udp, tcp }} to {{ {} }} port {{ 53, 443, 853 }}",
                v6.join(", ")
            ));
        }
    }
    lines.push("block drop out quick all".to_string());
    lines.join("\n")
}

fn split_ip_families(ips: &[String]) -> (Vec<String>, Vec<String>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for ip in ips {
        let cleaned = ip.trim();
        if cleaned.is_empty() {
            continue;
        }
        if cleaned.parse::<std::net::Ipv4Addr>().is_ok() {
            v4.push(cleaned.to_string());
        } else if cleaned.parse::<std::net::Ipv6Addr>().is_ok() {
            v6.push(cleaned.to_string());
        }
    }
    (v4, v6)
}

fn sanitize_token(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '*' | '-' | '_'))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_nftables_handles_single_owner_fallback_guard_options_and_teardown() {
        let ctx = FirewallContext {
            core_uid: Some(999),
            service_uid: Some(1000),
            bootstrap_dns_ips: vec!["1.1.1.1".to_string(), "2606:4700:4700::1111".to_string()],
            ..FirewallContext::default()
        };

        let mut policy = ProtectionPolicy {
            kill_switch_enabled: true,
            mode: KillSwitchMode::SingleOwner,
            allow_lan: true,
            allow_service_network: true,
            allow_bootstrap_dns: true,
        };

        let rules = render_linux_nftables(&policy, &ctx);
        assert!(rules.contains("table inet umiray_ks"));
        assert!(!rules.contains("flush ruleset"));
        assert!(rules.contains("priority 0; policy drop;"));
        assert!(rules.contains("meta mark 0x1010 accept"));
        assert!(rules.contains("meta skuid 1000 accept"));
        assert!(rules.contains("1.1.1.1"));
        assert!(rules.contains("2606:4700:4700::1111"));

        // Отключаем опции Service Network и Bootstrap DNS
        policy.allow_service_network = false;
        policy.allow_bootstrap_dns = false;
        policy.mode = KillSwitchMode::ExperimentalFallbackGuard;
        let fg_rules = render_linux_nftables(&policy, &ctx);
        assert!(fg_rules.contains("priority 10; policy drop;"));
        assert!(!fg_rules.contains("meta mark 0x1020 accept"));
        assert!(!fg_rules.contains("1.1.1.1"));

        // Отключение Kill Switch удаляет только таблицу umiray_ks
        policy.kill_switch_enabled = false;
        let teardown = render_linux_nftables(&policy, &ctx);
        assert_eq!(teardown, "table inet umiray_ks\ndelete table inet umiray_ks");
    }

    #[test]
    fn windows_wfp_and_macos_pf_plans_reflect_policy_options() {
        let ctx = FirewallContext {
            core_uid: Some(501),
            service_uid: Some(502),
            ..FirewallContext::default()
        };
        let policy = ProtectionPolicy {
            kill_switch_enabled: true,
            mode: KillSwitchMode::SingleOwner,
            allow_lan: true,
            allow_service_network: true,
            allow_bootstrap_dns: true,
        };

        let wfp = build_windows_wfp_plan(&policy, &ctx);
        assert!(wfp.active);
        assert_eq!(wfp.sublayer_guid, WINDOWS_WFP_SUBLAYER_GUID);
        assert!(wfp.filters.iter().any(|f| f.name == "umiray-permit-bootstrap-dns"));
        assert!(wfp.filters.iter().any(|f| f.name == "umiray-block-all-v6"));

        let pf = render_macos_pf_anchor(&policy, &ctx);
        assert!(pf.contains("com.umiray"));
        assert!(pf.contains("pass out quick on lo0 all"));
        assert!(pf.contains("block drop out quick all"));
        assert!(pf.contains("1.1.1.1"));
    }
}
