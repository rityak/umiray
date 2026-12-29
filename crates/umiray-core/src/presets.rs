//! Готовые пресеты маршрутизации MVP 2.0 (совместимые с Mihomo/Miray и sing-box 1.14+).

use crate::domain::{DnsAuthority, DnsPolicy, RouteProfile, Rule, RuleAction, RuleMatcher};
use serde::{Deserialize, Serialize};

/// Описание встроенного пресета маршрутизации для GUI/CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltinPresetInfo {
    pub id: String,
    pub name: String,
    pub description: String,
}

/// Список встроенных пресетов маршрутизации MVP 2.0.
pub fn builtin_presets() -> Vec<BuiltinPresetInfo> {
    vec![
        BuiltinPresetInfo {
            id: "route-default".to_string(),
            name: "Всё через VPN (кроме LAN)".to_string(),
            description: "Локальные подсети напрямую, остальной трафик через выбранный выход VPN."
                .to_string(),
        },
        BuiltinPresetInfo {
            id: "preset-smart-ru".to_string(),
            name: "Умный режим (РФ и LAN напрямую)".to_string(),
            description: "Домены .ru/.рф, IP-адреса РФ и локальная сеть идут напрямую, остальное — через VPN."
                .to_string(),
        },
        BuiltinPresetInfo {
            id: "preset-direct-only".to_string(),
            name: "Прямой выход (только выбранные)".to_string(),
            description: "Весь трафик идёт напрямую, кроме явно добавленных правил."
                .to_string(),
        },
    ]
}

/// Прямые маршруты для локальных подсетей IPv4 и IPv6.
pub fn lan_direct_rules(prefix: &str) -> impl Iterator<Item = Rule> + '_ {
    [
        ("10", "10.0.0.0/8"),
        ("172", "172.16.0.0/12"),
        ("192", "192.168.0.0/16"),
        ("ula", "fc00::/7"),
        ("link-local", "fe80::/10"),
    ]
        .into_iter()
        .map(move |(suffix, cidr)| Rule {
            id: format!("{prefix}-lan-{suffix}"),
            matcher: RuleMatcher::Cidr {
                value: cidr.to_string(),
                no_resolve: true,
            },
            action: RuleAction::Direct,
            only_engines: None,
        })
}

/// Строит готовый `RouteProfile` по ID встроенного пресета.
pub fn build_builtin_route_profile(preset_id: &str, adblock_enabled: bool) -> Option<RouteProfile> {
    let mut rules: Vec<_> = lan_direct_rules(preset_id).collect();

    if adblock_enabled {
        rules.insert(
            0,
            Rule {
                id: format!("{preset_id}-adblock"),
                matcher: RuleMatcher::DomainSuffix {
                    value: "doubleclick.net".to_string(),
                },
                action: RuleAction::Block,
                only_engines: None,
            },
        );
    }

    match preset_id {
        "route-default" => Some(RouteProfile {
            id: "route-default".to_string(),
            name: "Всё через VPN (кроме LAN)".to_string(),
            default_action: RuleAction::Direct,
            rules,
            dns_policy: DnsPolicy::default(),
            dns_authority: DnsAuthority::EngineManaged,
        }),
        "preset-smart-ru" => {
            rules.push(Rule {
                id: "preset-smart-ru-suffix".to_string(),
                matcher: RuleMatcher::DomainSuffix {
                    value: "ru".to_string(),
                },
                action: RuleAction::Direct,
                only_engines: None,
            });
            rules.push(Rule {
                id: "preset-smart-ru-rf".to_string(),
                matcher: RuleMatcher::DomainSuffix {
                    value: "xn--p1ai".to_string(),
                },
                action: RuleAction::Direct,
                only_engines: None,
            });
            rules.push(Rule {
                id: "preset-smart-ru-ip".to_string(),
                matcher: RuleMatcher::RuleSet {
                    id: "geoip:ru".to_string(),
                },
                action: RuleAction::Direct,
                only_engines: None,
            });
            Some(RouteProfile {
                id: "preset-smart-ru".to_string(),
                name: "Умный режим (РФ и LAN напрямую)".to_string(),
                default_action: RuleAction::Direct,
                rules,
                dns_policy: DnsPolicy::default(),
                dns_authority: DnsAuthority::EngineManaged,
            })
        }
        "preset-direct-only" => Some(RouteProfile {
            id: "preset-direct-only".to_string(),
            name: "Прямой выход (только выбранные)".to_string(),
            default_action: RuleAction::Direct,
            rules,
            dns_policy: DnsPolicy::default(),
            dns_authority: DnsAuthority::EngineManaged,
        }),
        _ => None,
    }
}
