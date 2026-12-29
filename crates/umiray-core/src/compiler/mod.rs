//! Компиляторы конфигураций ядер (`Mihomo`/`Miray`, `sing-box`), унификация `.mrs`/`.srs`,
//! защищённые нативные поля и деградация групп (T-007, D-005, D-014, D-016).

pub mod mihomo;
pub mod ruleset;
#[cfg(not(target_os = "android"))]
pub mod singbox;

use crate::compiler::ruleset::RuleSetCatalog;
use crate::domain::{
    DnsTarget, EngineKind, Group, GroupStrategy, ProfileDocument, ProtectionPolicy,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

fn wireguard_reserved(value: &str) -> Option<[u8; 3]> {
    let mut fields = value.split(',');
    let bytes = [
        fields.next()?.parse().ok()?,
        fields.next()?.parse().ok()?,
        fields.next()?.parse().ok()?,
    ];
    fields.next().is_none().then_some(bytes)
}

/// Ключи нативных секций, которые пользователь и MCP не вправе переопределять вручную.
pub const PROTECTED_NATIVE_KEYS: &[&str] = &[
    "external-controller",
    "external-controller-unix",
    "external-controller-pipe",
    "secret",
    "inbounds",
    "listeners",
    "tun",
    "kill-switch",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CompileError {
    #[error("нативная секция пытается перекрыть защищённое поле «{key}»")]
    ProtectedNativeKey { key: String },
    #[error(
        "движок {engine:?} не поддерживает обязательный транспорт «{transport}» в группе «{group}»"
    )]
    UnsupportedTransport {
        engine: EngineKind,
        group: String,
        transport: String,
    },
    #[error("в группе «{group}» не осталось совместимых узлов для движка {engine:?}")]
    EmptyGroupAfterFiltering { engine: EngineKind, group: String },
    #[error("набор правил «{id}» отсутствует в каталоге rule-set")]
    MissingRuleSet { id: String },
    #[error("режим QD или Xray использует автономный адаптер и не компилируется общим генератором")]
    AutonomousEngineNotCompiled,
    #[error("профиль не прошёл проверку целостности: {details:?}")]
    InvalidProfile { details: Vec<String> },
    #[error("ошибка генерации выходного документа: {0}")]
    RenderFailed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompileWarning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompilePlan {
    pub engine: EngineKind,
    pub dns_target: DnsTarget,
    pub disable_engine_firewall: bool,
    pub warnings: Vec<CompileWarning>,
}

/// Опции генерации (включая предпросмотр для другого ядра без переключения активного).
#[derive(Debug, Clone)]
pub struct CompileOptions {
    pub engine_override: Option<EngineKind>,
    /// Переопределение локального порта (например, эфемерный порт в тестах); `None` берёт `vpn_settings.mixed_port`.
    pub mixed_port_override: Option<u16>,
    /// Переопределение включения TUN (например, loopback-тест без root); `None` берёт `vpn_settings.intercept_mode == Tun`.
    pub enable_tun_override: Option<bool>,
    pub ruleset_catalog: RuleSetCatalog,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            engine_override: None,
            mixed_port_override: None,
            enable_tun_override: None,
            ruleset_catalog: RuleSetCatalog::default(),
        }
    }
}

/// Результат компиляции: готовый конфиг для ядра и обезличенный предпросмотр для GUI/CLI/MCP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledConfig {
    #[serde(default)]
    pub enable_tun: bool,
    pub plan: CompilePlan,
    pub format: String,
    pub rendered: String,
    pub redacted_preview: String,
}

/// Проверяет, что редактируемая нативная секция не перекрывает защищённые поля.
pub fn validate_native_override_keys<'a>(
    keys: impl IntoIterator<Item = &'a str>,
) -> Result<(), CompileError> {
    for key in keys {
        let normalized = key.trim().to_ascii_lowercase();
        if PROTECTED_NATIVE_KEYS.contains(&normalized.as_str()) {
            return Err(CompileError::ProtectedNativeKey {
                key: key.to_string(),
            });
        }
    }
    Ok(())
}

/// Разрешает стратегию группы для выбранного ядра с явным предупреждением о деградации (D-016).
pub fn resolve_group_strategy(
    engine: EngineKind,
    group_name: &str,
    strategy: GroupStrategy,
) -> (GroupStrategy, Option<CompileWarning>) {
    if matches!(engine, EngineKind::SingBox)
        && matches!(
            strategy,
            GroupStrategy::Fallback | GroupStrategy::LoadBalance
        )
    {
        return (
            GroupStrategy::UrlTest,
            Some(CompileWarning {
                code: "group_strategy_degraded".to_string(),
                message: format!(
                    "Группа «{group_name}»: стратегия {strategy:?} заменена на UrlTest для sing-box"
                ),
            }),
        );
    }
    (strategy, None)
}

/// Формирует базовый план компиляции для управляемого ядра.
pub fn prepare_compile_plan(
    engine: EngineKind,
    dns_target: DnsTarget,
    protection: &ProtectionPolicy,
) -> Result<CompilePlan, CompileError> {
    if matches!(engine, EngineKind::Qd | EngineKind::Xray) {
        return Err(CompileError::AutonomousEngineNotCompiled);
    }
    Ok(CompilePlan {
        engine,
        dns_target,
        disable_engine_firewall: protection.should_disable_engine_firewall(),
        warnings: Vec::new(),
    })
}

/// Компилирует канонический профиль под выбранный движок (`Mihomo`, `Miray` или `sing-box`).
pub fn compile_profile(
    doc: &ProfileDocument,
    opts: &CompileOptions,
) -> Result<CompiledConfig, CompileError> {
    let target_engine = opts
        .engine_override
        .or_else(|| doc.active_connection().map(|c| c.engine))
        .unwrap_or(EngineKind::Mihomo);

    match target_engine {
        EngineKind::Mihomo | EngineKind::Miray => mihomo::compile_mihomo(doc, opts, target_engine),
        #[cfg(not(target_os = "android"))]
        EngineKind::SingBox => singbox::compile_singbox(doc, opts),
        #[cfg(target_os = "android")]
        EngineKind::SingBox => Err(CompileError::AutonomousEngineNotCompiled),
        EngineKind::Qd | EngineKind::Xray => Err(CompileError::AutonomousEngineNotCompiled),
    }
}

/// Информация о несовместимом узле при предпросмотре переключения движка.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncompatibleNodeInfo {
    pub node_id: String,
    pub display_name: String,
    pub reason: String,
}

/// Информация о явной деградации стратегии группы (`fallback`/`load-balance` → `urltest` в `sing-box`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DegradedGroupInfo {
    pub group_id: String,
    pub group_name: String,
    pub original: GroupStrategy,
    pub effective: GroupStrategy,
}

/// Отчёт о совместимости профиля с выбранным ядром ДО переключения (D-016, `ux/README.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineCompatibilityReport {
    pub target_engine: EngineKind,
    pub can_activate: bool,
    pub compatible_node_ids: Vec<String>,
    pub incompatible_nodes: Vec<IncompatibleNodeInfo>,
    pub degraded_groups: Vec<DegradedGroupInfo>,
    pub empty_group_ids: Vec<String>,
    pub skipped_engine_scoped_rule_ids: Vec<String>,
    pub blocking_errors: Vec<String>,
}

/// Анализирует совместимость профиля с целевым ядром без переключения активного подключения.
pub fn analyze_engine_compatibility(
    doc: &ProfileDocument,
    target_engine: EngineKind,
) -> EngineCompatibilityReport {
    if matches!(target_engine, EngineKind::Qd | EngineKind::Xray) {
        return EngineCompatibilityReport {
            target_engine,
            can_activate: true,
            compatible_node_ids: Vec::new(),
            incompatible_nodes: Vec::new(),
            degraded_groups: Vec::new(),
            empty_group_ids: Vec::new(),
            skipped_engine_scoped_rule_ids: Vec::new(),
            blocking_errors: Vec::new(),
        };
    }

    let mut compatible_node_ids = Vec::new();
    let mut incompatible_nodes = Vec::new();
    let mut incompat_map = std::collections::BTreeMap::new();

    for node in &doc.nodes {
        let eff = node.effective_protocol();
        let reason = match target_engine {
            EngineKind::Mihomo | EngineKind::Miray => mihomo::unsupported_reason_for_mihomo(
                target_engine,
                &eff.protocol,
                eff.transport.as_deref(),
            ),
            #[cfg(target_os = "android")]
            EngineKind::SingBox => Some("На Android используется Xray".to_string()),
            #[cfg(not(target_os = "android"))]
            EngineKind::SingBox => {
                singbox::unsupported_reason_for_singbox(&eff.protocol, eff.transport.as_deref())
            }
            EngineKind::Qd | EngineKind::Xray => None,
        }
        .or_else(|| eff.resolve_tls_security().err());
        if let Some(r) = reason {
            incompat_map.insert(node.id.clone(), r);
        }
    }

    // Распространяем несовместимость по цепочкам dialer_node_id
    loop {
        let mut changed = false;
        for node in &doc.nodes {
            if incompat_map.contains_key(&node.id) {
                continue;
            }
            if let Some(did) = &node.dialer_node_id {
                if let Some(r) = incompat_map.get(did).cloned() {
                    incompat_map.insert(
                        node.id.clone(),
                        format!("цепочка через несовместимый узел «{did}» ({r})"),
                    );
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    for node in &doc.nodes {
        if let Some(reason) = incompat_map.get(&node.id) {
            incompatible_nodes.push(IncompatibleNodeInfo {
                node_id: node.id.clone(),
                display_name: node.effective_display_name().to_string(),
                reason: reason.clone(),
            });
        } else {
            compatible_node_ids.push(node.id.clone());
        }
    }

    let mut degraded_groups = Vec::new();
    let mut empty_group_ids = Vec::new();
    for group in &doc.groups {
        let (eff_strat, warn) = resolve_group_strategy(target_engine, &group.name, group.strategy);
        if warn.is_some() {
            degraded_groups.push(DegradedGroupInfo {
                group_id: group.id.clone(),
                group_name: group.name.clone(),
                original: group.strategy,
                effective: eff_strat,
            });
        }
        let members = collect_group_members(doc, group);
        let has_compat_node = members
            .node_ids
            .iter()
            .any(|nid| !incompat_map.contains_key(nid));
        if !has_compat_node && members.nested_group_ids.is_empty() {
            empty_group_ids.push(group.id.clone());
        }
    }

    let mut skipped_engine_scoped_rule_ids = Vec::new();
    if let Some(rp) = doc.active_route_profile() {
        for rule in &rp.rules {
            if let Some(only) = &rule.only_engines {
                if !only.contains(&target_engine) {
                    skipped_engine_scoped_rule_ids.push(rule.id.clone());
                }
            }
        }
    }

    let blocking_errors = match compile_profile(
        doc,
        &CompileOptions {
            engine_override: Some(target_engine),
            ..CompileOptions::default()
        },
    ) {
        Ok(_) => Vec::new(),
        Err(e) => vec![e.to_string()],
    };

    EngineCompatibilityReport {
        target_engine,
        can_activate: blocking_errors.is_empty(),
        compatible_node_ids,
        incompatible_nodes,
        degraded_groups,
        empty_group_ids,
        skipped_engine_scoped_rule_ids,
        blocking_errors,
    }
}

pub(crate) struct ResolvedGroupMembers {
    pub node_ids: Vec<String>,
    pub nested_group_ids: Vec<String>,
}

pub(crate) fn collect_group_members(doc: &ProfileDocument, group: &Group) -> ResolvedGroupMembers {
    let mut seen_nodes: BTreeSet<String> = BTreeSet::new();
    let mut node_ids = Vec::new();
    for nid in &group.node_ids {
        if seen_nodes.insert(nid.clone()) {
            node_ids.push(nid.clone());
        }
    }
    for sid in &group.source_ids {
        for node in &doc.nodes {
            if &node.source_id == sid && seen_nodes.insert(node.id.clone()) {
                node_ids.push(node.id.clone());
            }
        }
    }
    ResolvedGroupMembers {
        node_ids,
        nested_group_ids: group.nested_group_ids.clone(),
    }
}

pub(crate) fn collect_all_secrets(doc: &ProfileDocument) -> Vec<String> {
    let mut secrets = Vec::new();
    for src in &doc.sources {
        if let Some(url) = &src.url {
            if !url.is_empty() {
                secrets.push(url.clone());
            }
        }
    }
    for node in &doc.nodes {
        if !node.protocol.server.is_empty() {
            secrets.push(node.protocol.server.clone());
        }
        for v in node.protocol.secrets.values() {
            if !v.is_empty() {
                secrets.push(v.clone());
            }
        }
    }
    secrets
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        DnsAuthority, DnsPolicy, KillSwitchMode, Node, ProtocolConfig, Rule, RuleAction,
        RuleMatcher, Source, SourceKind,
    };
    use std::collections::BTreeMap;

    fn sample_multi_engine_profile() -> ProfileDocument {
        let mut doc = ProfileDocument::default();
        doc.sources.push(Source {
            id: "src-1".to_string(),
            name: "Provider".to_string(),
            kind: SourceKind::SubscriptionUrl,
            url: Some("https://sub.invalid/SECRET_SUB_URL".to_string()),
            etag: None,
            updated_at: None,
            enabled: true,
        });

        let mut s1 = BTreeMap::new();
        s1.insert(
            "uuid".to_string(),
            "11111111-aaaa-bbbb-cccc-222222222222".to_string(),
        );
        s1.insert("public_key".to_string(), "REALITY_PUB_KEY_123".to_string());

        doc.nodes.push(Node {
            id: "de-1".to_string(),
            source_id: "src-1".to_string(),
            external_key: Some("fp-de-1".to_string()),
            display_name: "Germany-1".to_string(),
            favorite: true,
            protocol: ProtocolConfig {
                protocol: "vless".to_string(),
                transport: Some("tcp".to_string()),
                server: "de1.example.invalid".to_string(),
                port: 443,
                sni: Some("cdn.example.invalid".to_string()),
                utls_fingerprint: Some("chrome".to_string()),
                alpn: vec!["h2".to_string()],
                flow: Some("xtls-rprx-vision".to_string()),
                mux_enabled: false,
                mtu: None,
                extra: BTreeMap::new(),
                secrets: s1,
            },
            override_cfg: None,
            dialer_node_id: None,
        });

        let mut s2 = BTreeMap::new();
        s2.insert(
            "uuid".to_string(),
            "99999999-aaaa-bbbb-cccc-888888888888".to_string(),
        );
        doc.nodes.push(Node {
            id: "xhttp-1".to_string(),
            source_id: "src-1".to_string(),
            external_key: Some("fp-xhttp-1".to_string()),
            display_name: "Experimental-XHTTP".to_string(),
            favorite: false,
            protocol: ProtocolConfig {
                protocol: "vless".to_string(),
                transport: Some("xhttp".to_string()),
                server: "xhttp.example.invalid".to_string(),
                port: 443,
                sni: Some("xhttp.example.invalid".to_string()),
                utls_fingerprint: None,
                alpn: Vec::new(),
                flow: None,
                mux_enabled: false,
                mtu: None,
                extra: BTreeMap::new(),
                secrets: s2,
            },
            override_cfg: None,
            dialer_node_id: None,
        });

        doc.groups.push(Group {
            id: "grp-ai".to_string(),
            name: "AI-Fallback".to_string(),
            strategy: GroupStrategy::Fallback,
            node_ids: vec!["de-1".to_string(), "xhttp-1".to_string()],
            source_ids: Vec::new(),
            nested_group_ids: Vec::new(),
        });

        doc.route_profiles[0].rules = vec![
            Rule {
                id: "r-ru-domains".to_string(),
                matcher: RuleMatcher::RuleSet {
                    id: "geosite:ru".to_string(),
                },
                action: RuleAction::Direct,
                only_engines: None,
            },
            Rule {
                id: "r-ru-ip".to_string(),
                matcher: RuleMatcher::Cidr {
                    value: "192.168.0.0/16".to_string(),
                    no_resolve: true,
                },
                action: RuleAction::Direct,
                only_engines: None,
            },
            Rule {
                id: "r-ai".to_string(),
                matcher: RuleMatcher::DomainSuffix {
                    value: "openai.com".to_string(),
                },
                action: RuleAction::Group {
                    group_id: "grp-ai".to_string(),
                },
                only_engines: None,
            },
            Rule {
                id: "r-ads".to_string(),
                matcher: RuleMatcher::RuleSet {
                    id: "geosite:category-ads-all".to_string(),
                },
                action: RuleAction::Block,
                only_engines: None,
            },
        ];
        doc.route_profiles[0].default_action = RuleAction::Group {
            group_id: "grp-ai".to_string(),
        };
        doc
    }

    #[test]
    fn xray_wireguard_uses_equivalent_peer_settings_in_both_compilers() {
        let payload = serde_json::json!({
            "protocol": "wireguard",
            "settings": {
                "secretKey": "01".repeat(32),
                "address": ["10.0.0.2/32", "fd00::2/128"],
                "reserved": [0, 1, 2],
                "peers": [{
                    "endpoint": "wg.invalid:2408",
                    "publicKey": "02".repeat(32),
                    "preSharedKey": "03".repeat(32),
                    "allowedIPs": ["192.0.2.0/24"],
                    "keepAlive": 25
                }]
            }
        });
        let mut profile = sample_multi_engine_profile();
        let parsed = crate::parser::parse_untrusted_payload(&payload.to_string()).unwrap();
        let cfg = parsed.nodes.into_iter().next().unwrap().protocol;
        let preshared = cfg.secrets["pre_shared_key"].clone();
        profile.nodes[0].protocol = cfg;
        let sing = compile_profile(
            &profile,
            &CompileOptions {
                engine_override: Some(EngineKind::SingBox),
                ..CompileOptions::default()
            },
        ).unwrap();
        let json: serde_json::Value = serde_json::from_str(&sing.rendered).unwrap();
        let endpoint = &json["endpoints"][0];
        let peer = &endpoint["peers"][0];
        assert_eq!(endpoint["address"], serde_json::json!(["10.0.0.2/32", "fd00::2/128"]));
        assert_eq!(peer["allowed_ips"], serde_json::json!(["192.0.2.0/24"]));
        assert_eq!(peer["reserved"], serde_json::json!([0, 1, 2]));
        assert_eq!(peer["persistent_keepalive_interval"], 25);
        assert_eq!(peer["pre_shared_key"], preshared);
        assert!(!sing.redacted_preview.contains(&preshared));

        let mihomo = compile_profile(
            &profile,
            &CompileOptions {
                engine_override: Some(EngineKind::Mihomo),
                ..CompileOptions::default()
            },
        ).unwrap();
        let yaml: serde_json::Value = serde_yaml::from_str(&mihomo.rendered).unwrap();
        let proxy = &yaml["proxies"][0];
        assert_eq!(proxy["ip"], "10.0.0.2");
        assert_eq!(proxy["ipv6"], "fd00::2");
        assert_eq!(proxy["allowed-ips"], serde_json::json!(["192.0.2.0/24"]));
        assert_eq!(proxy["reserved"], serde_json::json!([0, 1, 2]));
        assert_eq!(proxy["persistent-keepalive"], 25);
        assert_eq!(proxy["pre-shared-key"], preshared);
        assert!(!mihomo.redacted_preview.contains(&preshared));
    }

    #[test]
    fn rejects_protected_native_keys() {
        assert_eq!(
            validate_native_override_keys(["log-level", "external-controller"]),
            Err(CompileError::ProtectedNativeKey {
                key: "external-controller".to_string()
            })
        );
        assert!(validate_native_override_keys(["log-level", "ipv6"]).is_ok());
    }

    #[test]
    fn singbox_degrades_fallback_with_explicit_warning() {
        let (resolved, warn) =
            resolve_group_strategy(EngineKind::SingBox, "AUTO", GroupStrategy::Fallback);
        assert_eq!(resolved, GroupStrategy::UrlTest);
        assert!(warn.is_some());

        let (resolved_mihomo, warn_mihomo) =
            resolve_group_strategy(EngineKind::Mihomo, "AUTO", GroupStrategy::Fallback);
        assert_eq!(resolved_mihomo, GroupStrategy::Fallback);
        assert!(warn_mihomo.is_none());
    }

    #[test]
    fn qd_is_rejected_by_generic_compiler_and_fallback_guard_keeps_strict_route() {
        let mut protection = ProtectionPolicy {
            kill_switch_enabled: true,
            mode: KillSwitchMode::ExperimentalFallbackGuard,
            ..ProtectionPolicy::default()
        };
        let target = DnsTarget::Native(DnsPolicy::default());

        assert_eq!(
            prepare_compile_plan(EngineKind::Qd, target.clone(), &protection),
            Err(CompileError::AutonomousEngineNotCompiled)
        );

        let plan = prepare_compile_plan(EngineKind::Mihomo, target.clone(), &protection)
            .expect("mihomo plan");
        assert!(!plan.disable_engine_firewall);

        protection.mode = KillSwitchMode::SingleOwner;
        let strict_plan =
            prepare_compile_plan(EngineKind::Mihomo, target, &protection).expect("mihomo plan");
        assert!(strict_plan.disable_engine_firewall);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_guard_marks_only_protected_tun_and_preserves_custom_device() {
        let mut doc = sample_multi_engine_profile();
        for (tun, guard) in [(true, true), (true, false), (false, true)] {
            doc.protection.kill_switch_enabled = guard;
            for engine in [EngineKind::Mihomo, EngineKind::SingBox] {
                let opts = CompileOptions {
                    engine_override: Some(engine),
                    enable_tun_override: Some(tun),
                    ..Default::default()
                };
                let compiled = compile_profile(&doc, &opts).unwrap();
                let cfg: serde_json::Value = serde_yaml::from_str(&compiled.rendered).unwrap();
                let mark = if engine == EngineKind::Mihomo {
                    if tun && guard {
                        assert_eq!(cfg["tun"]["device"], "umiray0");
                    }
                    &cfg["routing-mark"]
                } else {
                    &cfg["route"]["default_mark"]
                };
                assert_eq!(
                    mark.as_u64(),
                    (tun && guard).then_some(u64::from(crate::domain::LINUX_CORE_FWMARK))
                );
            }
        }
        doc.connection_profiles[0].advanced.mihomo.device_name = Some("tun42".into());
        let opts = CompileOptions {
            enable_tun_override: Some(true),
            ..Default::default()
        };
        let compiled = compile_profile(&doc, &opts).unwrap();
        assert!(compiled.rendered.contains("device: tun42"));
    }

    #[test]
    fn cross_engine_compilation_mihomo_and_singbox_parity_dns_killswitch_and_redaction() {
        use crate::settings::{
            InterceptMode, MihomoTunStack, SingBoxRejectMethod, SingBoxTlsFragmentMode,
        };

        let mut doc = sample_multi_engine_profile();
        doc.connection_profiles[0].vpn_settings.intercept_mode = InterceptMode::Tun;
        doc.connection_profiles[0].vpn_settings.ipv6 = true;
        doc.connection_profiles[0].vpn_settings.tun_mtu = Some(1400);
        doc.connection_profiles[0].vpn_settings.allow_lan = true;
        doc.connection_profiles[0].advanced.mihomo.stack = MihomoTunStack::Mips;
        doc.connection_profiles[0].advanced.mihomo.prefer_h3 = true;
        doc.connection_profiles[0]
            .advanced
            .singbox
            .tls_fragment_mode = SingBoxTlsFragmentMode::ClientHello;
        doc.connection_profiles[0].advanced.singbox.reject_method = SingBoxRejectMethod::Drop;
        doc.protection.kill_switch_enabled = true;
        doc.protection.mode = KillSwitchMode::SingleOwner;

        // 1. Mihomo YAML
        let mihomo = compile_profile(&doc, &CompileOptions::default()).expect("compile mihomo");
        assert_eq!(mihomo.format, "yaml");
        assert!(mihomo.plan.disable_engine_firewall);
        assert!(mihomo.rendered.contains("strict-route: false"));
        assert!(mihomo.rendered.contains("ipv6: true"));
        assert!(mihomo.rendered.contains("allow-lan: true"));
        assert!(mihomo.rendered.contains("mtu: 1400"));
        assert!(mihomo.rendered.contains("stack: mips"));
        assert!(mihomo.rendered.contains("prefer-h3: true"));
        assert!(mihomo
            .plan
            .warnings
            .iter()
            .any(|w| w.code == "strict_route_overridden_by_killswitch"));
        assert!(mihomo.rendered.contains("RULE-SET,rs_geosite_ru,DIRECT"));
        assert!(mihomo
            .rendered
            .contains("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"));
        assert!(mihomo
            .rendered
            .contains("DOMAIN-SUFFIX,openai.com,AI-Fallback"));
        assert!(mihomo.rendered.contains("nameserver-policy:"));
        assert!(mihomo.rendered.contains("geosite-ru.mrs"));
        // Обезличенный предпросмотр скрывает все секреты
        assert!(!mihomo
            .redacted_preview
            .contains("11111111-aaaa-bbbb-cccc-222222222222"));
        assert!(!mihomo.redacted_preview.contains("REALITY_PUB_KEY_123"));

        // 2. sing-box JSON (предпросмотр без переключения активного ядра!)
        let sb_opts = CompileOptions {
            engine_override: Some(EngineKind::SingBox),
            ..CompileOptions::default()
        };
        let sb = compile_profile(&doc, &sb_opts).expect("compile singbox");
        assert_eq!(sb.format, "json");
        assert!(sb
            .plan
            .warnings
            .iter()
            .any(|w| w.code == "group_strategy_degraded"));
        assert!(sb
            .plan
            .warnings
            .iter()
            .any(|w| w.code == "node_excluded_incompatible"));

        let parsed: serde_json::Value = serde_json::from_str(&sb.rendered).expect("valid json");
        assert_eq!(parsed["inbounds"][0]["listen"], "0.0.0.0");
        assert_eq!(parsed["inbounds"][1]["mtu"], 1400);
        assert_eq!(parsed["inbounds"][1]["strict_route"], false);
        assert_eq!(parsed["inbounds"][1]["auto_redirect"], false);
        assert_eq!(
            parsed["inbounds"][1]["address"].as_array().unwrap().len(),
            2
        );
        assert_eq!(parsed["route"]["rules"][0]["action"], "sniff");
        assert_eq!(parsed["route"]["rules"][1]["action"], "hijack-dns");
        assert_eq!(parsed["route"]["rules"][2]["action"], "route-options");
        assert_eq!(parsed["route"]["rules"][2]["tls_fragment"], true);
        assert_eq!(
            parsed["route"]["rule_set"][0]["path"],
            "./rulesets/geosite-ads.srs"
        );
        // Синхронный DNS для openai.com -> proxy-dns
        assert!(parsed["dns"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["server"] == "proxy-dns"));
        assert!(!sb
            .redacted_preview
            .contains("11111111-aaaa-bbbb-cccc-222222222222"));

        // 3. Экспериментальный режим FallbackGuard сохраняет strict-route = true
        doc.protection.mode = KillSwitchMode::ExperimentalFallbackGuard;
        let sb_fg = compile_profile(&doc, &sb_opts).expect("compile fallback guard");
        let parsed_fg: serde_json::Value = serde_json::from_str(&sb_fg.rendered).unwrap();
        assert_eq!(parsed_fg["inbounds"][1]["strict_route"], true);

        // 4. Заготовка ClientManaged (Smart DNS LocalUpstream) в обоих генераторах
        doc.route_profiles[0].dns_authority = DnsAuthority::ClientManaged {
            listen_addr: "127.0.0.1:5353".to_string(),
            bypass_domains: vec!["vpn-boot.invalid".to_string()],
        };
        let sb_smart = compile_profile(&doc, &sb_opts).expect("compile smart dns singbox");
        assert!(sb_smart.rendered.contains("\"local-smart-dns\""));
        assert!(sb_smart.rendered.contains("\"server\": \"127.0.0.1\""));
        assert!(sb_smart.rendered.contains("\"server_port\": 5353"));
        assert!(sb_smart.rendered.contains("vpn-boot.invalid"));

        let mh_smart = compile_profile(&doc, &CompileOptions::default()).expect("smart mihomo");
        assert!(mh_smart.rendered.contains("127.0.0.1:5353"));
        assert!(mh_smart.rendered.contains("vpn-boot.invalid"));
    }

    #[test]
    fn singbox_fails_when_sole_target_node_has_unsupported_transport() {
        let mut doc = sample_multi_engine_profile();
        doc.route_profiles[0].rules.push(Rule {
            id: "r-only-xhttp".to_string(),
            matcher: RuleMatcher::Domain {
                value: "special.invalid".to_string(),
            },
            action: RuleAction::Node {
                node_id: "xhttp-1".to_string(),
            },
            only_engines: None,
        });

        let sb_opts = CompileOptions {
            engine_override: Some(EngineKind::SingBox),
            ..CompileOptions::default()
        };
        assert!(matches!(
            compile_profile(&doc, &sb_opts),
            Err(CompileError::UnsupportedTransport {
                engine: EngineKind::SingBox,
                ..
            })
        ));
    }

    #[test]
    fn ruleset_catalog_exports_singbox_source_json_and_mihomo_yaml() {
        let cat = RuleSetCatalog::default();
        let ru = cat.get("geosite:ru").expect("geosite:ru");
        let sb_src = RuleSetCatalog::export_singbox_source_json(ru);
        assert_eq!(sb_src["version"], 2);
        let mh_yaml = RuleSetCatalog::export_mihomo_yaml_payload(ru);
        assert!(mh_yaml.contains("'+.ru'"));

        let base = std::env::temp_dir().join("umiray").join("rulesets");
        let resolved = cat.with_base_dir(&base);
        let ru_res = resolved.get("geosite:ru").expect("resolved geosite:ru");
        assert_eq!(
            std::path::Path::new(&ru_res.mihomo_path),
            base.join("rs_geosite_ru.mrs")
        );
        assert_eq!(
            std::path::Path::new(&ru_res.singbox_path),
            base.join("rs_geosite_ru.srs")
        );
    }

    #[test]
    fn analyze_engine_compatibility_reports_blocking_empty_group_skipped_rules_and_qd() {
        let mut doc = sample_multi_engine_profile();
        // Добавим правило, привязанное только к Mihomo
        doc.route_profiles[0].rules.push(Rule {
            id: "r-mihomo-only".to_string(),
            matcher: RuleMatcher::DomainSuffix {
                value: "mihomo.invalid".to_string(),
            },
            action: RuleAction::Direct,
            only_engines: Some(vec![EngineKind::Mihomo]),
        });

        let sb_ok = analyze_engine_compatibility(&doc, EngineKind::SingBox);
        assert!(sb_ok.can_activate);
        assert_eq!(
            sb_ok.skipped_engine_scoped_rule_ids,
            vec!["r-mihomo-only".to_string()]
        );
        assert_eq!(sb_ok.degraded_groups.len(), 1);
        assert!(sb_ok
            .incompatible_nodes
            .iter()
            .any(|n| n.node_id == "xhttp-1"));

        // Если оставить в группе только XHTTP-узел, активация sing-box должна быть заблокирована
        doc.groups[0].node_ids = vec!["xhttp-1".to_string()];
        let sb_blocked = analyze_engine_compatibility(&doc, EngineKind::SingBox);
        assert!(!sb_blocked.can_activate);
        assert_eq!(sb_blocked.empty_group_ids, vec!["grp-ai".to_string()]);
        assert!(!sb_blocked.blocking_errors.is_empty());

        // Для автономного QD отчёт честный и не смешивает узлы Mihomo/sing-box
        let qd_report = analyze_engine_compatibility(&doc, EngineKind::Qd);
        assert!(qd_report.can_activate);
        assert!(qd_report.compatible_node_ids.is_empty());
        assert!(qd_report.incompatible_nodes.is_empty());
    }

    #[test]
    fn both_compilers_reject_conflicting_vless_tls_and_preserve_valid_tls_ws_reality() {
        use crate::parser::parse_untrusted_payload;

        let make_doc = |payload: &str| {
            let parsed = parse_untrusted_payload(payload).expect("parse payload");
            let mut doc = ProfileDocument::default();
            doc.sources.push(Source {
                id: "src-1".to_string(),
                name: "TestSub".to_string(),
                kind: SourceKind::LocalManual,
                url: None,
                etag: None,
                updated_at: None,
                enabled: true,
            });
            let node = Node {
                id: "n-1".to_string(),
                source_id: "src-1".to_string(),
                external_key: Some(parsed.nodes[0].fingerprint.clone()),
                display_name: parsed.nodes[0].display_name.clone(),
                favorite: false,
                protocol: parsed.nodes[0].protocol.clone(),
                override_cfg: None,
                dialer_node_id: None,
            };
            doc.nodes.push(node);
            doc.connection_profiles[0].active_target = Some(RuleAction::Node {
                node_id: "n-1".to_string(),
            });
            doc.route_profiles[0].default_action = RuleAction::Node {
                node_id: "n-1".to_string(),
            };
            doc
        };

        // 1. Оба конфликтующих порядка и неверный JSON отклоняются ОБОИМИ компиляторами (sing-box и Mihomo)
        for bad_payload in [
            "vless://11111111-2222-3333-4444-555555555555@n.invalid:443?security=tls&security=none&type=tcp#Bad1",
            "vless://11111111-2222-3333-4444-555555555555@n.invalid:443?security=none&security=tls&type=tcp#Bad2",
            "vless://11111111-2222-3333-4444-555555555555@n.invalid:443?security=tls&SECURITY=none&type=tcp#Bad3",
            r#"{"outbounds":[{"type":"vless","tag":"BadJson1","server":"n.invalid","server_port":443,"uuid":"1111-2222","tls":{"server_name":"sni.invalid"}}]}"#,
            r#"{"outbounds":[{"type":"vless","tag":"BadJson2","server":"n.invalid","server_port":443,"uuid":"1111-2222","tls":{"enabled":"true","server_name":"sni.invalid"}}]}"#,
            "proxies:\n  - {name: bad, type: vless, server: n.invalid, port: 443, uuid: test, tls: null}",
            r#"{"outbounds":[{"type":"vless","server":"n.invalid","server_port":443,"uuid":"1111-2222","tls":null}]}"#,
            r#"{"outbounds":[{"type":"vless","server":"n.invalid","server_port":443,"uuid":"1111-2222","tls":{"enabled":false,"insecure":true}}]}"#,
        ] {
            let doc = make_doc(bad_payload);
            for engine in [EngineKind::SingBox, EngineKind::Mihomo] {
                let err = compile_profile(
                    &doc,
                    &CompileOptions {
                        engine_override: Some(engine),
                        ..CompileOptions::default()
                    },
                )
                .expect_err(&format!(
                    "engine {engine:?} must reject ambiguous TLS payload: {bad_payload}"
                ));
                let msg = err.to_string();
                assert!(
                    msg.contains("неоднозначный режим защиты"),
                    "expected TLS ambiguity error for {engine:?} on {bad_payload}, got: {msg}"
                );
            }
        }

        // 2. Валидный VLESS TLS без SNI, WS+Host и REALITY компилируются в оба ядра с сохранённым TLS/Host
        let ws_doc = make_doc(
            "vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443?security=tls&type=ws&path=%2Fws&host=ws.example.invalid#WsTls",
        );
        let sb_ws = compile_profile(
            &ws_doc,
            &CompileOptions {
                engine_override: Some(EngineKind::SingBox),
                ..CompileOptions::default()
            },
        )
        .expect("compile singbox ws tls");
        let sb_json: serde_json::Value = serde_json::from_str(&sb_ws.rendered).unwrap();
        let ob = sb_json["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "node_n-1")
            .unwrap();
        assert_eq!(ob["tls"]["enabled"], true);
        assert_eq!(ob["transport"]["headers"]["Host"], "ws.example.invalid");

        let mh_ws = compile_profile(
            &ws_doc,
            &CompileOptions {
                engine_override: Some(EngineKind::Mihomo),
                ..CompileOptions::default()
            },
        )
        .expect("compile mihomo ws tls");
        assert!(mh_ws.rendered.contains("tls: true"));
        assert!(mh_ws.rendered.contains("Host: ws.example.invalid"));
    }
}
