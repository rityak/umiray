//! Компилятор конфигурации для `Mihomo` / `Miray` (`rules` + `proxy-groups` + `dns` + `tun`, T-007, D-018).

use crate::compiler::ruleset::RuleSetCatalog;
use crate::compiler::{
    collect_all_secrets, collect_group_members, prepare_compile_plan,
    validate_native_override_keys, CompileError, CompileOptions, CompileWarning, CompiledConfig,
};
use crate::domain::{
    validate_profile, DnsTarget, EngineKind, GroupStrategy, Node, ProfileDocument, ResolvedTls,
    RuleAction, RuleMatcher,
};
use crate::redaction::scrub_secrets;
use crate::settings::{CoreLogLevel, DnsMode, InterceptMode, MihomoAdvancedSettings, VpnSettings};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub fn compile_mihomo(
    doc: &ProfileDocument,
    opts: &CompileOptions,
    engine: EngineKind,
) -> Result<CompiledConfig, CompileError> {
    if !matches!(engine, EngineKind::Mihomo | EngineKind::Miray) {
        return Err(CompileError::AutonomousEngineNotCompiled);
    }

    validate_profile(doc).map_err(|errs| CompileError::InvalidProfile {
        details: errs.into_iter().map(|e| e.to_string()).collect(),
    })?;

    let conn = doc
        .active_connection()
        .ok_or_else(|| CompileError::InvalidProfile {
            details: vec!["отсутствует активный профиль подключения".to_string()],
        })?;
    let route_profile = doc
        .active_route_profile()
        .ok_or_else(|| CompileError::InvalidProfile {
            details: vec!["отсутствует профиль маршрутов".to_string()],
        })?;

    validate_native_override_keys(conn.engine_settings.keys().map(String::as_str))?;
    validate_native_override_keys(
        conn.advanced
            .mihomo
            .raw_overrides
            .keys()
            .map(String::as_str),
    )?;

    let vpn = &conn.vpn_settings;
    let adv = &conn.advanced.mihomo;
    let dns_mode = conn.advanced.dns_mode;

    let effective_mixed_port = opts.mixed_port_override.unwrap_or(vpn.mixed_port);
    let enable_tun = opts
        .enable_tun_override
        .unwrap_or(matches!(vpn.intercept_mode, InterceptMode::Tun));

    let dns_target = route_profile
        .dns_authority
        .resolve_target(&route_profile.dns_policy);
    let mut plan = prepare_compile_plan(engine, dns_target.clone(), &doc.protection)?;
    let mut warnings: Vec<CompileWarning> = Vec::new();

    if vpn.strict_route && plan.disable_engine_firewall {
        warnings.push(CompileWarning {
            code: "strict_route_overridden_by_killswitch".to_string(),
            message: "Настройка strict-route временно отключена в конфиге ядра, т.к. активен Kill Switch в режиме SingleOwner (D-014)".to_string(),
        });
    }

    // 1. Фильтрация и сборка прокси-узлов (включая проверку цепочки dialer-proxy)
    let mut node_name_by_id: BTreeMap<String, String> = BTreeMap::new();
    let mut proxies: Vec<Value> = Vec::new();
    let mut incompatible_nodes: BTreeMap<String, String> = BTreeMap::new();

    for node in &doc.nodes {
        let effective = node.effective_protocol();
        if let Some(reason) = unsupported_reason_for_mihomo(
            engine,
            &effective.protocol,
            effective.transport.as_deref(),
        ) {
            incompatible_nodes.insert(node.id.clone(), reason);
        } else if let Err(reason) = effective.resolve_tls_security() {
            incompatible_nodes.insert(node.id.clone(), reason);
        } else {
            node_name_by_id.insert(node.id.clone(), unique_proxy_tag(node));
        }
    }
    // Если узел зависит от несовместимого dialer_node_id — он также несовместим
    propagate_incompatible_dialers(&doc.nodes, &mut node_name_by_id, &mut incompatible_nodes);

    for node in &doc.nodes {
        let Some(tag) = node_name_by_id.get(&node.id) else {
            continue;
        };
        let effective = node.effective_protocol();
        let dialer_tag = node
            .dialer_node_id
            .as_deref()
            .and_then(|did| node_name_by_id.get(did))
            .map(String::as_str);
        proxies.push(build_mihomo_proxy(tag, &effective, dialer_tag));
    }

    // 2. Сборка групп
    let mut group_name_by_id: BTreeMap<String, String> = BTreeMap::new();
    for g in &doc.groups {
        group_name_by_id.insert(g.id.clone(), g.name.clone());
    }

    let mut proxy_groups: Vec<Value> = Vec::new();
    let mut empty_groups: BTreeSet<String> = BTreeSet::new();

    for group in &doc.groups {
        let (resolved_strategy, warn) =
            crate::compiler::resolve_group_strategy(engine, &group.name, group.strategy);
        if let Some(w) = warn {
            warnings.push(w);
        }

        let members = collect_group_members(doc, group);
        let mut group_entries: Vec<String> = Vec::new();

        for nid in members.node_ids {
            if let Some(tag) = node_name_by_id.get(&nid) {
                group_entries.push(tag.clone());
            } else if let Some(reason) = incompatible_nodes.get(&nid) {
                warnings.push(CompileWarning {
                    code: "node_excluded_incompatible".to_string(),
                    message: format!(
                        "Узел «{nid}» исключён из группы «{}» для {engine:?}: {reason}",
                        group.name
                    ),
                });
            }
        }
        for nested_id in members.nested_group_ids {
            if let Some(name) = group_name_by_id.get(&nested_id) {
                group_entries.push(name.clone());
            }
        }

        if group_entries.is_empty() {
            empty_groups.insert(group.id.clone());
            continue;
        }

        let mut g_obj = Map::new();
        g_obj.insert("name".to_string(), json!(group.name));
        g_obj.insert(
            "type".to_string(),
            json!(match resolved_strategy {
                GroupStrategy::Select => "select",
                GroupStrategy::UrlTest => "url-test",
                GroupStrategy::Fallback => "fallback",
                GroupStrategy::LoadBalance => "load-balance",
            }),
        );
        g_obj.insert("proxies".to_string(), json!(group_entries));
        if !matches!(resolved_strategy, GroupStrategy::Select) {
            g_obj.insert("url".to_string(), json!(vpn.health_check_url));
            g_obj.insert("interval".to_string(), json!(vpn.health_check_interval_sec));
        }
        proxy_groups.push(Value::Object(g_obj));
    }

    // 3. Правила маршрутизации и привязка rule-providers
    let mut rules: Vec<String> = Vec::new();
    let mut used_rulesets: BTreeSet<String> = BTreeSet::new();
    let mut proxied_domains_for_dns: Vec<String> = Vec::new();

    for rule in &route_profile.rules {
        if let Some(only) = &rule.only_engines {
            if !only.contains(&engine) {
                continue;
            }
        }

        let target = resolve_mihomo_action(
            &rule.action,
            &node_name_by_id,
            &group_name_by_id,
            &incompatible_nodes,
            &empty_groups,
            engine,
        )?;

        let is_proxied = !matches!(rule.action, RuleAction::Direct | RuleAction::Block);
        let line = match &rule.matcher {
            RuleMatcher::Domain { value } => {
                if is_proxied {
                    proxied_domains_for_dns.push(value.clone());
                }
                format!("DOMAIN,{value},{target}")
            }
            RuleMatcher::DomainSuffix { value } => {
                if is_proxied {
                    proxied_domains_for_dns.push(format!("+.{value}"));
                }
                format!("DOMAIN-SUFFIX,{value},{target}")
            }
            RuleMatcher::Cidr { value, no_resolve } => {
                let prefix = if value.contains(':') {
                    "IP-CIDR6"
                } else {
                    "IP-CIDR"
                };
                if *no_resolve {
                    format!("{prefix},{value},{target},no-resolve")
                } else {
                    format!("{prefix},{value},{target}")
                }
            }
            RuleMatcher::RuleSet { id } => {
                if opts.ruleset_catalog.get(id).is_none() {
                    return Err(CompileError::MissingRuleSet { id: id.clone() });
                }
                used_rulesets.insert(id.clone());
                let tag = RuleSetCatalog::safe_tag(id);
                format!("RULE-SET,{tag},{target}")
            }
            RuleMatcher::Process { name } => format!("PROCESS-NAME,{name},{target}"),
        };
        rules.push(line);
    }

    let effective_default_action = if matches!(route_profile.default_action, RuleAction::Direct)
        && route_profile.id != "preset-direct-only"
    {
        conn.active_target
            .as_ref()
            .unwrap_or(&route_profile.default_action)
    } else {
        &route_profile.default_action
    };

    let default_target = resolve_mihomo_action(
        effective_default_action,
        &node_name_by_id,
        &group_name_by_id,
        &incompatible_nodes,
        &empty_groups,
        engine,
    )?;
    rules.push(format!("MATCH,{default_target}"));

    // 4. Rule-providers (унифицированные .mrs)
    let mut rule_providers = Map::new();
    for id in &used_rulesets {
        let spec = opts
            .ruleset_catalog
            .get(id)
            .ok_or_else(|| CompileError::MissingRuleSet { id: id.clone() })?;
        let tag = RuleSetCatalog::safe_tag(id);
        let format = if spec.mihomo_path.ends_with(".mrs") {
            "mrs"
        } else {
            "yaml"
        };
        rule_providers.insert(
            tag,
            json!({
                "type": "file",
                "behavior": spec.mihomo_behavior.as_str(),
                "format": format,
                "path": spec.mihomo_path,
            }),
        );
    }

    // 5. DNS-секция (`EngineManaged` или заготовка `ClientManaged` / LocalUpstream)
    let dns_obj = build_mihomo_dns(&dns_target, &proxied_domains_for_dns, vpn, adv, dns_mode);

    // 6. TUN-секция с общими и расширенными параметрами Mihomo
    let effective_strict_route = enable_tun && vpn.strict_route && !plan.disable_engine_firewall;
    let mut tun_obj = Map::new();
    tun_obj.insert("enable".to_string(), json!(enable_tun));
    tun_obj.insert("stack".to_string(), json!(adv.stack.as_str()));
    tun_obj.insert("auto-route".to_string(), json!(enable_tun));
    tun_obj.insert("strict-route".to_string(), json!(effective_strict_route));
    tun_obj.insert("auto-detect-interface".to_string(), json!(true));
    if let Some(mtu) = vpn.tun_mtu {
        tun_obj.insert("mtu".to_string(), json!(mtu));
    }
    if let Some(dev) = adv.device_name.as_deref().filter(|s| !s.trim().is_empty()) {
        tun_obj.insert("device".to_string(), json!(dev));
    } else if cfg!(target_os = "linux") && enable_tun && doc.protection.kill_switch_enabled {
        // Стандартное имя Meta не соответствует маскам FirewallContext.
        tun_obj.insert("device".to_string(), json!("umiray0"));
    }
    if adv.endpoint_independent_nat {
        tun_obj.insert("endpoint-independent-nat".to_string(), json!(true));
    }
    if let Some(udp_timeout) = adv.udp_timeout_sec {
        tun_obj.insert("udp-timeout".to_string(), json!(udp_timeout));
    }
    if vpn.dns_hijack {
        tun_obj.insert("dns-hijack".to_string(), json!(["any:53", "tcp://any:53"]));
    }

    // 7. Sniffer
    let sniffer_obj = if vpn.sniffer_enabled {
        json!({
            "enable": true,
            "parse-pure-ip": true,
            "sniff": {
                "HTTP": { "ports": [80, "8080-8880"] },
                "TLS": { "ports": [443, 8443] },
                "QUIC": { "ports": [443, 8443] }
            }
        })
    } else {
        json!({ "enable": false })
    };

    // 8. Итоговый документ YAML + безопасное слияние незащищённых overrides
    let mut root = Map::new();
    root.insert("mixed-port".to_string(), json!(effective_mixed_port));
    root.insert("allow-lan".to_string(), json!(vpn.allow_lan));
    root.insert("ipv6".to_string(), json!(vpn.ipv6));
    root.insert("mode".to_string(), json!("rule"));
    root.insert(
        "log-level".to_string(),
        json!(match vpn.log_level {
            CoreLogLevel::Silent => "silent",
            CoreLogLevel::Error => "error",
            CoreLogLevel::Warn => "warning",
            CoreLogLevel::Info => "info",
            CoreLogLevel::Debug => "debug",
        }),
    );
    root.insert(
        "find-process-mode".to_string(),
        json!(adv.find_process_mode.as_str()),
    );
    root.insert("tcp-concurrent".to_string(), json!(adv.tcp_concurrent));
    root.insert("unified-delay".to_string(), json!(adv.unified_delay));
    root.insert(
        "geodata-loader".to_string(),
        json!(adv.geodata_loader.as_str()),
    );
    root.insert("sniffer".to_string(), sniffer_obj);
    root.insert("tun".to_string(), Value::Object(tun_obj));
    root.insert("dns".to_string(), dns_obj);
    root.insert("proxies".to_string(), Value::Array(proxies));
    root.insert("proxy-groups".to_string(), Value::Array(proxy_groups));
    if !rule_providers.is_empty() {
        root.insert("rule-providers".to_string(), Value::Object(rule_providers));
    }
    root.insert("rules".to_string(), json!(rules));

    for (k, v) in &conn.engine_settings {
        root.insert(k.clone(), v.clone());
    }
    for (k, v) in &adv.raw_overrides {
        root.insert(k.clone(), v.clone());
    }

    crate::manual::apply(&mut root, doc, engine).map_err(CompileError::RenderFailed)?;

    if cfg!(target_os = "linux") && enable_tun && doc.protection.kill_switch_enabled {
        root.insert(
            "routing-mark".into(),
            json!(crate::domain::LINUX_CORE_FWMARK),
        );
    }
    let yaml_value = Value::Object(root);
    let rendered = serde_yaml::to_string(&yaml_value)
        .map_err(|e| CompileError::RenderFailed(e.to_string()))?;

    let secrets = collect_all_secrets(doc);
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let redacted_preview = scrub_secrets(&rendered, &secret_refs);

    plan.warnings = warnings;
    Ok(CompiledConfig {
        enable_tun,
        plan,
        format: "yaml".to_string(),
        rendered,
        redacted_preview,
    })
}

pub(crate) fn unsupported_reason_for_mihomo(
    engine: EngineKind,
    protocol: &str,
    transport: Option<&str>,
) -> Option<String> {
    if matches!(engine, EngineKind::Mihomo) && transport == Some("xhttp") {
        return Some("транспорт xhttp требует ветку Miray/совместимую сборку".to_string());
    }
    if protocol == "qd" {
        return Some("протокол qd работает только в автономном режиме QD".to_string());
    }
    None
}

fn propagate_incompatible_dialers(
    nodes: &[Node],
    compatible: &mut BTreeMap<String, String>,
    incompatible: &mut BTreeMap<String, String>,
) {
    loop {
        let mut changed = false;
        for node in nodes {
            if incompatible.contains_key(&node.id) {
                continue;
            }
            if let Some(did) = &node.dialer_node_id {
                if let Some(reason) = incompatible.get(did).cloned() {
                    compatible.remove(&node.id);
                    incompatible.insert(
                        node.id.clone(),
                        format!("цепочка через несовместимый узел «{did}» ({reason})"),
                    );
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
}

fn unique_proxy_tag(node: &Node) -> String {
    format!("{} [{}]", node.effective_display_name(), node.id)
}

fn build_mihomo_proxy(
    tag: &str,
    cfg: &crate::domain::ProtocolConfig,
    dialer_proxy: Option<&str>,
) -> Value {
    let mut m = Map::new();
    m.insert("name".to_string(), json!(tag));
    let mihomo_type = match cfg.protocol.as_str() {
        "shadowsocks" => "ss",
        other => other,
    };
    m.insert("type".to_string(), json!(mihomo_type));
    m.insert("server".to_string(), json!(cfg.server));
    m.insert("port".to_string(), json!(cfg.port));

    if let Some(dp) = dialer_proxy {
        m.insert("dialer-proxy".to_string(), json!(dp));
    }

    if cfg.protocol == "vmess" {
        m.insert("alterId".to_string(), json!(0));
        m.insert("cipher".to_string(), json!("auto"));
    }

    if cfg.protocol == "wireguard" {
        let addr_v4 = cfg.extra.get("address").or_else(|| cfg.extra.get("ip"));
        let addr_v6 = cfg.extra.get("ipv6");
        for address in addr_v4.into_iter().chain(addr_v6) {
            let ip = address.split_once('/').map_or(address.as_str(), |(ip, _)| ip);
            let field = if ip.contains(':') { "ipv6" } else { "ip" };
            m.insert(field.to_string(), json!(ip));
        }
        if addr_v4.is_none() && addr_v6.is_none() {
            m.insert("ip".to_string(), json!("172.16.0.2"));
        }
        if let Some(pk) = cfg.secrets.get("private_key") {
            m.insert("private-key".to_string(), json!(pk));
        }
        if let Some(pubk) = cfg
            .secrets
            .get("peer_public_key")
            .or_else(|| cfg.secrets.get("public_key"))
        {
            m.insert("public-key".to_string(), json!(pubk));
        }
        if let Some(key) = cfg.secrets.get("pre_shared_key") {
            m.insert("pre-shared-key".to_string(), json!(key));
        }
        if let Some(ips) = cfg.extra.get("allowed_ips") {
            m.insert("allowed-ips".to_string(), json!(ips.split(',').collect::<Vec<_>>()));
        }
        if let Some(reserved) = cfg.extra.get("reserved").map(String::as_str).and_then(super::wireguard_reserved) {
            m.insert("reserved".to_string(), json!(reserved));
        }
        if let Some(seconds) = cfg.extra.get("keepalive").and_then(|value| value.parse::<u16>().ok()) {
            m.insert("persistent-keepalive".to_string(), json!(seconds));
        }
        if let Some(mtu) = cfg.mtu {
            m.insert("mtu".to_string(), json!(mtu));
        }
        return Value::Object(m);
    }

    if let Some(uuid) = cfg.secrets.get("uuid") {
        m.insert("uuid".to_string(), json!(uuid));
    }
    if let Some(pw) = cfg.secrets.get("password") {
        m.insert("password".to_string(), json!(pw));
    }
    if let Some(method) = cfg.secrets.get("method") {
        m.insert("cipher".to_string(), json!(method));
    }
    if let Some(pk) = cfg.secrets.get("private_key") {
        m.insert("private-key".to_string(), json!(pk));
    }
    if let Some(net) = &cfg.transport {
        if !matches!(cfg.protocol.as_str(), "hysteria2" | "tuic") {
            m.insert("network".to_string(), json!(net));
        }
        if net == "ws" {
            let mut ws_opts = Map::new();
            if let Some(path) = cfg.extra.get("ws_path").filter(|s| !s.is_empty()) {
                ws_opts.insert("path".to_string(), json!(path));
            }
            if let Some(host) = cfg.extra.get("ws_host").filter(|s| !s.is_empty()) {
                ws_opts.insert("headers".to_string(), json!({"Host": host}));
            }
            if !ws_opts.is_empty() {
                m.insert("ws-opts".to_string(), Value::Object(ws_opts));
            }
        } else if net == "grpc" {
            if let Some(svc) = cfg.extra.get("grpc_service_name").filter(|s| !s.is_empty()) {
                m.insert("grpc-opts".to_string(), json!({"grpc-service-name": svc}));
            }
        }
    }
    if matches!(
        cfg.resolve_tls_security(),
        Ok(ResolvedTls::Tls | ResolvedTls::Reality)
    ) {
        if matches!(cfg.protocol.as_str(), "vless" | "vmess") {
            m.insert("tls".to_string(), json!(true));
        }
    }
    if let Some(sni) = &cfg.sni {
        if matches!(cfg.protocol.as_str(), "trojan" | "hysteria2" | "tuic") {
            m.insert("sni".to_string(), json!(sni));
        } else {
            m.insert("servername".to_string(), json!(sni));
        }
    }
    if cfg.protocol == "tuic" {
        if let Some(cc) = cfg.extra.get("congestion_control") {
            m.insert("congestion-controller".to_string(), json!(cc));
        }
    }
    if let Some(fp) = &cfg.utls_fingerprint {
        m.insert("client-fingerprint".to_string(), json!(fp));
    }
    if !cfg.alpn.is_empty() {
        m.insert("alpn".to_string(), json!(cfg.alpn));
    }
    if let Some(flow) = &cfg.flow {
        m.insert("flow".to_string(), json!(flow));
    }
    if let Some(mtu) = cfg.mtu {
        m.insert("mtu".to_string(), json!(mtu));
    }
    if let Some(pbk) = cfg.secrets.get("public_key") {
        let mut reality = Map::new();
        reality.insert("public-key".to_string(), json!(pbk));
        if let Some(sid) = cfg.secrets.get("short_id") {
            reality.insert("short-id".to_string(), json!(sid));
        }
        m.insert("reality-opts".to_string(), Value::Object(reality));
    }
    Value::Object(m)
}

fn build_mihomo_dns(
    target: &DnsTarget,
    proxied_domains: &[String],
    vpn: &VpnSettings,
    adv: &MihomoAdvancedSettings,
    dns_mode: DnsMode,
) -> Value {
    match target {
        DnsTarget::Native(policy) => {
            let mut ns_policy = Map::new();
            for domain in proxied_domains {
                ns_policy.insert(domain.clone(), json!(policy.proxy_servers));
            }
            let use_fake_ip = matches!(dns_mode, DnsMode::FakeIp) && policy.fake_ip_enabled;

            let mut dns = Map::new();
            dns.insert("enable".to_string(), json!(true));
            dns.insert("ipv6".to_string(), json!(vpn.ipv6));
            dns.insert("prefer-h3".to_string(), json!(adv.prefer_h3));
            dns.insert(
                "cache-algorithm".to_string(),
                json!(adv.cache_algorithm.as_str()),
            );
            dns.insert(
                "enhanced-mode".to_string(),
                json!(if use_fake_ip { "fake-ip" } else { "redir-host" }),
            );
            dns.insert(
                "default-nameserver".to_string(),
                json!(policy.bootstrap_servers),
            );
            dns.insert("nameserver".to_string(), json!(policy.direct_servers));
            dns.insert(
                "proxy-server-nameserver".to_string(),
                json!(policy.bootstrap_servers),
            );
            if !ns_policy.is_empty() {
                dns.insert("nameserver-policy".to_string(), Value::Object(ns_policy));
            }
            if use_fake_ip {
                dns.insert(
                    "fake-ip-filter-mode".to_string(),
                    json!(adv.fake_ip_filter_mode.as_str()),
                );
                let mut filters = vec![
                    "+.lan".to_string(),
                    "+.local".to_string(),
                    "time.*.com".to_string(),
                ];
                filters.extend(adv.extra_fake_ip_filters.iter().cloned());
                dns.insert("fake-ip-filter".to_string(), json!(filters));
            }
            Value::Object(dns)
        }
        DnsTarget::LocalUpstream {
            addr,
            bootstrap_servers,
            bypass_domains,
        } => {
            let mut ns_policy = Map::new();
            for bypass in bypass_domains {
                ns_policy.insert(bypass.clone(), json!(bootstrap_servers));
            }
            json!({
                "enable": true,
                "ipv6": vpn.ipv6,
                "enhanced-mode": "redir-host",
                "default-nameserver": bootstrap_servers,
                "nameserver": [addr],
                "proxy-server-nameserver": bootstrap_servers,
                "nameserver-policy": ns_policy,
            })
        }
    }
}

fn resolve_mihomo_action(
    action: &RuleAction,
    node_name_by_id: &BTreeMap<String, String>,
    group_name_by_id: &BTreeMap<String, String>,
    incompatible_nodes: &BTreeMap<String, String>,
    empty_groups: &BTreeSet<String>,
    engine: EngineKind,
) -> Result<String, CompileError> {
    match action {
        RuleAction::Direct => Ok("DIRECT".to_string()),
        RuleAction::Block => Ok("REJECT".to_string()),
        RuleAction::Node { node_id } => {
            if let Some(tag) = node_name_by_id.get(node_id) {
                Ok(tag.clone())
            } else if let Some(reason) = incompatible_nodes.get(node_id) {
                Err(CompileError::UnsupportedTransport {
                    engine,
                    group: format!("node:{node_id}"),
                    transport: reason.clone(),
                })
            } else {
                Err(CompileError::InvalidProfile {
                    details: vec![format!("узел «{node_id}» не найден")],
                })
            }
        }
        RuleAction::Group { group_id } => {
            if empty_groups.contains(group_id) {
                return Err(CompileError::EmptyGroupAfterFiltering {
                    engine,
                    group: group_name_by_id
                        .get(group_id)
                        .cloned()
                        .unwrap_or_else(|| group_id.clone()),
                });
            }
            group_name_by_id
                .get(group_id)
                .cloned()
                .ok_or_else(|| CompileError::InvalidProfile {
                    details: vec![format!("группа «{group_id}» не найдена")],
                })
        }
    }
}
