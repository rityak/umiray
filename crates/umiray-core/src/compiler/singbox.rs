//! Компилятор конфигурации для `sing-box` 1.14+ (`route` actions + согласованный `dns` + `.srs`, T-007, D-018).

use crate::compiler::ruleset::RuleSetCatalog;
use crate::compiler::{
    collect_all_secrets, collect_group_members, prepare_compile_plan, resolve_group_strategy,
    validate_native_override_keys, CompileError, CompileOptions, CompileWarning, CompiledConfig,
};
use crate::domain::{
    validate_profile, DnsTarget, EngineKind, GroupStrategy, Node, ProfileDocument, ResolvedTls,
    RuleAction, RuleMatcher,
};
use crate::redaction::scrub_secrets;
use crate::settings::{
    CoreLogLevel, DnsMode, InterceptMode, SingBoxAdvancedSettings, SingBoxRejectMethod,
    SingBoxTlsFragmentMode, VpnSettings,
};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub fn compile_singbox(
    doc: &ProfileDocument,
    opts: &CompileOptions,
) -> Result<CompiledConfig, CompileError> {
    let engine = EngineKind::SingBox;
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
            .singbox
            .raw_overrides
            .keys()
            .map(String::as_str),
    )?;

    let vpn = &conn.vpn_settings;
    let adv = &conn.advanced.singbox;
    let dns_mode = conn.advanced.dns_mode;

    let effective_mixed_port = opts.mixed_port_override.unwrap_or(vpn.mixed_port);
    let enable_tun = opts
        .enable_tun_override
        .unwrap_or(opts.android_libbox || matches!(vpn.intercept_mode, InterceptMode::Tun));

    let dns_target = route_profile
        .dns_authority
        .resolve_target(&route_profile.dns_policy);
    let mut plan = prepare_compile_plan(engine, dns_target.clone(), &doc.protection)?;
    let mut warnings: Vec<CompileWarning> = Vec::new();

    if vpn.strict_route && plan.disable_engine_firewall {
        warnings.push(CompileWarning {
            code: "strict_route_overridden_by_killswitch".to_string(),
            message: "Настройка strict_route временно отключена в конфиге sing-box, т.к. активен Kill Switch в режиме SingleOwner (D-014)".to_string(),
        });
    }
    if adv.auto_redirect && plan.disable_engine_firewall {
        warnings.push(CompileWarning {
            code: "auto_redirect_overridden_by_killswitch".to_string(),
            message: "Настройка auto_redirect отключена в конфиге sing-box при Kill Switch SingleOwner во избежание конфликта nftables".to_string(),
        });
    }

    // 1. Outbounds и Endpoints (`wireguard` в sing-box 1.14+ живёт в `endpoints`, не в `outbounds`!)
    // В sing-box 1.14+ блокировка выполняется через route action: "reject" (legacy block outbound удалён)
    let mut node_tag_by_id: BTreeMap<String, String> = BTreeMap::new();
    let mut incompatible_nodes: BTreeMap<String, String> = BTreeMap::new();
    let mut endpoints: Vec<Value> = Vec::new();
    let mut outbounds: Vec<Value> = vec![json!({"type": "direct", "tag": "direct"})];

    for node in &doc.nodes {
        let effective = node.effective_protocol();
        if let Some(reason) =
            unsupported_reason_for_singbox(&effective.protocol, effective.transport.as_deref())
        {
            incompatible_nodes.insert(node.id.clone(), reason);
        } else if let Err(reason) = effective.resolve_tls_security() {
            incompatible_nodes.insert(node.id.clone(), reason);
        } else {
            node_tag_by_id.insert(node.id.clone(), singbox_node_tag(node));
        }
    }
    // Если узел зависит от несовместимого detour-узла — он тоже несовместим
    propagate_incompatible_detours(&doc.nodes, &mut node_tag_by_id, &mut incompatible_nodes);

    for node in &doc.nodes {
        let Some(tag) = node_tag_by_id.get(&node.id) else {
            continue;
        };
        let effective = node.effective_protocol();
        let detour_tag = node
            .dialer_node_id
            .as_deref()
            .and_then(|did| node_tag_by_id.get(did))
            .map(String::as_str);

        if effective.protocol == "wireguard" {
            endpoints.push(build_singbox_wireguard_endpoint(
                tag, &effective, detour_tag,
            ));
        } else {
            outbounds.push(build_singbox_outbound(tag, &effective, detour_tag));
        }
    }

    // 2. Группы (с явной деградацией fallback / load-balance -> urltest по D-016)
    let mut group_tag_by_id: BTreeMap<String, String> = BTreeMap::new();
    for g in &doc.groups {
        group_tag_by_id.insert(g.id.clone(), format!("grp_{}", g.id));
    }

    let mut empty_groups: BTreeSet<String> = BTreeSet::new();
    for group in &doc.groups {
        let (resolved_strategy, warn) = resolve_group_strategy(engine, &group.name, group.strategy);
        if let Some(w) = warn {
            warnings.push(w);
        }

        let members = collect_group_members(doc, group);
        let mut member_tags: Vec<String> = Vec::new();

        for nid in members.node_ids {
            if let Some(tag) = node_tag_by_id.get(&nid) {
                member_tags.push(tag.clone());
            } else if let Some(reason) = incompatible_nodes.get(&nid) {
                warnings.push(CompileWarning {
                    code: "node_excluded_incompatible".to_string(),
                    message: format!(
                        "Узел «{nid}» исключён из группы «{}» для sing-box: {reason}",
                        group.name
                    ),
                });
            }
        }
        for nested in members.nested_group_ids {
            if let Some(tag) = group_tag_by_id.get(&nested) {
                member_tags.push(tag.clone());
            }
        }

        if member_tags.is_empty() {
            empty_groups.insert(group.id.clone());
            continue;
        }

        let group_tag = group_tag_by_id[&group.id].clone();
        match resolved_strategy {
            GroupStrategy::Select => outbounds.push(json!({
                "type": "selector",
                "tag": group_tag,
                "outbounds": member_tags,
            })),
            GroupStrategy::UrlTest | GroupStrategy::Fallback | GroupStrategy::LoadBalance => {
                outbounds.push(json!({
                    "type": "urltest",
                    "tag": group_tag,
                    "outbounds": member_tags,
                    "url": vpn.health_check_url,
                    "interval": format!("{}s", vpn.health_check_interval_sec),
                }));
            }
        }
    }

    // 3. Конвейер route (sing-box 1.14+ actions) + синхронные dns.rules
    let mut route_rules: Vec<Value> = Vec::new();
    if vpn.sniffer_enabled {
        let mut sniff = Map::new();
        sniff.insert("action".to_string(), json!("sniff"));
        if let Some(ms) = adv.sniff_timeout_ms {
            sniff.insert("timeout".to_string(), json!(format!("{ms}ms")));
        }
        route_rules.push(Value::Object(sniff));
    }
    if vpn.dns_hijack {
        route_rules.push(json!({"protocol": "dns", "action": "hijack-dns"}));
    }
    match adv.tls_fragment_mode {
        SingBoxTlsFragmentMode::Off => {}
        SingBoxTlsFragmentMode::ClientHello => {
            let mut ro = Map::new();
            ro.insert("protocol".to_string(), json!("tls"));
            ro.insert("action".to_string(), json!("route-options"));
            ro.insert("tls_fragment".to_string(), json!(true));
            if let Some(delay_ms) = adv.tls_fragment_fallback_delay_ms {
                ro.insert(
                    "tls_fragment_fallback_delay".to_string(),
                    json!(format!("{delay_ms}ms")),
                );
            }
            route_rules.push(Value::Object(ro));
        }
        SingBoxTlsFragmentMode::TlsRecord => {
            route_rules.push(json!({
                "protocol": "tls",
                "action": "route-options",
                "tls_record_fragment": true,
            }));
        }
    }

    let mut dns_rules: Vec<Value> = Vec::new();
    let mut used_rulesets: BTreeSet<String> = BTreeSet::new();
    let mut used_dns_rulesets: BTreeSet<String> = BTreeSet::new();

    for rule in &route_profile.rules {
        if let Some(only) = &rule.only_engines {
            if !only.contains(&engine) {
                continue;
            }
        }

        let action_target = resolve_singbox_action(
            &rule.action,
            &node_tag_by_id,
            &group_tag_by_id,
            &incompatible_nodes,
            &empty_groups,
        )?;

        let mut r_obj = Map::new();
        match &rule.matcher {
            RuleMatcher::Domain { value } => {
                r_obj.insert("domain".to_string(), json!([value]));
                push_sync_dns_rule(&mut dns_rules, "domain", json!([value]), &rule.action);
            }
            RuleMatcher::DomainSuffix { value } => {
                r_obj.insert("domain_suffix".to_string(), json!([value]));
                push_sync_dns_rule(
                    &mut dns_rules,
                    "domain_suffix",
                    json!([value]),
                    &rule.action,
                );
            }
            RuleMatcher::Cidr {
                value,
                no_resolve: _,
            } => {
                r_obj.insert("ip_cidr".to_string(), json!([value]));
            }
            RuleMatcher::RuleSet { id } => {
                let Some(spec) = opts.ruleset_catalog.get(id) else {
                    return Err(CompileError::MissingRuleSet { id: id.clone() });
                };
                used_rulesets.insert(id.clone());
                let tag = RuleSetCatalog::safe_tag(id);
                r_obj.insert("rule_set".to_string(), json!([tag]));
                // В dns.rules добавляем только чисто доменные наборы (для смешанных QD-наборов
                // используем отдельный *_domain.srs без ip_cidr, чтобы убрать Legacy Address Filter warning).
                if spec.mihomo_behavior != crate::compiler::ruleset::MihomoRuleBehavior::Ipcidr {
                    let use_split_dns = spec.singbox_dns_path.as_deref().is_some_and(|dns_p| {
                        std::path::Path::new(dns_p).is_file()
                            || !std::path::Path::new(&spec.singbox_path).is_file()
                    });
                    let dns_tag = if use_split_dns {
                        used_dns_rulesets.insert(id.clone());
                        RuleSetCatalog::safe_dns_tag(id)
                    } else {
                        tag
                    };
                    push_sync_dns_rule(&mut dns_rules, "rule_set", json!([dns_tag]), &rule.action);
                }
            }
            RuleMatcher::Process { name } => {
                r_obj.insert("process_name".to_string(), json!([name]));
            }
        }

        match action_target {
            SingBoxRouteTarget::Reject => {
                r_obj.insert("action".to_string(), json!("reject"));
                if matches!(adv.reject_method, SingBoxRejectMethod::Drop) {
                    r_obj.insert("method".to_string(), json!("drop"));
                }
            }
            SingBoxRouteTarget::Outbound(tag) => {
                r_obj.insert("action".to_string(), json!("route"));
                r_obj.insert("outbound".to_string(), json!(tag));
            }
        }
        route_rules.push(Value::Object(r_obj));
    }

    let effective_default_action = if matches!(route_profile.default_action, RuleAction::Direct)
        && route_profile.id != "preset-direct-only"
        && route_profile.id != "mobile-routing-direct"
    {
        conn.active_target
            .as_ref()
            .unwrap_or(&route_profile.default_action)
    } else {
        &route_profile.default_action
    };

    let default_final_raw = match resolve_singbox_action(
        effective_default_action,
        &node_tag_by_id,
        &group_tag_by_id,
        &incompatible_nodes,
        &empty_groups,
    )? {
        SingBoxRouteTarget::Reject => "direct".to_string(),
        SingBoxRouteTarget::Outbound(tag) => tag,
    };

    // На Android (libbox) добавляем два selector-а (smart_auto + probe_sel), локальный probe-in
    // и loopback clash_api: это позволяет тестировать любые узлы (cold/warm ping, Telegram/YouTube,
    // реальная скорость 256 КиБ) и мгновенно переключать активный сервер без пересоздания tun0.
    // Важно: выбранная цель (conn.active_target) отделена от маршрута по умолчанию (`direct`),
    // поэтому в режиме «По умолчанию Direct» smart_auto и probe_sel сохраняют выбранный узел.
    let mut android_has_selectors = false;
    let default_final = if opts.android_libbox {
        // Если пользователь выбрал конкретный узел, который несовместим или имеет неоднозначный TLS,
        // запрещаем молчаливый запуск даже в режиме Direct по умолчанию (P0).
        if let Some(RuleAction::Node { node_id }) = &conn.active_target {
            if let Some(reason) = incompatible_nodes.get(node_id) {
                return Err(CompileError::UnsupportedTransport {
                    engine,
                    group: format!("node:{node_id}"),
                    transport: reason.clone(),
                });
            }
        }
        let all_node_tags: Vec<String> = doc
            .nodes
            .iter()
            .filter_map(|n| node_tag_by_id.get(&n.id).cloned())
            .collect();
        if all_node_tags.is_empty() && !doc.nodes.is_empty() {
            let reasons: Vec<String> = incompatible_nodes
                .iter()
                .map(|(id, r)| format!("{id}: {r}"))
                .collect();
            return Err(CompileError::InvalidProfile {
                details: if reasons.is_empty() {
                    vec!["нет совместимых узлов для sing-box".to_string()]
                } else {
                    reasons
                },
            });
        }
        if !all_node_tags.is_empty() {
            let selected_target_tag = conn.active_target.as_ref().and_then(|target| {
                match resolve_singbox_action(
                    target,
                    &node_tag_by_id,
                    &group_tag_by_id,
                    &incompatible_nodes,
                    &empty_groups,
                ) {
                    Ok(SingBoxRouteTarget::Outbound(tag)) if all_node_tags.contains(&tag) => {
                        Some(tag)
                    }
                    _ => None,
                }
            });
            let initial_sel = selected_target_tag
                .or_else(|| {
                    all_node_tags
                        .contains(&default_final_raw)
                        .then(|| default_final_raw.clone())
                })
                .unwrap_or_else(|| all_node_tags[0].clone());
            outbounds.push(json!({
                "type": "selector",
                "tag": "smart_auto",
                "outbounds": all_node_tags,
                "default": initial_sel,
            }));
            outbounds.push(json!({
                "type": "selector",
                "tag": "probe_sel",
                "outbounds": all_node_tags,
                "default": initial_sel,
            }));
            // Изолированный маршрут для замера реальной скорости конкретного кандидата через probe-in
            let insert_at = route_rules
                .iter()
                .position(|r| r.get("action").and_then(Value::as_str) == Some("route")
                    || r.get("action").and_then(Value::as_str) == Some("reject"))
                .unwrap_or(route_rules.len());
            route_rules.insert(
                insert_at,
                json!({
                    "inbound": ["probe-in"],
                    "action": "route",
                    "outbound": "probe_sel",
                }),
            );
            android_has_selectors = true;
            // Привязываем мобильные «умные» категории к selector-у smart_auto,
            // чтобы смена узла в Умном режиме сразу обновляла и категории без пересборки конфига.
            for (idx, rule) in route_profile.rules.iter().enumerate() {
                if rule.id.starts_with("mob-cat-smart-") {
                    // Обновляем соответствующее правило в route_rules по tag/правилу
                    let target_rs = match &rule.matcher {
                        RuleMatcher::RuleSet { id } => Some(RuleSetCatalog::safe_tag(id)),
                        _ => None,
                    };
                    if let Some(rs_tag) = target_rs {
                        let _ = idx;
                        for rr in &mut route_rules {
                            let matches_rs = rr
                                .get("rule_set")
                                .and_then(Value::as_array)
                                .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(rs_tag.as_str())));
                            if matches_rs && rr.get("action").and_then(Value::as_str) == Some("route") {
                                rr["outbound"] = json!("smart_auto");
                            }
                        }
                    }
                }
            }
            if default_final_raw == "direct" {
                "direct".to_string()
            } else {
                "smart_auto".to_string()
            }
        } else {
            default_final_raw
        }
    } else {
        default_final_raw
    };

    // 4. Rule sets (.srs)
    let mut rule_sets: Vec<Value> = Vec::new();
    for id in &used_rulesets {
        let spec = opts
            .ruleset_catalog
            .get(id)
            .ok_or_else(|| CompileError::MissingRuleSet { id: id.clone() })?;
        rule_sets.push(json!({
            "type": "local",
            "tag": RuleSetCatalog::safe_tag(id),
            "format": "binary",
            "path": spec.singbox_path,
        }));
    }
    for id in &used_dns_rulesets {
        let spec = opts
            .ruleset_catalog
            .get(id)
            .ok_or_else(|| CompileError::MissingRuleSet { id: id.clone() })?;
        if let Some(dns_path) = &spec.singbox_dns_path {
            rule_sets.push(json!({
                "type": "local",
                "tag": RuleSetCatalog::safe_dns_tag(id),
                "format": "binary",
                "path": dns_path,
            }));
        }
    }

    // 5. DNS-секция (`EngineManaged` или заготовка `ClientManaged` / LocalUpstream)
    let dns_obj = build_singbox_dns(
        &dns_target,
        dns_rules,
        &default_final,
        if opts.android_libbox && android_has_selectors {
            Some("smart_auto")
        } else {
            None
        },
        vpn,
        adv,
        dns_mode,
        opts.android_libbox,
    );

    // 6. Inbounds (`mixed` + опциональный `tun` с учётом VpnSettings, SingBoxAdvanced и D-014)
    let mixed_listen = if !opts.android_libbox && vpn.allow_lan {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };
    let mut inbounds: Vec<Value> = vec![json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": mixed_listen,
        "listen_port": effective_mixed_port,
    })];
    if opts.android_libbox && android_has_selectors {
        inbounds.push(json!({
            "type": "http",
            "tag": "probe-in",
            "listen": "127.0.0.1",
            "listen_port": 17899,
        }));
    }
    if enable_tun {
        let mut tun = Map::new();
        tun.insert("type".to_string(), json!("tun"));
        tun.insert("tag".to_string(), json!("tun-in"));
        let addresses = if vpn.ipv6 {
            vec!["172.19.0.1/30", "fdfe:dcba:9876::1/126"]
        } else {
            vec!["172.19.0.1/30"]
        };
        tun.insert("address".to_string(), json!(addresses));
        if let Some(mtu) = vpn.tun_mtu {
            tun.insert("mtu".to_string(), json!(mtu));
        } else if opts.android_libbox {
            tun.insert("mtu".to_string(), json!(1500));
        }
        if !opts.android_libbox {
            if let Some(name) = adv
                .interface_name
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                tun.insert("interface_name".to_string(), json!(name));
            }
        }
        if opts.android_libbox {
            // На Android без root системный TCP-стек (system/mixed) на tun0 не принимает TCP-соединения:
            // обязателен userspace-стек gVisor для полного TCP+UDP трафика.
            tun.insert("stack".to_string(), json!("gvisor"));
        } else if let Some(stack) = adv.stack.as_opt_str() {
            tun.insert("stack".to_string(), json!(stack));
        }
        tun.insert("auto_route".to_string(), json!(true));
        tun.insert(
            "strict_route".to_string(),
            json!(vpn.strict_route && !plan.disable_engine_firewall),
        );
        tun.insert(
            "auto_redirect".to_string(),
            json!(!opts.android_libbox && adv.auto_redirect && !plan.disable_engine_firewall),
        );
        if adv.endpoint_independent_nat {
            tun.insert("endpoint_independent_nat".to_string(), json!(true));
        }
        if let Some(udp_timeout) = adv.udp_timeout_sec {
            tun.insert("udp_timeout".to_string(), json!(format!("{udp_timeout}s")));
        }
        inbounds.push(Value::Object(tun));
    }

    let mut route_obj = Map::new();
    route_obj.insert("auto_detect_interface".to_string(), json!(true));
    route_obj.insert("default_domain_resolver".to_string(), json!("bootstrap"));
    route_obj.insert("rules".to_string(), Value::Array(route_rules));
    if !rule_sets.is_empty() {
        route_obj.insert("rule_set".to_string(), Value::Array(rule_sets));
    }
    route_obj.insert("final".to_string(), json!(default_final));

    let log_obj = match vpn.log_level {
        CoreLogLevel::Silent => json!({"disabled": true}),
        CoreLogLevel::Error => json!({"level": "error"}),
        CoreLogLevel::Warn => json!({"level": "warn"}),
        CoreLogLevel::Info => {
            if opts.android_libbox {
                // На Android по умолчанию пишем warn, чтобы не логировать домены каждого запроса.
                json!({"level": "warn"})
            } else {
                json!({"level": "info"})
            }
        }
        CoreLogLevel::Debug => json!({"level": "debug"}),
    };

    let mut root = Map::new();
    root.insert("log".to_string(), log_obj);
    root.insert("dns".to_string(), dns_obj);
    root.insert("inbounds".to_string(), Value::Array(inbounds));
    if !endpoints.is_empty() {
        root.insert("endpoints".to_string(), Value::Array(endpoints));
    }
    root.insert("outbounds".to_string(), Value::Array(outbounds));
    root.insert("route".to_string(), Value::Object(route_obj));
    if opts.android_libbox {
        root.insert(
            "experimental".to_string(),
            json!({
                "clash_api": {
                    "external_controller": "127.0.0.1:9097"
                }
            }),
        );
    }

    for (k, v) in &conn.engine_settings {
        root.insert(k.clone(), v.clone());
    }
    for (k, v) in &adv.raw_overrides {
        root.insert(k.clone(), v.clone());
    }

    crate::manual::apply(&mut root, doc, EngineKind::SingBox)
        .map_err(CompileError::RenderFailed)?;

    if cfg!(target_os = "linux") && enable_tun && doc.protection.kill_switch_enabled {
        let route = root
            .get_mut("route")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| CompileError::ProtectedNativeKey {
                key: "route".into(),
            })?;
        route.insert(
            "default_mark".into(),
            json!(crate::domain::LINUX_CORE_FWMARK),
        );
    }
    let json_val = Value::Object(root);
    let rendered = serde_json::to_string_pretty(&json_val)
        .map_err(|e| CompileError::RenderFailed(e.to_string()))?;

    let secrets = collect_all_secrets(doc);
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let redacted_preview = scrub_secrets(&rendered, &secret_refs);

    plan.warnings = warnings;
    Ok(CompiledConfig {
        enable_tun,
        plan,
        format: "json".to_string(),
        rendered,
        redacted_preview,
    })
}

enum SingBoxRouteTarget {
    Reject,
    Outbound(String),
}

pub(crate) fn unsupported_reason_for_singbox(
    protocol: &str,
    transport: Option<&str>,
) -> Option<String> {
    if matches!(transport, Some("xhttp")) {
        return Some("xhttp не поддерживается стоковым sing-box".to_string());
    }
    if matches!(protocol, "amneziawg" | "qd" | "snell" | "mieru" | "ssr") {
        return Some(format!("{protocol} не поддерживается стоковым sing-box"));
    }
    None
}

fn propagate_incompatible_detours(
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
                        format!("цепочка detour через несовместимый узел «{did}» ({reason})"),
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

fn singbox_node_tag(node: &Node) -> String {
    format!("node_{}", node.id)
}

/// Строит WireGuard endpoint в современном формате sing-box 1.14+ (`endpoints`, не `outbounds`).
fn build_singbox_wireguard_endpoint(
    tag: &str,
    cfg: &crate::domain::ProtocolConfig,
    detour: Option<&str>,
) -> Value {
    let ipv4 = cfg.extra.get("address").or_else(|| cfg.extra.get("ip"));
    let ipv6 = cfg.extra.get("ipv6");
    let mut addresses = ipv4.into_iter().chain(ipv6).map(|address| {
        if address.contains('/') {
            address.clone()
        } else {
            let prefix = if address.contains(':') { 128 } else { 32 };
            format!("{address}/{prefix}")
        }
    }).collect::<Vec<_>>();
    if addresses.is_empty() {
        addresses.push("172.16.0.2/32".to_string());
    }

    let mut peer = Map::new();
    peer.insert("address".to_string(), json!(cfg.server));
    peer.insert("port".to_string(), json!(cfg.port));
    if let Some(pubk) = cfg
        .secrets
        .get("peer_public_key")
        .or_else(|| cfg.secrets.get("public_key"))
    {
        peer.insert("public_key".to_string(), json!(pubk));
    }
    let allowed_ips = cfg.extra.get("allowed_ips").map(|ips| ips.split(',').collect::<Vec<_>>())
        .unwrap_or_else(|| vec!["0.0.0.0/0", "::/0"]);
    peer.insert("allowed_ips".to_string(), json!(allowed_ips));
    if let Some(key) = cfg.secrets.get("pre_shared_key") {
        peer.insert("pre_shared_key".to_string(), json!(key));
    }
    if let Some(reserved) = cfg.extra.get("reserved").map(String::as_str).and_then(super::wireguard_reserved) {
        peer.insert("reserved".to_string(), json!(reserved));
    }
    if let Some(seconds) = cfg.extra.get("keepalive").and_then(|value| value.parse::<u16>().ok()) {
        peer.insert("persistent_keepalive_interval".to_string(), json!(seconds));
    }

    let mut ep = Map::new();
    ep.insert("type".to_string(), json!("wireguard"));
    ep.insert("tag".to_string(), json!(tag));
    ep.insert("address".to_string(), json!(addresses));
    if let Some(pk) = cfg.secrets.get("private_key") {
        ep.insert("private_key".to_string(), json!(pk));
    }
    ep.insert("peers".to_string(), json!([Value::Object(peer)]));
    if let Some(mtu) = cfg.mtu {
        ep.insert("mtu".to_string(), json!(mtu));
    }
    if let Some(d) = detour {
        ep.insert("detour".to_string(), json!(d));
    }
    Value::Object(ep)
}

fn build_singbox_outbound(
    tag: &str,
    cfg: &crate::domain::ProtocolConfig,
    detour: Option<&str>,
) -> Value {
    let mut o = Map::new();
    o.insert("type".to_string(), json!(cfg.protocol));
    o.insert("tag".to_string(), json!(tag));
    o.insert("server".to_string(), json!(cfg.server));
    o.insert("server_port".to_string(), json!(cfg.port));

    if let Some(d) = detour {
        o.insert("detour".to_string(), json!(d));
    }
    if let Some(uuid) = cfg.secrets.get("uuid") {
        o.insert("uuid".to_string(), json!(uuid));
    }
    if let Some(pw) = cfg.secrets.get("password") {
        o.insert("password".to_string(), json!(pw));
    }
    if let Some(method) = cfg.secrets.get("method") {
        o.insert("method".to_string(), json!(method));
    }
    if let Some(pk) = cfg.secrets.get("private_key") {
        o.insert("private_key".to_string(), json!(pk));
    }
    if let Some(flow) = &cfg.flow {
        o.insert("flow".to_string(), json!(flow));
    }
    if cfg.protocol == "tuic" {
        if let Some(cc) = cfg.extra.get("congestion_control") {
            o.insert("congestion_control".to_string(), json!(cc));
        }
    }
    if let Some(mtu) = cfg.mtu {
        o.insert("mtu".to_string(), json!(mtu));
    }
    if cfg.mux_enabled {
        o.insert("multiplex".to_string(), json!({"enabled": true}));
    }
    if let Some(tr) = &cfg.transport {
        if matches!(tr.as_str(), "ws" | "grpc" | "httpupgrade" | "http") {
            let mut tr_obj = Map::new();
            tr_obj.insert("type".to_string(), json!(tr));
            if tr == "ws" {
                if let Some(path) = cfg.extra.get("ws_path").filter(|s| !s.is_empty()) {
                    tr_obj.insert("path".to_string(), json!(path));
                }
                if let Some(host) = cfg.extra.get("ws_host").filter(|s| !s.is_empty()) {
                    tr_obj.insert("headers".to_string(), json!({"Host": host}));
                }
            } else if tr == "httpupgrade" {
                if let Some(path) = cfg.extra.get("ws_path").filter(|s| !s.is_empty()) {
                    tr_obj.insert("path".to_string(), json!(path));
                }
                if let Some(host) = cfg.extra.get("ws_host").filter(|s| !s.is_empty()) {
                    tr_obj.insert("host".to_string(), json!(host));
                }
            } else if tr == "http" {
                if let Some(path) = cfg.extra.get("ws_path").filter(|s| !s.is_empty()) {
                    tr_obj.insert("path".to_string(), json!(path));
                }
                if let Some(host) = cfg.extra.get("ws_host").filter(|s| !s.is_empty()) {
                    tr_obj.insert("host".to_string(), json!([host]));
                }
            } else if tr == "grpc" {
                if let Some(svc) = cfg.extra.get("grpc_service_name").filter(|s| !s.is_empty()) {
                    tr_obj.insert("service_name".to_string(), json!(svc));
                }
            }
            o.insert("transport".to_string(), Value::Object(tr_obj));
        }
    }

    match cfg.resolve_tls_security() {
        Ok(ResolvedTls::Tls | ResolvedTls::Reality) => {
            let mut tls = Map::new();
            tls.insert("enabled".to_string(), json!(true));
            if let Some(sni) = cfg.sni.as_deref().filter(|s| !s.trim().is_empty()) {
                tls.insert("server_name".to_string(), json!(sni));
            }
            if !cfg.alpn.is_empty() {
                tls.insert("alpn".to_string(), json!(cfg.alpn));
            }
            if let Some(fp) = cfg
                .utls_fingerprint
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                tls.insert(
                    "utls".to_string(),
                    json!({"enabled": true, "fingerprint": fp}),
                );
            }
            if let Some(pbk) = cfg
                .secrets
                .get("public_key")
                .filter(|s| !s.trim().is_empty())
            {
                let mut reality = Map::new();
                reality.insert("enabled".to_string(), json!(true));
                reality.insert("public_key".to_string(), json!(pbk));
                if let Some(sid) = cfg.secrets.get("short_id") {
                    reality.insert("short_id".to_string(), json!(sid));
                }
                tls.insert("reality".to_string(), Value::Object(reality));
            }
            o.insert("tls".to_string(), Value::Object(tls));
        }
        Ok(ResolvedTls::None) | Err(_) => {}
    }

    Value::Object(o)
}

fn push_sync_dns_rule(
    dns_rules: &mut Vec<Value>,
    key: &str,
    matcher_val: Value,
    action: &RuleAction,
) {
    let mut rule = Map::new();
    rule.insert(key.to_string(), matcher_val);
    match action {
        RuleAction::Direct => {
            rule.insert("server".to_string(), json!("direct-dns"));
        }
        RuleAction::Block => {
            rule.insert("action".to_string(), json!("reject"));
        }
        RuleAction::Group { .. } | RuleAction::Node { .. } => {
            rule.insert("server".to_string(), json!("proxy-dns"));
        }
    }
    dns_rules.push(Value::Object(rule));
}

fn parse_singbox_dns_server(
    tag: &str,
    spec: &str,
    domain_resolver: Option<&str>,
    detour: Option<&str>,
) -> Value {
    let trimmed = spec.trim();
    let mut obj = Map::new();
    obj.insert("tag".to_string(), json!(tag));

    if let Ok(parsed) = url::Url::parse(trimmed) {
        match parsed.scheme() {
            "https" | "h3" => {
                obj.insert(
                    "type".to_string(),
                    json!(if parsed.scheme() == "h3" {
                        "h3"
                    } else {
                        "https"
                    }),
                );
                if let Some(host) = parsed.host_str() {
                    obj.insert("server".to_string(), json!(host));
                }
                if let Some(port) = parsed.port() {
                    obj.insert("server_port".to_string(), json!(port));
                }
                if parsed.path() != "/" && !parsed.path().is_empty() {
                    obj.insert("path".to_string(), json!(parsed.path()));
                }
            }
            "tls" => {
                obj.insert("type".to_string(), json!("tls"));
                if let Some(host) = parsed.host_str() {
                    obj.insert("server".to_string(), json!(host));
                }
                if let Some(port) = parsed.port() {
                    obj.insert("server_port".to_string(), json!(port));
                }
            }
            "tcp" | "udp" => {
                obj.insert("type".to_string(), json!(parsed.scheme()));
                if let Some(host) = parsed.host_str() {
                    obj.insert("server".to_string(), json!(host));
                }
                if let Some(port) = parsed.port() {
                    obj.insert("server_port".to_string(), json!(port));
                }
            }
            _ => {
                obj.insert("type".to_string(), json!("udp"));
                obj.insert("server".to_string(), json!(trimmed));
            }
        }
    } else if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            obj.insert("type".to_string(), json!("udp"));
            obj.insert("server".to_string(), json!(host.trim_matches(['[', ']'])));
            obj.insert("server_port".to_string(), json!(port));
        } else {
            obj.insert("type".to_string(), json!("udp"));
            obj.insert("server".to_string(), json!(trimmed));
        }
    } else {
        obj.insert("type".to_string(), json!("udp"));
        obj.insert("server".to_string(), json!(trimmed));
    }

    if let Some(resolver) = domain_resolver {
        let server_is_ip = obj
            .get("server")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.parse::<std::net::IpAddr>().is_ok());
        if !server_is_ip {
            obj.insert("domain_resolver".to_string(), json!(resolver));
        }
    }
    if let Some(d) = detour {
        if d != "direct" {
            obj.insert("detour".to_string(), json!(d));
        }
    }
    Value::Object(obj)
}

fn build_singbox_dns(
    target: &DnsTarget,
    sync_rules: Vec<Value>,
    default_outbound: &str,
    proxy_dns_detour_override: Option<&str>,
    vpn: &VpnSettings,
    adv: &SingBoxAdvancedSettings,
    dns_mode: DnsMode,
    android_libbox: bool,
) -> Value {
    let strategy = adv.dns_strategy.map(|s| s.as_str()).or_else(|| {
        if !vpn.ipv6 {
            Some("ipv4_only")
        } else {
            None
        }
    });

    match target {
        DnsTarget::Native(policy) => {
            let bootstrap = policy
                .bootstrap_servers
                .first()
                .cloned()
                .unwrap_or_else(|| "1.1.1.1".to_string());
            let direct = policy
                .direct_servers
                .first()
                .cloned()
                .unwrap_or_else(|| "https://dns.google/dns-query".to_string());
            let proxy = policy
                .proxy_servers
                .first()
                .cloned()
                .unwrap_or_else(|| "https://cloudflare-dns.com/dns-query".to_string());

            let proxy_detour = if let Some(ov) = proxy_dns_detour_override {
                Some(ov)
            } else if default_outbound == "block" {
                None
            } else {
                Some(default_outbound)
            };

            let mut servers = if android_libbox {
                // На Android 13+ используем нативный системный DnsResolver (PlatformInterface.localDNSTransport)
                // для bootstrap и direct-dns (работает у всех провайдеров/LTE без блокировки 1.1.1.1:53),
                // а proxy-dns пускаем по DoH на IP 1.1.1.1 внутри активного VPN-туннеля.
                let mut proxy_srv = Map::new();
                proxy_srv.insert("tag".to_string(), json!("proxy-dns"));
                proxy_srv.insert("type".to_string(), json!("https"));
                proxy_srv.insert("server".to_string(), json!("1.1.1.1"));
                proxy_srv.insert("path".to_string(), json!("/dns-query"));
                if let Some(d) = proxy_detour {
                    if d != "direct" {
                        proxy_srv.insert("detour".to_string(), json!(d));
                    }
                }
                vec![
                    json!({"tag": "bootstrap", "type": "local"}),
                    json!({"tag": "direct-dns", "type": "local"}),
                    Value::Object(proxy_srv),
                ]
            } else {
                vec![
                    parse_singbox_dns_server("bootstrap", &bootstrap, None, None),
                    parse_singbox_dns_server("direct-dns", &direct, Some("bootstrap"), None),
                    parse_singbox_dns_server("proxy-dns", &proxy, Some("bootstrap"), proxy_detour),
                ]
            };
            let use_fake_ip = matches!(dns_mode, DnsMode::FakeIp) && policy.fake_ip_enabled;
            let mut final_rules = Vec::with_capacity(sync_rules.len() * 2 + 1);
            if use_fake_ip {
                let mut fip = Map::new();
                fip.insert("type".to_string(), json!("fakeip"));
                fip.insert("tag".to_string(), json!("fakeip"));
                fip.insert("inet4_range".to_string(), json!("198.18.0.0/15"));
                if vpn.ipv6 {
                    fip.insert("inet6_range".to_string(), json!("fc00::/18"));
                }
                servers.push(Value::Object(fip));

                let fakeip_qtypes = if vpn.ipv6 {
                    json!(["A", "AAAA"])
                } else {
                    json!(["A"])
                };
                // В режиме Fake-IP:
                // - reject (AdBlock) и direct-dns (RU/Direct) сохраняют реальную обработку;
                // - проксируемые A(/AAAA) возвращают Fake-IP, а прочие типы (TXT/HTTPS/SRV)
                //   продолжают идти в proxy-dns.
                for rule in sync_rules {
                    let is_proxy_rule = rule.get("server").and_then(Value::as_str) == Some("proxy-dns");
                    if is_proxy_rule {
                        if let Some(obj) = rule.as_object() {
                            let mut fip_rule = obj.clone();
                            fip_rule.insert("query_type".to_string(), fakeip_qtypes.clone());
                            fip_rule.insert("server".to_string(), json!("fakeip"));
                            fip_rule.insert("rewrite_ttl".to_string(), json!(1));
                            final_rules.push(Value::Object(fip_rule));
                        }
                    }
                    final_rules.push(rule);
                }
                if default_outbound != "direct" {
                    final_rules.push(json!({
                        "query_type": fakeip_qtypes,
                        "server": "fakeip",
                        "rewrite_ttl": 1,
                    }));
                }
            } else {
                final_rules = sync_rules;
            }

            let mut dns = Map::new();
            dns.insert("servers".to_string(), Value::Array(servers));
            dns.insert("rules".to_string(), Value::Array(final_rules));
            dns.insert(
                "final".to_string(),
                json!(if default_outbound == "direct" {
                    "direct-dns"
                } else {
                    "proxy-dns"
                }),
            );
            if let Some(st) = strategy {
                dns.insert("strategy".to_string(), json!(st));
            }
            if adv.independent_dns_cache {
                dns.insert("independent_cache".to_string(), json!(true));
            }
            if adv.dns_disable_cache {
                dns.insert("disable_cache".to_string(), json!(true));
            }
            if adv.dns_disable_expire {
                dns.insert("disable_expire".to_string(), json!(true));
            }
            Value::Object(dns)
        }
        DnsTarget::LocalUpstream {
            addr,
            bootstrap_servers,
            bypass_domains,
        } => {
            let bootstrap = bootstrap_servers
                .first()
                .cloned()
                .unwrap_or_else(|| "1.1.1.1".to_string());
            let mut rules = Vec::new();
            if !bypass_domains.is_empty() {
                rules.push(json!({
                    "domain_suffix": bypass_domains,
                    "server": "bootstrap",
                }));
            }
            let mut dns = Map::new();
            dns.insert(
                "servers".to_string(),
                json!([
                    parse_singbox_dns_server("bootstrap", &bootstrap, None, None),
                    parse_singbox_dns_server("local-smart-dns", addr, None, None),
                ]),
            );
            dns.insert("rules".to_string(), Value::Array(rules));
            dns.insert("final".to_string(), json!("local-smart-dns"));
            if let Some(st) = strategy {
                dns.insert("strategy".to_string(), json!(st));
            }
            Value::Object(dns)
        }
    }
}

fn resolve_singbox_action(
    action: &RuleAction,
    node_tag_by_id: &BTreeMap<String, String>,
    group_tag_by_id: &BTreeMap<String, String>,
    incompatible_nodes: &BTreeMap<String, String>,
    empty_groups: &BTreeSet<String>,
) -> Result<SingBoxRouteTarget, CompileError> {
    match action {
        RuleAction::Direct => Ok(SingBoxRouteTarget::Outbound("direct".to_string())),
        RuleAction::Block => Ok(SingBoxRouteTarget::Reject),
        RuleAction::Node { node_id } => {
            if let Some(tag) = node_tag_by_id.get(node_id) {
                Ok(SingBoxRouteTarget::Outbound(tag.clone()))
            } else if let Some(reason) = incompatible_nodes.get(node_id) {
                Err(CompileError::UnsupportedTransport {
                    engine: EngineKind::SingBox,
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
                    engine: EngineKind::SingBox,
                    group: group_id.clone(),
                });
            }
            group_tag_by_id
                .get(group_id)
                .map(|t| SingBoxRouteTarget::Outbound(t.clone()))
                .ok_or_else(|| CompileError::InvalidProfile {
                    details: vec![format!("группа «{group_id}» не найдена")],
                })
        }
    }
}
