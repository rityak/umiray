//! Полный граф провайдера хранится в секретной части одного узла.
//! В UI передаются только имя, версия и счётчики. Перед каждым запуском
//! повторяем проверку, в том числе после восстановления резервной копии.
use super::*;
use crate::xray_routing::{resolves_route_domains, DefaultRoute, Edit, ProviderRouting};
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use umiray_core::{
    domain::{Node, ProtocolConfig},
    parser::{
        normalize_xray_settings, parse_android_payload, parse_unique_json, MAX_SUBSCRIPTION_BYTES,
    },
};

const KIND: &str = "xray-profile";
const RAW: &str = "xray_json";
const FLAG: &str = "xray_rules_enabled";
const INVALID: &str = "Некорректный полный профиль Xray";
const UNSAFE: &str = "Профиль Xray содержит системные параметры или внешние ресурсы";
const AMBIGUOUS: &str = "Профили Xray должны иметь разные стабильные ID или названия";

fn check_tree(value: &Value, depth: usize) -> Result<(), String> {
    if depth > 32 {
        return Err(INVALID.into());
    }
    match value {
        Value::Array(values) => {
            for child in values {
                check_tree(child, depth + 1)?;
            }
        }
        Value::Object(map) => {
            let mut keys = BTreeSet::new();
            for (name, child) in map {
                let key = name.to_ascii_lowercase();
                if !keys.insert(key.clone())
                    || matches!(
                        key.as_str(),
                        "env"
                            | "fd"
                            | "api"
                            | "stats"
                            | "metrics"
                            | "reverse"
                            | "services"
                            | "listen"
                            | "certificatefile"
                            | "keyfile"
                            | "masterkeylog"
                            | "certificates"
                            | "finalmask"
                            | "echsockopt"
                            | "interface"
                            | "mark"
                            | "tproxy"
                            | "sendthrough"
                            | "redirect"
                            | "webhook"
                            | "script"
                            | "dialersockopt"
                            | "masquerade"
                            | "unix"
                    )
                    || key.ends_with("filepath")
                {
                    return Err(UNSAFE.into());
                }
                check_tree(child, depth + 1)?;
            }
        }
        Value::String(s) => {
            let lower = s.trim().to_ascii_lowercase();
            if [
                "ext:",
                "ext-ip:",
                "ext-domain:",
                "ext-site:",
                "geosite:",
                "geoip:",
                "file:",
                "unix:",
            ]
            .iter()
            .any(|prefix| lower.trim_start_matches('!').starts_with(prefix))
            {
                return Err("Внешние базы и файлы Xray не подключены".into());
            }
        }
        _ => {}
    }
    Ok(())
}

fn is_proxy(proto: &str) -> bool {
    matches!(
        proto,
        "vless" | "vmess" | "trojan" | "shadowsocks" | "hysteria" | "wireguard" | "http" | "socks"
    )
}

fn validate_outbound(out: &mut Value) -> Result<(), String> {
    let protocol = out["protocol"].as_str().ok_or(INVALID)?.to_owned();
    let fields = out.as_object().ok_or(INVALID)?;
    if fields
        .keys()
        .any(|key| key.eq_ignore_ascii_case("proxySettings"))
    {
        return Err(
            "Поле proxySettings удалено из Xray. Используйте streamSettings.sockopt.dialerProxy"
                .into(),
        );
    }
    if fields.keys().any(|k| {
        !matches!(
            k.as_str(),
            "protocol" | "tag" | "settings" | "streamSettings" | "mux"
        )
    }) {
        return Err("Недопустимое поле outbounds".into());
    }
    if !is_proxy(&protocol) {
        if !matches!(protocol.as_str(), "freedom" | "blackhole")
            || out.get("streamSettings").is_some()
        {
            return Err("Неподдерживаемый тип выхода Xray".into());
        }
        return Ok(());
    }
    let settings = out
        .get_mut("settings")
        .and_then(Value::as_object_mut)
        .ok_or(INVALID)?;
    *settings = normalize_xray_settings(&protocol, std::mem::take(settings))?;
    xray_config::canonicalize_keys(
        settings,
        &[
            "address",
            "port",
            "id",
            "flow",
            "encryption",
            "password",
            "peers",
        ],
    )?;
    let original_address = if protocol == "wireguard" {
        let peers = settings
            .get_mut("peers")
            .and_then(Value::as_array_mut)
            .filter(|peers| !peers.is_empty())
            .ok_or("В выходе WireGuard не указаны peers")?;
        for peer in peers {
            xray_config::canonicalize_keys(peer.as_object_mut().ok_or(INVALID)?, &["endpoint"])?;
            let raw = peer["endpoint"]
                .as_str()
                .ok_or("В WireGuard не указан endpoint")?;
            peer["endpoint"] = json!(xray_config::canonical_wireguard_endpoint(raw)?);
        }
        None
    } else {
        if !settings
            .get("port")
            .and_then(Value::as_u64)
            .is_some_and(|p| (1..=65535).contains(&p))
        {
            return Err("Проверьте порт выхода Xray".into());
        }
        let required = match protocol.as_str() {
            "vless" | "vmess" => Some("id"),
            "trojan" | "shadowsocks" => Some("password"),
            _ => None,
        };
        if required.is_some_and(|key| {
            !settings
                .get(key)
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
        }) {
            return Err("Не указаны учётные данные выхода Xray".into());
        }
        xray_config::canonicalize_address(settings)?
    };
    if let Some(stream) = out.get_mut("streamSettings") {
        xray_config::normalize_stream(stream, original_address, false)?;
    }
    xray_config::validate_vision(&protocol, &out["settings"], &out["streamSettings"])
}

fn dialer_links(out: &Value) -> impl Iterator<Item = &Value> {
    [
        out.pointer("/streamSettings/sockopt/dialerProxy"),
        xray_config::xhttp_download(&out["streamSettings"])
            .and_then(|download| download.pointer("/sockopt/dialerProxy")),
    ]
    .into_iter()
    .flatten()
}

fn validate_graph(config: &Value) -> Result<Value, String> {
    fn visit<'a>(
        tag: &'a str,
        links: &BTreeMap<&'a str, Vec<&'a str>>,
        visited: &mut BTreeSet<&'a str>,
        active: &mut BTreeSet<&'a str>,
    ) -> bool {
        if visited.contains(tag) {
            return true;
        }
        if !active.insert(tag)
            || links
                .get(tag)
                .is_none_or(|next| next.iter().any(|&tag| !visit(tag, links, visited, active)))
        {
            return false;
        }
        active.remove(tag);
        visited.insert(tag);
        true
    }

    let outs = config["outbounds"].as_array().ok_or(INVALID)?;
    let mut links = BTreeMap::new();
    let mut kinds = BTreeMap::new();
    for out in outs {
        let tag = out["tag"].as_str().ok_or(INVALID)?;
        let proto = out["protocol"].as_str().ok_or(INVALID)?;
        kinds.insert(tag, proto);
        let next = dialer_links(out)
            .map(|next| next.as_str().ok_or(INVALID))
            .collect::<Result<Vec<_>, _>>()?;
        links.insert(tag, next);
    }
    let mut visited = BTreeSet::new();
    let mut active = BTreeSet::new();
    for &tag in links.keys() {
        if !visit(tag, &links, &mut visited, &mut active) {
            return Err("Цикл или отсутствующий выход в цепочке Xray".into());
        }
    }
    let routing = &config["routing"];
    let pools = routing["balancers"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let rules = routing["rules"].as_array().ok_or(INVALID)?;
    let used_pools: BTreeSet<_> = rules
        .iter()
        .filter_map(|r| r["balancerTag"].as_str())
        .collect();
    let first = outs.first().ok_or(INVALID)?;
    let first_is_proxy = first["protocol"].as_str().is_some_and(is_proxy);
    let mut proxy_pools = BTreeSet::new();
    for pool in pools {
        let name = pool["tag"].as_str().ok_or(INVALID)?;
        if kinds.contains_key(name) {
            return Err(INVALID.into());
        }
        let mut only_proxies = true;
        for prefix in pool["selector"].as_array().ok_or(INVALID)? {
            let prefix = prefix.as_str().ok_or(INVALID)?;
            for (&tag, &proto) in &kinds {
                if tag.starts_with(prefix) {
                    only_proxies &= is_proxy(proto);
                }
            }
        }
        let has_observer =
            config.get("observatory").is_some() || config.get("burstObservatory").is_some();
        if let Some(fallback) = pool["fallbackTag"].as_str() {
            if !has_observer {
                return Err(
                    "Балансировщик Xray с fallbackTag требует observatory или burstObservatory"
                        .into(),
                );
            }
            only_proxies &= kinds
                .get(fallback)
                .is_some_and(|p| *p == "blackhole" || is_proxy(p));
        } else if !first_is_proxy && used_pools.contains(name) {
            // При отказе балансировщика без fallbackTag Xray использует первый выход.
            return Err("Укажите явный fallbackTag балансировщика Xray, если первый выход не является прокси".into());
        }
        if only_proxies {
            proxy_pools.insert(name);
        }
        match pool
            .pointer("/strategy/type")
            .and_then(Value::as_str)
            .unwrap_or("random")
        {
            "random" | "roundRobin" => (),
            "leastPing" | "leastLoad" if has_observer => (),
            _ => return Err("Проверьте стратегию и наблюдатель балансировщика Xray".into()),
        }
    }
    for key in ["observatory", "burstObservatory"] {
        let Some(observer) = config.get(key) else {
            continue;
        };
        let subjects = observer["subjectSelector"]
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or(INVALID)?;
        for subject in subjects {
            let s = subject.as_str().ok_or(INVALID)?;
            if s.is_empty() || "umiray.".starts_with(s) || !kinds.keys().any(|k| k.starts_with(s)) {
                return Err("Некорректный subjectSelector Xray".into());
            }
        }
        for uri in [
            observer.get("probeURL"),
            observer.pointer("/pingConfig/destination"),
            observer.pointer("/pingConfig/connectivity"),
        ]
        .into_iter()
        .flatten()
        {
            let url = Url::parse(uri.as_str().ok_or(INVALID)?).map_err(|_| INVALID)?;
            if !matches!(url.scheme(), "http" | "https")
                || !url.username().is_empty()
                || url.password().is_some()
            {
                return Err(UNSAFE.into());
            }
        }
    }
    for rule in rules {
        if let Some(inbounds) = rule.get("inboundTag") {
            if !inbounds.as_array().is_some_and(|ids| {
                ids.iter()
                    .all(|v| matches!(v.as_str(), Some("tun-in" | "mixed-in")))
            }) {
                return Err("Неизвестный вход в routing.rules.inboundTag".into());
            }
        }
    }
    // Лишь безусловная цель на оба транспорта явно задаёт выход для всего профиля.
    // При выключении слоя её сохраняем, включая ссылку на балансировщик.
    let all = rules.iter().find(|r| {
        matches!(r["network"].as_str(), Some("tcp,udp" | "udp,tcp"))
            && r.as_object().is_some_and(|m| {
                m.keys().all(|k| {
                    matches!(
                        k.as_str(),
                        "network" | "type" | "ruleTag" | "outboundTag" | "balancerTag"
                    )
                })
            })
    });
    if let Some(pool) = all.and_then(|r| r["balancerTag"].as_str()) {
        if !proxy_pools.contains(pool) {
            return Err("Балансировщик проверки допускает Direct".into());
        }
        return Ok(json!({"balancerTag":pool}));
    }
    if first_is_proxy {
        return Ok(json!({"outboundTag":first["tag"]}));
    }
    Err("Первый выход Xray не является прокси. Укажите однозначный балансировщик".into())
}

struct Profile {
    config: Value,
    routes: ProviderRouting,
    target: Value,
}

impl Profile {
    fn new(mut config: Value) -> Result<Self, String> {
        let root = config.as_object_mut().ok_or(INVALID)?;
        for name in ["remarks", "id", "name"] {
            root.remove(name);
        }
        if let Some(log) = root.remove("log") {
            if log.as_object().is_none_or(|m| {
                m.keys()
                    .any(|k| !matches!(k.as_str(), "loglevel" | "dnsLog"))
            }) {
                return Err("Внешний журнал Xray запрещён".into());
            }
        }
        // Допускаем только клиентские входы loopback без ссылок в маршрутах.
        // В APK их заменяют собственные аутентифицированные слушатели.
        if let Some(inputs) = root.remove("inbounds") {
            let inputs = inputs.as_array().ok_or(INVALID)?;
            for input in inputs {
                if !matches!(input["protocol"].as_str(), Some("socks" | "http" | "mixed"))
                    || !matches!(
                        input["listen"].as_str(),
                        Some("127.0.0.1" | "::1" | "localhost")
                    )
                    || input.get("streamSettings").is_some()
                    || input.get("allocate").is_some()
                {
                    return Err(
                        "Недопустимый вход Xray. Используйте локальный HTTP или SOCKS".into(),
                    );
                }
            }
            if !inputs.is_empty()
                && root
                    .get("routing")
                    .and_then(|r| r["rules"].as_array())
                    .is_some_and(|rules| rules.iter().any(|r| r.get("inboundTag").is_some()))
            {
                return Err("Привязка маршрута к заменяемому входу Xray неоднозначна".into());
            }
        }
        let routing = root.entry("routing").or_insert_with(|| json!({}));
        routing
            .as_object_mut()
            .ok_or(INVALID)?
            .entry("rules")
            .or_insert_with(|| json!([]));
        if root.keys().any(|key| {
            !matches!(
                key.as_str(),
                "outbounds" | "routing" | "observatory" | "burstObservatory"
            )
        }) {
            return Err(
                "Профиль содержит несовместимые входы, DNS или системные разделы Xray".into(),
            );
        }
        if root.contains_key("observatory") && root.contains_key("burstObservatory") {
            return Err(INVALID.into());
        }
        check_tree(&config, 0)?;
        let outs = config["outbounds"]
            .as_array_mut()
            .filter(|a| !a.is_empty() && a.len() <= 256)
            .ok_or(INVALID)?;
        for out in outs {
            validate_outbound(out)?;
        }
        let routes = ProviderRouting::from_profile(&config.to_string())?;
        check_tree(routes.routing(), 0)?;
        config["routing"] = routes.routing().clone();
        let target = validate_graph(&config)?;
        Ok(Self {
            config,
            routes,
            target,
        })
    }

    fn from_node(node: &Node) -> Result<Self, String> {
        let raw = node.protocol.secrets.get(RAW).ok_or(INVALID)?;
        if raw.len() > MAX_CLIPBOARD_BYTES
            || node.protocol.extra.get("schema").map(String::as_str) != Some("1")
        {
            return Err(INVALID.into());
        }
        Self::new(parse_unique_json(raw).map_err(|_| INVALID)?)
    }
}

pub(super) fn parse(raw: &str) -> Result<Vec<ParsedNode>, String> {
    if raw.len() > MAX_SUBSCRIPTION_BYTES {
        return Err(INVALID.into());
    }
    let s = raw.trim_start_matches('\u{feff}').trim();
    let decoded;
    let text = if s.starts_with(['{', '[']) {
        s
    } else {
        let compact: String = s.split_whitespace().collect();
        decoded = [BASE64, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
            .iter()
            .find_map(|e| e.decode(&compact).ok())
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default();
        decoded.trim_start_matches('\u{feff}').trim()
    };
    let ordinary = || {
        parse_android_payload(raw)
            .map(|p| p.nodes)
            .map_err(|e| format!("Ошибка разбора подписки: {e}"))
    };
    if !text.starts_with(['{', '[']) {
        return ordinary();
    }
    let doc = parse_unique_json(text).map_err(|_| INVALID)?;
    let many = doc.is_array();
    let entries = doc
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_else(|| std::slice::from_ref(&doc));
    if !entries.iter().any(|e| {
        e.get("outbounds").is_some()
            && (many
                || ["routing", "observatory", "burstObservatory", "inbounds"]
                    .iter()
                    .any(|k| e.get(k).is_some()))
    }) {
        return ordinary();
    }
    if entries.len() > 128 {
        return Err(INVALID.into());
    }
    let mut ids = BTreeSet::new();
    let mut result = Vec::new();
    for entry in entries {
        let original = if many {
            entry.to_string()
        } else {
            text.to_owned()
        };
        if original.len() > MAX_CLIPBOARD_BYTES {
            return Err(INVALID.into());
        }
        let profile = Profile::new(entry.clone())?;
        verify_router_dns(&profile.config, &profile.config["routing"], &profile.target)?;
        let title = entry["remarks"]
            .as_str()
            .or(entry["name"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let identity = entry["id"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(title);
        if many && identity.is_none() {
            return Err(AMBIGUOUS.into());
        }
        let fingerprint = sha256_hex(format!("xray-profile:{:?}", identity).as_bytes());
        if !ids.insert(fingerprint.clone()) {
            return Err(AMBIGUOUS.into());
        }
        let proxy = profile.config["outbounds"]
            .as_array()
            .ok_or(INVALID)?
            .iter()
            .find(|o| o["protocol"].as_str().is_some_and(is_proxy))
            .ok_or(INVALID)?;
        let protocol = ProtocolConfig {
            protocol: KIND.into(),
            transport: None,
            server: proxy["settings"]["address"]
                .as_str()
                .unwrap_or_default()
                .into(),
            port: proxy["settings"]["port"].as_u64().unwrap_or(0) as u16,
            sni: None,
            utls_fingerprint: None,
            alpn: vec![],
            flow: None,
            mux_enabled: false,
            mtu: None,
            extra: BTreeMap::from([("schema".into(), "1".into())]),
            secrets: BTreeMap::from([(RAW.into(), original)]),
        };
        result.push(ParsedNode {
            display_name: title
                .unwrap_or("Xray JSON")
                .chars()
                .filter(|c| !c.is_control())
                .take(100)
                .collect(),
            protocol,
            fingerprint,
        });
    }
    Ok(result)
}

fn enabled(n: &Node) -> bool {
    n.protocol.extra.get(FLAG).is_none_or(|v| v != "false")
}

fn bootstrap_domains(
    config: &Value,
    routing: &Value,
    target: &Value,
) -> Result<BTreeSet<String>, String> {
    fn add_host(domains: &mut BTreeSet<String>, host: &str) {
        if host.parse::<std::net::IpAddr>().is_err() {
            domains.insert(host.to_owned());
        }
    }

    let outs = config["outbounds"].as_array().ok_or(INVALID)?;
    let mut reachable = vec![outs[0]["tag"].as_str().ok_or(INVALID)?];
    let rules = routing["rules"].as_array().ok_or(INVALID)?;
    let targets = rules.iter().chain(std::iter::once(target));
    let used_pools: BTreeSet<_> = targets
        .clone()
        .filter_map(|t| t["balancerTag"].as_str())
        .collect();
    reachable.extend(targets.filter_map(|t| t["outboundTag"].as_str()));
    let pools = routing["balancers"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut selectors = Vec::new();
    for pool in pools {
        if pool["tag"]
            .as_str()
            .is_some_and(|tag| used_pools.contains(tag))
        {
            reachable.extend(pool["fallbackTag"].as_str());
            selectors.extend(
                pool["selector"]
                    .as_array()
                    .ok_or(INVALID)?
                    .iter()
                    .filter_map(Value::as_str),
            );
        }
    }
    for observer in ["observatory", "burstObservatory"] {
        if let Some(subjects) = config[observer]["subjectSelector"].as_array() {
            selectors.extend(subjects.iter().filter_map(Value::as_str));
        }
    }
    let by_tag: BTreeMap<_, _> = outs
        .iter()
        .filter_map(|out| Some((out["tag"].as_str()?, out)))
        .collect();
    reachable.extend(
        by_tag
            .keys()
            .copied()
            .filter(|tag| selectors.iter().any(|s| tag.starts_with(s))),
    );

    let mut visited = BTreeSet::new();
    let mut domains = BTreeSet::new();
    while let Some(tag) = reachable.pop() {
        if !visited.insert(tag) {
            continue;
        }
        let Some(out) = by_tag.get(tag) else { continue };
        let protocol = out["protocol"].as_str().ok_or(INVALID)?;
        if !is_proxy(protocol) {
            continue;
        }
        if protocol == "wireguard" {
            for peer in out["settings"]["peers"].as_array().ok_or(INVALID)? {
                // На этом этапе endpoint уже проверен и записан в канонической форме.
                let endpoint = peer["endpoint"].as_str().ok_or(INVALID)?;
                let (host, _) = endpoint.rsplit_once(':').ok_or(INVALID)?;
                add_host(
                    &mut domains,
                    host.trim_start_matches('[').trim_end_matches(']'),
                );
            }
        } else {
            add_host(
                &mut domains,
                out["settings"]["address"].as_str().ok_or(INVALID)?,
            );
        }
        if let Some(download) = xray_config::xhttp_download(&out["streamSettings"]) {
            add_host(&mut domains, download["address"].as_str().ok_or(INVALID)?);
        }
        reachable.extend(dialer_links(out).filter_map(Value::as_str));
    }
    Ok(domains)
}

fn verify_router_dns(config: &Value, routing: &Value, target: &Value) -> Result<(), String> {
    if resolves_route_domains(routing) && !bootstrap_domains(config, routing, target)?.is_empty() {
        let strategy = routing["domainStrategy"].as_str().ok_or(INVALID)?;
        return Err(format!("Для {strategy} укажите IP-адреса всех используемых прокси-выходов Xray, включая XHTTP downloadSettings и WireGuard peers"));
    }
    Ok(())
}

pub(super) fn preserve_flags(old: &[Node], new: &mut [Node]) -> Result<(), String> {
    for n in new.iter_mut().filter(|n| n.protocol.protocol == KIND) {
        let mut matched = old
            .iter()
            .filter(|p| p.protocol.protocol == KIND && p.external_key == n.external_key);
        if let Some(prev) = matched.next() {
            if matched.next().is_some() {
                return Err(AMBIGUOUS.into());
            }
            n.protocol
                .extra
                .insert(FLAG.into(), enabled(prev).to_string());
        }
    }
    Ok(())
}

pub(super) fn compile(rt: &MobileRuntime) -> Result<Option<CompiledXrayPayload>, String> {
    let Some(id) = rt.active_node_id() else {
        return Ok(None);
    };
    let Some(n) = rt
        .doc
        .nodes
        .iter()
        .find(|n| n.id == id && n.protocol.protocol == KIND)
    else {
        return Ok(None);
    };
    let Profile {
        mut config,
        routes,
        target,
    } = Profile::from_node(n)?;
    let conn = rt.doc.active_connection().ok_or(INVALID)?;
    let default_direct = rt.get_mobile_routing().default_direct;
    let mut local = rt.compile_local_xray_rules(|r| match &r.action {
        RuleAction::Block => Ok(json!({"outboundTag":"umiray.block"})),
        RuleAction::Direct => Ok(json!({"outboundTag":"umiray.direct"})),
        RuleAction::Node { node_id } if node_id == &id || r.id.starts_with("mob-cat-smart-") => {
            Ok(target.clone())
        }
        _ => Err("Локальное правило ссылается на выход вне профиля Xray".into()),
    })?;
    if enabled(n)
        && resolves_route_domains(&config["routing"])
        && rt.doc.active_route_profile().is_some_and(|p| {
            p.rules.iter().any(|r| {
                matches!(
                    r.matcher,
                    RuleMatcher::Cidr {
                        no_resolve: true,
                        ..
                    }
                )
            })
        })
    {
        return Err("Политика DNS профиля несовместима с локальным no-resolve".into());
    }
    let default = if default_direct {
        DefaultRoute::Outbound("umiray.direct")
    } else if let Some(pool) = target["balancerTag"].as_str() {
        DefaultRoute::Balancer(pool)
    } else {
        DefaultRoute::VerifiedFirst
    };
    let mut routing = routes.compose(enabled(n), &[], default)?;
    config["umiray_local_rule_count"] = json!(local.len());
    local.append(routing["rules"].as_array_mut().ok_or(INVALID)?);
    routing["rules"] = Value::Array(local);
    if resolves_route_domains(&routing) {
        verify_router_dns(&config, &routing, &target)?;
        config["bootstrapDomains"] = json!([]);
    }
    config["routing"] = routing;
    let outs = config["outbounds"].as_array_mut().ok_or(INVALID)?;
    outs.push(json!({"tag":"umiray.direct","protocol":"freedom"}));
    outs.push(json!({"tag":"umiray.block","protocol":"blackhole"}));
    let config_json = config.to_string();
    Ok(Some(CompiledXrayPayload {
        config_sha256: sha256_hex(config_json.as_bytes()),
        config_json,
        mixed_port: conn.vpn_settings.mixed_port,
        ipv6: conn.vpn_settings.ipv6,
        mtu: conn.vpn_settings.tun_mtu.unwrap_or(1500),
        rulesets_materialized: xray_config::rulesets_materialized(&rt.rulesets_dir),
        active_node_label: n.effective_display_name().into(),
        active_node_id: Some(id.clone()),
        active_node_tag: Some(format!("node_{id}")),
        active_node_revision: Some(MobileRuntime::node_param_revision(n).to_string()),
        adblock_enabled: conn.vpn_settings.adblock_enabled,
        default_direct,
        full_profile: true,
        profile_target: Some(target),
    }))
}

pub(super) fn edit(rt: &mut MobileRuntime, args: Value) -> Result<Value, String> {
    let mut drafts = if args["action"] == "set_profile_rules" {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Change {
            action: String,
            node_id: String,
            version: u64,
            enabled: bool,
        }
        let change: Change = serde_json::from_value(args).map_err(|_| INVALID)?;
        let rev = rt.check_revision(change.version)?;
        let mut next = rt.doc.clone();
        let node = next
            .nodes
            .iter_mut()
            .find(|n| n.id == change.node_id && n.protocol.protocol == KIND)
            .ok_or(INVALID)?;
        let profile = Profile::from_node(node)?;
        if change.enabled {
            verify_router_dns(&profile.config, &profile.config["routing"], &profile.target)?;
        }
        node.protocol
            .extra
            .insert(FLAG.into(), change.enabled.to_string());
        next.revision = rt
            .store
            .save_profile(rev, next.clone(), "android", &change.action)
            .map_err(|_| INVALID)?;
        rt.doc = next;
        rt.xray_routes()?.edit(Edit::List)?
    } else {
        let edit = serde_json::from_value(args).map_err(|_| "Некорректная команда Xray")?;
        rt.xray_routes()?.edit(edit)?
    };
    let summaries = drafts.as_array_mut().ok_or(INVALID)?;
    for (index, n) in rt
        .doc
        .nodes
        .iter()
        .filter(|n| n.protocol.protocol == KIND)
        .enumerate()
    {
        let profile = Profile::from_node(n)?;
        let r = &profile.config["routing"];
        let total = r["rules"].as_array().map_or(0, Vec::len);
        summaries.push(json!({"id":-1-index as i64,"node_id":n.id,"name":n.effective_display_name(),"version":rt.doc.revision.0,"enabled":enabled(n),"total":total,"included":if enabled(n){total}else{0},"balancers":r["balancers"].as_array().map_or(0,Vec::len)}));
    }
    Ok(drafts)
}
