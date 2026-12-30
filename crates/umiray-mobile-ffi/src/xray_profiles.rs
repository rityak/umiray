//! Полный граф провайдера хранится в секретной части одного узла.
//! В UI передаются только имя, версия и счётчики. Перед каждым запуском
//! повторяем проверку, в том числе после восстановления резервной копии.
use super::*;
use crate::xray_routing::{
    resolves_route_domains, DefaultRoute, Edit, IpFamily, ProviderRouting, TunMatch, TunPorts,
    UnmatchedPorts,
};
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
const IDENTITY: &str = "profile_identity";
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

fn validate_graph(config: &Value) -> Result<(Value, bool), String> {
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
    let rule_target = |rule: &Value, transport: &str| {
        if let Some(pool) = rule["balancerTag"].as_str() {
            if proxy_pools.contains(pool) {
                return Ok(json!({"balancerTag":pool}));
            }
            return Err(format!("Общий маршрут Xray для {transport} на tun-in использует балансировщик с Direct или Blackhole"));
        }
        let tag = rule["outboundTag"].as_str().ok_or(INVALID)?;
        match kinds.get(tag).copied() {
            Some("freedom") => Err(format!(
                "Общий маршрут Xray для {transport} на tun-in ведёт в Direct (freedom)"
            )),
            Some("blackhole") => Err(format!(
                "Общий маршрут Xray для {transport} на tun-in ведёт в Blackhole"
            )),
            Some(proto) if is_proxy(proto) => Ok(json!({"outboundTag":tag})),
            _ => Err(INVALID.into()),
        }
    };
    let broad_rules: Vec<_> = rules
        .iter()
        .filter_map(|rule| Some((rule, TunMatch::new(rule)?)))
        .collect();
    let effective_scope = |transport: &'static str, family, has_destination_ip, has_local| {
        let mut ports: [PortTargets; 3] = Default::default();
        for (rule, matcher) in &broad_rules {
            match matcher.ports_for(transport, family, has_destination_ip, has_local) {
                Some(TunPorts::All) => return Ok((Some(rule_target(rule, transport)?), true)),
                Some(TunPorts::Ranges(field, ranges)) => {
                    let state = &mut ports[field];
                    if state.remaining.take(ranges) {
                        let target = rule_target(rule, transport);
                        state.record(&target);
                        if state.remaining.is_empty() {
                            if state.proxy.is_none() {
                                target?;
                            }
                            return Ok((state.proxy.take().filter(|_| !state.mixed), true));
                        }
                    }
                }
                None => (),
            }
        }
        Ok::<_, String>((None, false))
    };
    let effective = |transport: &'static str| {
        let common = |has_destination_ip| {
            let (ipv4, v4_covered) =
                effective_scope(transport, IpFamily::V4, has_destination_ip, true)?;
            let (ipv6, v6_covered) =
                effective_scope(transport, IpFamily::V6, has_destination_ip, true)?;
            // У tun-in локальный адрес может отсутствовать. Правило с localIP
            // или localPort тогда не обязательно закрывает трафик следующему правилу.
            let (_, v4_without_local) =
                effective_scope(transport, IpFamily::V4, has_destination_ip, false)?;
            let (_, v6_without_local) =
                effective_scope(transport, IpFamily::V6, has_destination_ip, false)?;
            Ok::<_, String>((
                ipv4.filter(|value| ipv6.as_ref() == Some(value)),
                v4_covered || v6_covered || v4_without_local || v6_without_local,
            ))
        };
        let (ip_target, _) = common(true)?;
        let (domain_target, domain_covered) = common(false)?;
        if let (Some(ip), Some(domain)) = (&ip_target, &domain_target) {
            if ip != domain {
                return Err(
                    "Общие правила Xray для IP и доменов на tun-in ведут к разным целям".into(),
                );
            }
        }
        if let Some(target) = ip_target.or(domain_target) {
            return Ok((target, domain_covered));
        }
        if first_is_proxy {
            return Ok((json!({"outboundTag":first["tag"]}), domain_covered));
        }
        Err(format!("Для {transport} на tun-in первый выход Xray не является прокси. Укажите общий маршрут через прокси или балансировщик"))
    };
    let (tcp, tcp_domain_covered) = effective("tcp")?;
    let (udp, udp_domain_covered) = effective("udp")?;
    if tcp != udp {
        return Err("Общие маршруты Xray для TCP и UDP на tun-in ведут к разным целям".into());
    }
    Ok((tcp, tcp_domain_covered || udp_domain_covered))
}

#[derive(Default)]
struct PortTargets {
    remaining: UnmatchedPorts,
    proxy: Option<Value>,
    has_non_proxy: bool,
    mixed: bool,
}

impl PortTargets {
    fn record(&mut self, target: &Result<Value, String>) {
        match target {
            Ok(proxy) => {
                self.mixed |= self.has_non_proxy || self.proxy.as_ref().is_some_and(|p| p != proxy);
                self.proxy.get_or_insert_with(|| proxy.clone());
            }
            Err(_) => {
                self.has_non_proxy = true;
                self.mixed |= self.proxy.is_some();
            }
        }
    }
}

fn normalize_outbounds(config: &mut Value) -> Result<(), String> {
    let outs = config["outbounds"]
        .as_array_mut()
        .filter(|a| !a.is_empty() && a.len() <= 256)
        .ok_or(INVALID)?;
    for out in outs {
        validate_outbound(out)?;
    }
    Ok(())
}

struct Profile {
    config: Value,
    routes: ProviderRouting,
    target: Value,
    domain_covered: bool,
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
        normalize_outbounds(&mut config)?;
        let routes = ProviderRouting::from_profile(&config.to_string())?;
        check_tree(routes.routing(), 0)?;
        config["routing"] = routes.routing().clone();
        let (target, domain_covered) = validate_graph(&config)?;
        Ok(Self {
            config,
            routes,
            target,
            domain_covered,
        })
    }

    fn verify_second_pass(&self) -> Result<(), String> {
        if self.config["routing"]["domainStrategy"] == "IPIfNonMatch" {
            // Xray запускает DNS-проход только после прохода без совпадений.
            if self.domain_covered {
                return Err(
                    "Общий маршрут Xray на tun-in перекрывает второй проход IPIfNonMatch".into(),
                );
            }
            if self.target["outboundTag"] != self.config["outbounds"][0]["tag"] {
                return Err("IPIfNonMatch требует проверенного первого выхода".into());
            }
        }
        Ok(())
    }

    fn verify_enabled_routes(&self) -> Result<(), String> {
        self.verify_second_pass()?;
        verify_router_dns(&self.config, &self.config["routing"], &self.target)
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

fn profile_title(entry: &Value) -> Option<&str> {
    ["remarks", "name"]
        .into_iter()
        .filter_map(|field| entry[field].as_str().map(str::trim))
        .find(|s| !s.is_empty())
}

fn named_identity(entry: &Value) -> Option<String> {
    let id = match &entry["id"] {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Value::Number(n) if n.is_i64() || n.is_u64() => Some(n.to_string()),
        _ => None,
    };
    id.map(|id| format!("{KIND}:id:{id}"))
        .or_else(|| profile_title(entry).map(|title| format!("{KIND}:title:{title}")))
}

fn anonymous_identity(config: &Value) -> String {
    // Включаем только поля топологии, не копируем settings или streamSettings целиком.
    let outbounds: Vec<_> = config["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|out| {
            let settings = &out["settings"];
            let stream = &out["streamSettings"];
            let download = xray_config::xhttp_download(stream);
            let peers: BTreeSet<_> = settings["peers"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|p| p["endpoint"].as_str())
                .collect();
            json!({
                "tag": out["tag"],
                "protocol": out["protocol"],
                "address": settings["address"],
                "port": settings["port"],
                "peers": peers,
                "network": stream["network"],
                "security": stream["security"],
                "dialerProxy": stream["sockopt"]["dialerProxy"],
                "download": download.map(|d| json!({
                    "address": d["address"],
                    "port": d["port"],
                    "network": d["network"],
                    "security": d["security"],
                    "dialerProxy": d["sockopt"]["dialerProxy"],
                })),
            })
        })
        .collect();
    let balancers: BTreeMap<_, _> = config["routing"]["balancers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|pool| {
            let selectors: BTreeSet<_> = pool["selector"]
                .as_array()?
                .iter()
                .filter_map(Value::as_str)
                .collect();
            Some((
                pool["tag"].as_str()?,
                json!({
                    "selector": selectors,
                    "strategy": pool["strategy"]["type"].as_str().unwrap_or("random"),
                    "fallbackTag": pool["fallbackTag"],
                }),
            ))
        })
        .collect();
    let graph = json!({"outbounds":outbounds,"balancers":balancers});
    format!("{KIND}:anon:{}", sha256_hex(graph.to_string().as_bytes()))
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
        profile.verify_enabled_routes()?;
        let identity = match named_identity(entry) {
            Some(identity) => identity,
            None if many => return Err(AMBIGUOUS.into()),
            None => anonymous_identity(&profile.config),
        };
        let fingerprint = sha256_hex(identity.as_bytes());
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
            extra: BTreeMap::from([("schema".into(), "1".into()), (IDENTITY.into(), identity)]),
            secrets: BTreeMap::from([(RAW.into(), original)]),
        };
        result.push(ParsedNode {
            display_name: profile_title(entry)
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

pub(super) fn migrated_fingerprint(node: &Node) -> Option<String> {
    if node.protocol.protocol != KIND || node.protocol.extra.contains_key(IDENTITY) {
        return None;
    }
    let raw = node.protocol.secrets.get(RAW)?;
    if raw.len() > MAX_CLIPBOARD_BYTES {
        return None;
    }
    let mut entry = parse_unique_json(raw).ok()?;
    // Старый ключ не различал ID и название. Восстанавливаем их из исходного JSON.
    let old_name = entry["remarks"]
        .as_str()
        .or(entry["name"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let old_identity = entry["id"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(old_name);
    let old_key = sha256_hex(format!("{KIND}:{old_identity:?}").as_bytes());
    if node.external_key.as_deref() != Some(old_key.as_str()) {
        return None;
    }
    let identity = match named_identity(&entry) {
        Some(identity) => identity,
        None => {
            normalize_outbounds(&mut entry).ok()?;
            anonymous_identity(&entry)
        }
    };
    Some(sha256_hex(identity.as_bytes()))
}

pub(super) fn align_legacy_keys(old: &mut [Node], new: &[ParsedNode]) -> Result<(), String> {
    let incoming: BTreeSet<_> = new
        .iter()
        .filter(|node| node.protocol.protocol == KIND)
        .map(|node| node.fingerprint.as_str())
        .collect();
    let mut matched = BTreeSet::new();
    for node in old.iter_mut().filter(|n| n.protocol.protocol == KIND) {
        if let Some(key) = migrated_fingerprint(node).filter(|key| incoming.contains(key.as_str()))
        {
            node.external_key = Some(key);
        }
        if let Some(key) = node
            .external_key
            .as_deref()
            .filter(|key| incoming.contains(key))
        {
            if !matched.insert((node.source_id.as_str(), key)) {
                return Err(AMBIGUOUS.into());
            }
        }
    }
    Ok(())
}

pub(super) fn preserve_flags(old: &[Node], new: &mut [Node]) -> Result<(), String> {
    let mut previous = BTreeMap::new();
    for node in old.iter().filter(|n| n.protocol.protocol == KIND) {
        if let Some(key) = node.external_key.as_deref() {
            previous
                .entry((node.source_id.as_str(), key))
                .and_modify(|flag| *flag = None)
                .or_insert(Some(enabled(node)));
        }
    }
    let mut seen = BTreeSet::new();
    for node in new.iter_mut().filter(|n| n.protocol.protocol == KIND) {
        if let Some(key) = node.external_key.as_deref() {
            let key = (node.source_id.as_str(), key);
            if let Some(flag) = previous.get(&key) {
                let flag = flag.filter(|_| seen.insert(key)).ok_or(AMBIGUOUS)?;
                node.protocol.extra.insert(FLAG.into(), flag.to_string());
            }
        }
    }
    Ok(())
}

pub(super) fn compile(rt: &MobileRuntime) -> Result<Option<CompiledXrayPayload>, String> {
    let Some(id) = rt.active_node_id() else {
        return Ok(None);
    };
    compile_node(rt, &id)
}

pub(super) fn compile_node(
    rt: &MobileRuntime,
    id: &str,
) -> Result<Option<CompiledXrayPayload>, String> {
    let Some(n) = rt
        .doc
        .nodes
        .iter()
        .find(|n| n.id == id && n.protocol.protocol == KIND)
    else {
        return Ok(None);
    };
    let profile = Profile::from_node(n)?;
    let rules_enabled = enabled(n);
    if rules_enabled {
        profile.verify_second_pass()?;
    }
    let Profile {
        mut config,
        routes,
        target,
        ..
    } = profile;
    let conn = rt.doc.active_connection().ok_or(INVALID)?;
    let default_direct = rt.get_mobile_routing().default_direct;
    let mut local = rt.compile_local_xray_rules(|r| {
        if r.id.starts_with(SITE_PROXY_RULE_PREFIX) {
            return Ok(target.clone());
        }
        match &r.action {
            RuleAction::Block => Ok(json!({"outboundTag":"umiray.block"})),
            RuleAction::Direct => Ok(json!({"outboundTag":"umiray.direct"})),
            RuleAction::Node { node_id } if node_id == &id || r.id.starts_with("mob-cat-smart-") => {
                Ok(target.clone())
            }
            _ => Err("Локальное правило ссылается на выход вне профиля Xray".into()),
        }
    })?;
    if rules_enabled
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
    } else if target["outboundTag"] == config["outbounds"][0]["tag"] {
        DefaultRoute::VerifiedFirst
    } else {
        DefaultRoute::Outbound(target["outboundTag"].as_str().ok_or(INVALID)?)
    };
    let mut routing = routes.compose(rules_enabled, &[], default)?;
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
        active_node_id: Some(id.to_owned()),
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
            profile.verify_enabled_routes()?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> Value {
        json!({
            "remarks":"Old",
            "outbounds":[{"protocol":"vless","tag":"edge","settings":{
                "address":"192.0.2.1","port":443,"id":"11111111-2222-3333-4444-555555555555"
            }}],
            "routing":{"rules":[]}
        })
    }

    fn import(rt: &mut MobileRuntime, value: &Value) -> Result<(usize, usize, usize), String> {
        rt.apply_parsed_subscription(
            rt.doc.revision,
            "source",
            "Example".into(),
            Some("https://example.invalid/sub".into()),
            &value.to_string(),
            None,
            None,
        )
    }

    fn make_legacy(node: &mut Node, old_identity: Option<&str>) {
        node.external_key = Some(sha256_hex(format!("{KIND}:{old_identity:?}").as_bytes()));
        node.protocol.extra.remove(IDENTITY);
        node.protocol.extra.insert(FLAG.into(), "false".into());
    }

    #[test]
    fn legacy_numeric_profile_keeps_selection_flags_and_clipboard_deduplication() {
        let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
        let mut v = profile();
        v["id"] = json!(42);
        import(&mut rt, &v).unwrap();
        let node = &mut rt.doc.nodes[0];
        let active = node.id.clone();
        make_legacy(node, Some("Old"));
        rt.doc.revision = rt
            .store
            .save_profile(rt.doc.revision, rt.doc.clone(), "test", "legacy fixture")
            .unwrap();
        v["id"] = json!("42");
        v["remarks"] = json!("New");
        assert_eq!(
            rt.preview_clipboard_import(&v.to_string()),
            json!({"kind":"nodes","added":0,"existing":1})
        );
        assert_eq!(import(&mut rt, &v).unwrap(), (0, 1, 0));
        assert_eq!(rt.active_node_id(), Some(active));
        let node = &rt.doc.nodes[0];
        assert!(!enabled(node));
        assert_eq!(node.protocol.extra[IDENTITY], "xray-profile:id:42");
        assert_eq!(
            node.external_key.as_deref(),
            Some(sha256_hex(b"xray-profile:id:42").as_str())
        );
    }

    #[test]
    fn legacy_title_only_migrates_to_matching_title_and_rejects_duplicate_legacy_nodes() {
        let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
        let titled = profile();
        import(&mut rt, &titled).unwrap();
        let node = &mut rt.doc.nodes[0];
        let old_id = node.id.clone();
        make_legacy(node, Some("Old"));
        let mut ambiguous = node.clone();
        ambiguous.id = "duplicate".into();
        rt.doc.nodes.push(ambiguous);
        let mut identified = titled.clone();
        identified["id"] = json!("Old");
        let update = json!([identified, titled]);
        let err = import(&mut rt, &update).unwrap_err();
        assert!(err.contains(AMBIGUOUS), "{err}");
        assert_eq!(rt.doc.nodes.len(), 2);
        rt.doc.nodes.pop();

        assert_eq!(import(&mut rt, &update).unwrap(), (1, 1, 0));
        assert_ne!(rt.doc.nodes[0].id, old_id);
        assert!(enabled(&rt.doc.nodes[0]));
        assert_eq!(rt.doc.nodes[1].id, old_id);
        assert!(!enabled(&rt.doc.nodes[1]));
    }

    #[test]
    fn flag_transfer_requires_a_unique_key_in_the_same_source() {
        let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
        import(&mut rt, &profile()).unwrap();
        let mut current = rt.doc.nodes[0].clone();
        let mut old = current.clone();
        old.protocol.extra.insert(FLAG.into(), "false".into());
        current.source_id = "other".into();
        preserve_flags(
            std::slice::from_ref(&old),
            std::slice::from_mut(&mut current),
        )
        .unwrap();
        assert!(enabled(&current));

        current.source_id.clone_from(&old.source_id);
        assert!(preserve_flags(
            &[old.clone(), old.clone()],
            std::slice::from_mut(&mut current)
        )
        .is_err());
        current.external_key = None;
        old.external_key = None;
        preserve_flags(&[old], std::slice::from_mut(&mut current)).unwrap();
        assert!(enabled(&current));
    }
}
