//! Конфигурация управляемых Android-узлов для закреплённой версии Xray-core.
use crate::runtime::SITE_PROXY_RULE_PREFIX;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::net::{IpAddr, Ipv6Addr};
use std::path::Path;
use std::sync::LazyLock;
use umiray_core::compiler::ruleset::RuleSetCatalog;
use umiray_core::domain::{
    EngineKind, GroupStrategy, Node, ProfileDocument, ProtocolConfig, ResolvedTls, Rule, RuleAction,
    RuleMatcher,
};
use umiray_core::parser::parse_unique_json;
use umiray_core::verify::verify_sha256_hex;

pub(crate) const DIRECT: &str = "umiray.direct";
pub(crate) const BLOCK: &str = "umiray.block";
const NODE_PREFIX: &str = "umiray.SESSION.node.";
const LIVE: &str = "umiray.SESSION.live";
const PROBE: &str = "umiray.SESSION.probe";

fn node_tag(id: &str) -> String {
    format!("{NODE_PREFIX}{id}")
}

fn extra<'a>(cfg: &'a ProtocolConfig, key: &str) -> Option<&'a str> {
    cfg.extra.get(key).map(String::as_str)
}

fn secret<'a>(cfg: &'a ProtocolConfig, key: &str) -> Result<&'a str, String> {
    cfg.secrets
        .get(key)
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("В узле отсутствует {key}. Импортируйте его повторно"))
}

fn copy_string(target: &mut Value, key: &str, value: Option<&str>) {
    if let Some(value) = value {
        target[key] = json!(value);
    }
}

fn object_with_keys(
    object: &Value,
    allowed: &[&str],
    context: &str,
) -> Result<(), String> {
    let fields = object
        .as_object()
        .ok_or_else(|| format!("{context} должен быть объектом JSON"))?;
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(format!("В {context} есть неподдерживаемые параметры"));
    }
    Ok(())
}

fn extension(cfg: &ProtocolConfig, key: &str, allowed: &[&str]) -> Result<Value, String> {
    let Some(raw) = cfg.secrets.get(key) else {
        return Ok(json!({}));
    };
    let value = parse_unique_json(raw).map_err(|_| format!("Некорректный блок {key}"))?;
    let fields = value.as_object().ok_or_else(|| format!("{key} должен быть объектом JSON"))?;
    let mut result = serde_json::Map::new();
    for (name, value) in fields {
        let canonical = allowed.iter().find(|field| field.eq_ignore_ascii_case(name))
            .ok_or_else(|| format!("В {key} есть неподдерживаемые параметры"))?;
        if result.insert((*canonical).to_owned(), value.clone()).is_some() {
            return Err(format!("В {key} есть неоднозначные поля"));
        }
    }
    Ok(Value::Object(result))
}

const TLS_FIELDS: &[&str] = &[
    "serverName", "alpn", "fingerprint", "pinnedPeerCertSha256", "verifyPeerCertByName",
    "echConfigList", "minVersion", "maxVersion", "cipherSuites", "curvePreferences",
    "enableSessionResumption", "allowInsecure", "useSystemCA", "disableSystemRoot",
];
const REALITY_FIELDS: &[&str] = &[
    "serverName", "fingerprint", "password", "publicKey", "shortId", "spiderX", "mldsa65Verify",
];

fn enforce_tls_verification(tls: &Value) -> Result<(), String> {
    if tls.get("allowInsecure").is_some_and(|v| v != false) {
        return Err("Xray требует проверку сертификата TLS".into());
    }
    Ok(())
}

const XHTTP_EXTRA_FIELDS: &[&str] = &[
    "headers", "xPaddingBytes", "xPaddingObfsMode", "xPaddingKey", "xPaddingHeader",
    "xPaddingPlacement", "xPaddingMethod", "uplinkHTTPMethod", "sessionIDPlacement",
    "sessionIDKey", "sessionIDTable", "sessionIDLength", "seqPlacement", "seqKey",
    "uplinkDataPlacement", "uplinkDataKey", "uplinkChunkSize", "noGRPCHeader", "noSSEHeader",
    "scMaxEachPostBytes", "scMinPostsIntervalMs", "scMaxBufferedPosts", "scStreamUpServerSecs",
    "serverMaxHeaderBytes", "xmux", "downloadSettings", "h2Params",
];

pub(crate) fn canonical_host(host: &str) -> Result<String, String> {
    const ERROR: &str = "Некорректный адрес выхода Xray";
    if host
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || "/\\@%".contains(c))
    {
        return Err(ERROR.into());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    match url::Host::parse(host).map_err(|_| ERROR)? {
        url::Host::Ipv4(ip) => Ok(ip.to_string()),
        url::Host::Ipv6(ip) => Ok(ip.to_string()),
        url::Host::Domain(domain) => {
            let name = domain.strip_suffix('.').unwrap_or(&domain);
            if name.split('.').any(str::is_empty)
                || !name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b".-_".contains(&c))
            {
                return Err(ERROR.into());
            }
            Ok(name.to_ascii_lowercase())
        }
    }
}

pub(crate) fn canonicalize_address(
    fields: &mut serde_json::Map<String, Value>,
) -> Result<Option<String>, String> {
    let host = fields
        .get("address")
        .and_then(Value::as_str)
        .ok_or("Не указан адрес выхода Xray")?;
    let canonical = canonical_host(host)?;
    if host == canonical {
        return Ok(None);
    }
    let original = host.to_owned();
    fields.insert("address".into(), json!(canonical));
    Ok(Some(original))
}

pub(crate) fn canonicalize_keys(
    object: &mut serde_json::Map<String, Value>,
    keys: &[&str],
) -> Result<(), String> {
    for name in object.keys().cloned().collect::<Vec<_>>() {
        if let Some(&canonical) = keys.iter().find(|key| key.eq_ignore_ascii_case(&name)) {
            if name != canonical {
                let value = object.remove(&name).unwrap();
                if object.insert(canonical.into(), value).is_some() {
                    return Err("Неоднозначные поля конфигурации Xray".into());
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn canonical_wireguard_endpoint(endpoint: &str) -> Result<String, String> {
    const ERROR: &str = "Некорректный endpoint WireGuard";
    let (host, port) = endpoint.rsplit_once(':').ok_or(ERROR)?;
    let port = port.parse::<u16>().ok().filter(|&p| p > 0).ok_or(ERROR)?;
    if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
        return Err(ERROR.into());
    }
    let host = canonical_host(host)?;
    Ok(if host.parse::<Ipv6Addr>().is_ok() {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    })
}

const SOCKET_FIELDS: &[&str] = &[
    "domainStrategy",
    "dialerProxy",
    "tcpFastOpen",
    "tcpKeepAliveIdle",
    "tcpKeepAliveInterval",
    "tcpNoDelay",
];

fn normalize_sockopt(stream: &mut Value) -> Result<(), String> {
    if let Some(sockopt) = stream.get_mut("sockopt") {
        canonicalize_keys(
            sockopt.as_object_mut().ok_or("Некорректный sockopt Xray")?,
            SOCKET_FIELDS,
        )?;
        object_with_keys(sockopt, SOCKET_FIELDS, "Xray sockopt")?;
    }
    Ok(())
}

pub(crate) fn xhttp_download(stream: &Value) -> Option<&Value> {
    if stream["network"] != "xhttp" {
        return None;
    }
    let settings = stream.get("xhttpSettings")?;
    settings
        .get("extra")
        .unwrap_or(settings)
        .get("downloadSettings")
}

fn validate_xhttp_settings(settings: &mut Value, is_download: bool) -> Result<(), String> {
    let mut keys = XHTTP_EXTRA_FIELDS.to_vec();
    keys.extend(["host", "path", "mode", "extra"]);
    canonicalize_keys(
        settings
            .as_object_mut()
            .ok_or("Некорректный xhttpSettings")?,
        &keys,
    )?;
    object_with_keys(settings, &keys, "xhttpSettings")?;
    let mode = settings.get("mode").map_or(Some("auto"), Value::as_str);
    if !matches!(
        mode,
        Some("" | "auto" | "packet-up" | "stream-up" | "stream-one")
    ) {
        return Err("Режим XHTTP несовместим с Xray".into());
    }
    let stream_one = mode == Some("stream-one");
    let params = if settings.get("extra").is_some() {
        if XHTTP_EXTRA_FIELDS
            .iter()
            .any(|key| settings.get(key).is_some())
        {
            return Err("XHTTP extra перекрывает параметры соседних полей".into());
        }
        let params = &mut settings["extra"];
        canonicalize_keys(
            params.as_object_mut().ok_or("Некорректный XHTTP extra")?,
            XHTTP_EXTRA_FIELDS,
        )?;
        object_with_keys(params, XHTTP_EXTRA_FIELDS, "XHTTP extra")?;
        params
    } else {
        settings
    };
    if let Some(download) = params.get_mut("downloadSettings") {
        // Xray создаёт один HTTP-клиент для загрузки, без следующего отдельного подключения.
        if is_download || stream_one {
            return Err("XHTTP downloadSettings несовместим с режимом или глубиной профиля".into());
        }
        normalize_stream(download, None, true)?;
    }
    Ok(())
}

const DOWNLOAD_FIELDS: &[&str] = &[
    "address",
    "port",
    "method",
    "network",
    "security",
    "tlsSettings",
    "realitySettings",
    "xhttpSettings",
    "splithttpSettings",
    "sockopt",
];

pub(crate) fn normalize_stream(
    stream: &mut Value,
    original_address: Option<String>,
    is_download: bool,
) -> Result<(), String> {
    const DOWNLOAD: &str = "XHTTP downloadSettings";
    let fields = stream
        .as_object_mut()
        .ok_or("Некорректный streamSettings Xray")?;
    canonicalize_keys(fields, DOWNLOAD_FIELDS)?;
    canonicalize_keys(
        fields,
        &["wsSettings", "httpupgradeSettings", "grpcSettings"],
    )?;
    if let Some(method) = fields.remove("method") {
        if fields.insert("network".into(), method).is_some() {
            return Err("В транспорте Xray указаны одновременно network и method".into());
        }
    }
    if let Some(network) = fields.get_mut("network") {
        let name = network
            .as_str()
            .ok_or("Некорректный транспорт Xray")?
            .to_ascii_lowercase();
        *network = json!(if name == "splithttp" { "xhttp" } else { &name });
    }
    if let Some(settings) = fields.remove("splithttpSettings") {
        if fields.insert("xhttpSettings".into(), settings).is_some() {
            return Err("Дублирование транспорта XHTTP".into());
        }
    }
    let original_address = if is_download {
        if fields
            .keys()
            .any(|key| !DOWNLOAD_FIELDS.contains(&key.as_str()))
        {
            return Err(format!("В {DOWNLOAD} есть неподдерживаемые параметры"));
        }
        if fields.get("network").and_then(Value::as_str) != Some("xhttp") {
            return Err(format!("Для {DOWNLOAD} требуется транспорт XHTTP"));
        }
        if !fields
            .get("port")
            .and_then(Value::as_u64)
            .is_some_and(|p| (1..=65535).contains(&p))
        {
            return Err(format!("Для {DOWNLOAD} требуется порт от 1 до 65535"));
        }
        canonicalize_address(fields).map_err(|e| format!("{DOWNLOAD}.address: {e}"))?
    } else {
        original_address
    };

    let security = stream
        .get("security")
        .map_or(Some(""), Value::as_str)
        .ok_or("Некорректная защита streamSettings Xray")?
        .to_ascii_lowercase();
    if is_download {
        if !matches!(security.as_str(), "" | "none" | "tls" | "reality")
            || (stream.get("tlsSettings").is_some() && security != "tls")
            || (stream.get("realitySettings").is_some() != (security == "reality"))
        {
            return Err(format!("Несовместимая защита {DOWNLOAD}"));
        }
        if let Some(tls) = stream.get_mut("tlsSettings") {
            canonicalize_keys(tls.as_object_mut().ok_or(DOWNLOAD)?, TLS_FIELDS)?;
            object_with_keys(tls, TLS_FIELDS, "XHTTP downloadSettings.tlsSettings")?;
            enforce_tls_verification(tls)?;
        }
        if let Some(reality) = stream.get_mut("realitySettings") {
            canonicalize_keys(reality.as_object_mut().ok_or(DOWNLOAD)?, REALITY_FIELDS)?;
            object_with_keys(
                reality,
                REALITY_FIELDS,
                "XHTTP downloadSettings.realitySettings",
            )?;
        }
    }
    if let Some(xhttp) = stream.get_mut("xhttpSettings") {
        validate_xhttp_settings(xhttp, is_download)?;
    }
    normalize_sockopt(stream)?;
    if let Some(original) = original_address {
        preserve_stream_names(stream, &security, &original)?;
    }
    Ok(())
}

fn preserve_stream_names(stream: &mut Value, security: &str, original: &str) -> Result<(), String> {
    let field = match security {
        "tls" => Some("tlsSettings"),
        "reality" => Some("realitySettings"),
        _ => None,
    };
    let mut http_name = original.to_owned();
    if let Some(field) = field {
        if stream.get(field).is_none() {
            stream[field] = json!({});
        }
        let settings = stream[field]
            .as_object_mut()
            .ok_or("Некорректные настройки TLS/REALITY")?;
        canonicalize_keys(settings, &["serverName"])?;
        if let Some(name) = settings
            .get("serverName")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            http_name = name.to_owned();
        } else {
            settings.insert("serverName".into(), json!(original));
        }
    }
    let (field, name) = match stream["network"].as_str() {
        Some("xhttp") => ("xhttpSettings", "host"),
        Some("ws" | "websocket") => ("wsSettings", "host"),
        Some("httpupgrade") => ("httpupgradeSettings", "host"),
        Some("grpc") if security != "reality" => ("grpcSettings", "authority"),
        _ => return Ok(()),
    };
    if stream.get(field).is_none() {
        stream[field] = json!({});
    }
    let settings = stream[field]
        .as_object_mut()
        .ok_or("Некорректные параметры транспорта Xray")?;
    canonicalize_keys(settings, &[name, "headers"])?;
    let header_host = field == "wsSettings"
        && settings
            .get("headers")
            .and_then(Value::as_object)
            .is_some_and(|headers| headers.keys().any(|key| key.eq_ignore_ascii_case("host")));
    if !header_host
        && settings
            .get(name)
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
    {
        settings.insert(name.into(), json!(http_name));
    }
    Ok(())
}

pub(crate) fn validate_vision(
    protocol: &str,
    settings: &Value,
    stream: &Value,
) -> Result<(), String> {
    if protocol == "vless"
        && stream["network"] == "xhttp"
        && settings["encryption"] == "none"
        && settings["flow"]
            .as_str()
            .is_some_and(|flow| !flow.is_empty())
    {
        return Err("VLESS XHTTP несовместим с Vision flow. Проверьте параметры профиля".into());
    }
    Ok(())
}

fn stream_security(cfg: &ProtocolConfig, network: &str) -> Result<Value, String> {
    if extra(cfg, "allow_insecure").is_some_and(|value| !matches!(value, "" | "0" | "false")) {
        return Err("Xray требует проверку сертификата TLS".into());
    }
    let security = cfg.resolve_tls_security().map_err(|_| {
        "Не удалось определить TLS/REALITY. Проверьте защиту или импортируйте узел повторно".to_owned()
    })?;
    let mut stream = json!({"network": network});
    match security {
        ResolvedTls::None => stream["security"] = json!("none"),
        ResolvedTls::Tls => {
            let mut tls = extension(cfg, "xray_tls", TLS_FIELDS)?;
            enforce_tls_verification(&tls)?;
            copy_string(&mut tls, "serverName", cfg.sni.as_deref());
            copy_string(&mut tls, "fingerprint", cfg.utls_fingerprint.as_deref());
            if !cfg.alpn.is_empty() {
                tls["alpn"] = json!(cfg.alpn);
            }
            for (source, target) in [
                ("pinned_peer_cert_sha256", "pinnedPeerCertSha256"),
                ("verify_peer_cert_by_name", "verifyPeerCertByName"),
                ("ech_config_list", "echConfigList"),
            ] {
                copy_string(&mut tls, target, extra(cfg, source));
            }
            stream["security"] = json!("tls");
            stream["tlsSettings"] = tls;
        }
        ResolvedTls::Reality => {
            if !matches!(network, "raw" | "xhttp" | "grpc") {
                return Err("Xray поддерживает REALITY только в RAW, XHTTP и gRPC".into());
            }
            let public_key = secret(cfg, "public_key")?;
            if !URL_SAFE_NO_PAD.decode(public_key).is_ok_and(|bytes| bytes.len() == 32) {
                return Err("Неверный формат ключа REALITY. Импортируйте узел повторно".into());
            }
            let mut reality = extension(cfg, "xray_reality", REALITY_FIELDS)?;
            reality["password"] = json!(public_key);
            copy_string(&mut reality, "serverName", cfg.sni.as_deref());
            copy_string(&mut reality, "fingerprint", cfg.utls_fingerprint.as_deref());
            copy_string(&mut reality, "shortId", cfg.secrets.get("short_id").map(String::as_str));
            copy_string(&mut reality, "spiderX", extra(cfg, "spider_x"));
            copy_string(&mut reality, "mldsa65Verify", extra(cfg, "mldsa65_verify"));
            stream["security"] = json!("reality");
            stream["realitySettings"] = reality;
        }
    }
    Ok(stream)
}

fn stream_settings(cfg: &ProtocolConfig) -> Result<Value, String> {
    let transport = cfg.transport.as_deref().unwrap_or("tcp").to_ascii_lowercase();
    let network = match (cfg.protocol.as_str(), transport.as_str()) {
        ("hysteria2", "quic" | "udp" | "hysteria") => "hysteria",
        ("hysteria2", _) => return Err("Hysteria 2 требует транспорт Hysteria".into()),
        (_, "tcp" | "raw") => "raw",
        (_, "xhttp" | "splithttp") => "xhttp",
        (_, "ws" | "websocket") => "ws",
        (_, "grpc") => "grpc",
        (_, "httpupgrade") => "httpupgrade",
        (_, "http" | "h2" | "h3" | "http2") => {
            return Err("Старый транспорт HTTP/2 удалён из Xray. Выберите другой профиль".into());
        }
        _ => return Err("Транспорт не поддерживается Android-версией Xray".into()),
    };
    let mut stream = stream_security(cfg, network)?;
    let path = extra(cfg, "ws_path");
    let host = extra(cfg, "ws_host");
    match network {
        "xhttp" => {
            let mode = extra(cfg, "xhttp_mode").ok_or(
                "У сохранённого узла неполные параметры XHTTP. Импортируйте его повторно",
            )?;
            let mut allowed = XHTTP_EXTRA_FIELDS.to_vec();
            allowed.push("extra");
            let mut settings = extension(cfg, "xray_transport", &allowed)?;
            settings["mode"] = json!(mode);
            copy_string(&mut settings, "path", extra(cfg, "xhttp_path"));
            copy_string(&mut settings, "host", extra(cfg, "xhttp_host"));
            stream["xhttpSettings"] = settings;
        }
        "ws" | "httpupgrade" => {
            let valid = if network == "ws" {
                &["headers", "heartbeatPeriod"][..]
            } else {
                &["headers"][..]
            };
            let mut settings = extension(cfg, "xray_transport", valid)?;
            copy_string(&mut settings, "path", path);
            copy_string(&mut settings, "host", host);
            stream[if network == "ws" { "wsSettings" } else { "httpupgradeSettings" }] = settings;
        }
        "grpc" => {
            let mut settings = extension(cfg, "xray_transport", &[
                "authority", "multiMode", "idle_timeout", "health_check_timeout",
                "permit_without_stream", "initial_windows_size", "user_agent",
            ])?;
            copy_string(&mut settings, "serviceName", extra(cfg, "grpc_service_name"));
            copy_string(&mut settings, "authority", extra(cfg, "grpc_authority"));
            if let Some(mode) = extra(cfg, "grpc_mode") {
                settings["multiMode"] = json!(match mode {
                    "multi" | "gun" => mode == "multi",
                    _ => return Err("Неизвестный режим gRPC".into()),
                });
            }
            stream["grpcSettings"] = settings;
        }
        "hysteria" => {
            if ["obfs", "obfs_password", "server_ports", "port_hop", "hop_interval", "realm", "up_mbps", "down_mbps"]
                .iter()
                .any(|&key| extra(cfg, key).is_some_and(|v| !v.is_empty()) || cfg.secrets.contains_key(key))
            {
                return Err("Этот вариант Hysteria 2 требует неподдерживаемых параметров".into());
            }
            let mut settings = extension(cfg, "xray_transport", &["udpIdleTimeout"])?;
            settings["version"] = json!(2);
            settings["auth"] = json!(secret(cfg, "password")?);
            stream["hysteriaSettings"] = settings;
        }
        "raw" => {
            if extra(cfg, "header_type").is_some_and(|value| !matches!(value, "" | "none")) {
                return Err("Этот RAW-профиль требует неподдерживаемого заголовка".into());
            }
            let settings = extension(cfg, "xray_transport", &["header"])?;
            if settings.get("header").is_some() {
                stream["rawSettings"] = settings;
            }
        }
        _ => unreachable!(),
    }
    Ok(stream)
}

fn wireguard(cfg: &ProtocolConfig) -> Result<Value, String> {
    let endpoint = if cfg.server.parse::<Ipv6Addr>().is_ok() {
        format!("[{}]:{}", cfg.server, cfg.port)
    } else {
        format!("{}:{}", cfg.server, cfg.port)
    };
    let mut peer = json!({
        "endpoint": endpoint,
        "publicKey": secret(cfg, "public_key")?,
    });
    copy_string(&mut peer, "preSharedKey", cfg.secrets.get("pre_shared_key").map(String::as_str));
    if let Some(keepalive) = extra(cfg, "keepalive") {
        peer["keepAlive"] = json!(keepalive.parse::<u16>().map_err(|_| "Некорректный keepAlive WireGuard")?);
    }
    if let Some(ips) = extra(cfg, "allowed_ips") {
        peer["allowedIPs"] = json!(ips.split(',').map(str::trim).collect::<Vec<_>>());
    }
    let mut settings = json!({
        "secretKey": secret(cfg, "private_key")?,
        "noKernelTun": true,
        "peers": [peer],
    });
    let addresses: Vec<_> = ["address", "ipv6"].iter()
        .filter_map(|&key| extra(cfg, key))
        .flat_map(|s| s.split(',').map(str::trim))
        .collect();
    if !addresses.is_empty() {
        settings["address"] = json!(addresses);
    }
    if let Some(mtu) = cfg.mtu {
        settings["mtu"] = json!(mtu);
    }
    if let Some(dns) = extra(cfg, "dns") {
        let dns = dns.split(',').map(|ip| ip.trim().parse::<IpAddr>())
            .collect::<Result<Vec<_>, _>>().map_err(|_| "Некорректный remoteDNS WireGuard")?;
        settings["remoteDNS"] = json!(dns);
    }
    if let Some(bytes) = extra(cfg, "reserved") {
        let bytes = bytes.split(',').map(|b| b.trim().parse::<u8>())
            .collect::<Result<Vec<_>, _>>().map_err(|_| "Некорректный reserved WireGuard")?;
        if bytes.len() != 3 {
            return Err("В reserved WireGuard ожидаются три байта".into());
        }
        settings["reserved"] = json!(bytes);
    }
    Ok(settings)
}

fn managed_node(node: &Node) -> Result<Value, String> {
    let mut cfg = node.effective_protocol();
    cfg.protocol.make_ascii_lowercase();
    let protocol = cfg.protocol.as_str();
    if !matches!(
        protocol,
        "vless" | "vmess" | "trojan" | "shadowsocks" | "hysteria2" | "wireguard"
    ) {
        return Err(match protocol {
            "tuic" => "TUIC не поддерживается Xray. Выберите другой профиль",
            "xray-profile" => "Полный профиль Xray подключается целиком",
            _ => "Протокол не поддерживается Android-версией Xray",
        }
        .into());
    }
    if cfg.port == 0 {
        return Err("Некорректный адрес или порт узла".into());
    }
    let canonical = canonical_host(&cfg.server)?;
    let original_address = (cfg.server != canonical).then(|| cfg.server.clone());
    cfg.server = canonical;
    let valid = match protocol {
        "vless" => &["level", "email", "multiplex", "testpre", "testseed"][..],
        "vmess" => &["level", "email", "multiplex", "experiments"][..],
        "trojan" | "shadowsocks" => &["level", "email"][..],
        _ => &[][..],
    };
    let mut settings = extension(&cfg, "xray_settings", valid)?;
    settings["address"] = json!(cfg.server);
    settings["port"] = json!(cfg.port);
    match protocol {
        "vless" => {
            settings["id"] = json!(secret(&cfg, "uuid")?);
            settings["encryption"] = json!(cfg
                .secrets
                .get("vless_encryption")
                .map(String::as_str)
                .or_else(|| extra(&cfg, "encryption"))
                .unwrap_or("none"));
            if let Some(flow) = cfg.flow.as_deref() {
                if !matches!(flow, "" | "xtls-rprx-vision" | "xtls-rprx-vision-udp443") {
                    return Err("Режим flow не поддерживается Xray".into());
                }
                settings["flow"] = json!(flow);
            }
        }
        "vmess" => {
            if extra(&cfg, "alter_id").is_some_and(|id| id != "0") {
                return Err("Устаревший VMess alterId не поддерживается Xray".into());
            }
            let cipher = cfg
                .secrets
                .get("vmess_security")
                .map(String::as_str)
                .or_else(|| extra(&cfg, "vmess_security"))
                .or_else(|| extra(&cfg, "method"))
                .unwrap_or("auto")
                .to_ascii_lowercase();
            if !matches!(
                cipher.as_str(),
                "auto" | "aes-128-gcm" | "chacha20-poly1305"
            ) {
                return Err("Этот шифр VMess не поддерживается Xray".into());
            }
            settings["id"] = json!(secret(&cfg, "uuid")?);
            settings["security"] = json!(cipher);
        }
        "trojan" => settings["password"] = json!(secret(&cfg, "password")?),
        "shadowsocks" => {
            if cfg.secrets.contains_key("ss_plugin")
                || extra(&cfg, "has_plugin").is_some_and(|v| !matches!(v, "" | "0" | "false"))
                || extra(&cfg, "plugin").is_some_and(|plugin| !plugin.is_empty())
            {
                return Err("Этот плагин Shadowsocks не поддерживается Xray".into());
            }
            let method = secret(&cfg, "method")?;
            if !matches!(
                method.to_ascii_lowercase().as_str(),
                "aes-128-gcm"
                    | "aead_aes_128_gcm"
                    | "aes-256-gcm"
                    | "aead_aes_256_gcm"
                    | "chacha20-poly1305"
                    | "aead_chacha20_poly1305"
                    | "chacha20-ietf-poly1305"
                    | "xchacha20-poly1305"
                    | "aead_xchacha20_poly1305"
                    | "xchacha20-ietf-poly1305"
                    | "2022-blake3-aes-128-gcm"
                    | "2022-blake3-aes-256-gcm"
                    | "2022-blake3-chacha20-poly1305"
            ) {
                return Err("Этот шифр Shadowsocks не поддерживается Xray".into());
            }
            settings["method"] = json!(method);
            settings["password"] = json!(secret(&cfg, "password")?);
        }
        "hysteria2" => settings["version"] = json!(2),
        "wireguard" => settings = wireguard(&cfg)?,
        _ => unreachable!(),
    }
    let mut stream = if protocol == "wireguard" {
        json!({})
    } else {
        let mut stream = stream_settings(&cfg)?;
        normalize_stream(&mut stream, original_address, false)?;
        if xhttp_download(&stream)
            .and_then(|download| download.pointer("/sockopt/dialerProxy"))
            .is_some()
        {
            return Err(
                "Для управляемого узла dialerProxy в XHTTP downloadSettings не поддерживается"
                    .into(),
            );
        }
        stream
    };
    validate_vision(protocol, &settings, &stream)?;
    if let Some(dialer) = &node.dialer_node_id {
        stream["sockopt"] = json!({"dialerProxy": node_tag(dialer)});
    }
    let mut outbound = json!({
        "protocol": if protocol == "hysteria2" { "hysteria" } else { protocol },
        "tag": node_tag(&node.id),
        "settings": settings,
    });
    if stream != json!({}) {
        outbound["streamSettings"] = stream;
    }
    // Xray игнорирует устаревший mux. Нативный settings.multiplex сохранён в settings.
    Ok(outbound)
}

/// Проверки используют тот же генератор, что и подключение. Ошибки не содержат параметры узла.
pub fn incompatibility_reason(node: &Node) -> Option<String> {
    (node.protocol.protocol != "xray-profile")
        .then(|| managed_node(node).err())
        .flatten()
}

pub(crate) fn managed_outbounds(doc: &ProfileDocument) -> BTreeMap<&str, Result<Value, String>> {
    let mut outbounds: BTreeMap<_, _> = doc.nodes.iter()
        .map(|node| (node.id.as_str(), managed_node(node)))
        .collect();
    loop {
        let invalid: Vec<_> = doc.nodes.iter()
            .filter(|node| matches!(outbounds.get(node.id.as_str()), Some(Ok(_))))
            .filter(|node| node.dialer_node_id.as_deref().is_some_and(|id| !matches!(outbounds.get(id), Some(Ok(_)))))
            .map(|node| node.id.as_str())
            .collect();
        if invalid.is_empty() {
            break;
        }
        for id in invalid {
            outbounds.insert(id, Err("Узел в цепочке отсутствует или несовместим с Xray".into()));
        }
    }
    outbounds
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleSet {
    #[serde(default)]
    domain: Vec<String>,
    #[serde(default)]
    ip: Vec<String>,
}

static RULESET_CATALOG: LazyLock<RuleSetCatalog> = LazyLock::new(RuleSetCatalog::default);
const MAX_BINARY_MANIFEST_BYTES: u64 = 256 * 1024;
const MAX_BINARY_RULESET_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Deserialize)]
struct BinaryRuleSetManifest {
    serial: u64,
    files: BTreeMap<String, String>,
    tags: BTreeMap<String, BinaryRuleSetTag>,
}

#[derive(Deserialize)]
struct BinaryRuleSetTag {
    domains: u64,
    ips: u64,
    geosite: Option<String>,
    geoip: Option<String>,
}

fn valid_binary_tag(tag: &str) -> bool {
    let mut bytes = tag.bytes();
    let alphanumeric = |ch: u8| ch.is_ascii_lowercase() || ch.is_ascii_digit();
    bytes.next().is_some_and(alphanumeric) && bytes.all(|ch| alphanumeric(ch) || ch == b'-')
}

impl BinaryRuleSetTag {
    fn is_valid(&self) -> bool {
        (self.domains > 0 || self.ips > 0)
            && (self.domains > 0) == self.geosite.is_some()
            && (self.ips > 0) == self.geoip.is_some()
            && self.geosite.iter().chain(&self.geoip).all(|tag| valid_binary_tag(tag))
    }

    fn references(&self) -> RuleSet {
        RuleSet {
            domain: self.geosite.iter().map(|tag| format!("geosite:{tag}")).collect(),
            ip: self.geoip.iter().map(|tag| format!("geoip:{tag}")).collect(),
        }
    }
}

impl BinaryRuleSetManifest {
    fn load(dir: &Path) -> Result<Option<Self>, ()> {
        let manifest_path = dir.join("rulesets.manifest.json");
        let file = match File::open(&manifest_path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(()),
        };
        let metadata = file.metadata().map_err(|_| ())?;
        if !metadata.is_file() || metadata.len() > MAX_BINARY_MANIFEST_BYTES {
            return Err(());
        }
        let mut bytes = Vec::with_capacity((metadata.len() as usize).min(MAX_BINARY_MANIFEST_BYTES as usize));
        file.take(MAX_BINARY_MANIFEST_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| ())?;
        if bytes.len() as u64 > MAX_BINARY_MANIFEST_BYTES {
            return Err(());
        }
        let raw = String::from_utf8(bytes).map_err(|_| ())?;
        let json = parse_unique_json(&raw).map_err(|_| ())?;
        match json["version"].as_u64() {
            Some(3) => return Ok(None),
            Some(4) => {}
            _ => return Err(()),
        }
        let manifest: Self = serde_json::from_value(json).map_err(|_| ())?;
        if manifest.serial == 0
            || manifest.files.len() != 2
            || !manifest.tags.values().all(BinaryRuleSetTag::is_valid)
            || !RULESET_CATALOG.iter().all(|spec| manifest.tags.contains_key(&spec.id))
            || !["geosite.dat", "geoip.dat"].into_iter().all(|name| {
                manifest
                    .files
                    .get(name)
                    .is_some_and(|digest| verify_binary_ruleset(&dir.join(name), digest).is_ok())
            })
        {
            return Err(());
        }
        Ok(Some(manifest))
    }
}

fn verify_binary_ruleset(path: &Path, digest: &str) -> Result<(), ()> {
    if digest.len() != 64 || !digest.bytes().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(());
    }

    let metadata = path.metadata().map_err(|_| ())?;
    if !metadata.is_file() || !(1..=MAX_BINARY_RULESET_BYTES).contains(&metadata.len()) {
        return Err(());
    }

    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    // Ограничиваем чтение, даже если файл вырос после проверки метаданных.
    File::open(path)
        .map_err(|_| ())?
        .take(MAX_BINARY_RULESET_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.is_empty()
        || bytes.len() as u64 > MAX_BINARY_RULESET_BYTES
        || !verify_sha256_hex(&bytes, digest)
    {
        return Err(());
    }
    Ok(())
}

fn valid_ip(value: &str) -> bool {
    if let Some((ip, bits)) = value.split_once('/') {
        ip.parse::<IpAddr>().is_ok_and(|ip| {
            bits.parse::<u8>().is_ok_and(|bits| bits <= if ip.is_ipv4() { 32 } else { 128 })
        })
    } else {
        value.parse::<IpAddr>().is_ok()
    }
}

fn valid_domain(value: &str) -> bool {
    value.split_once(':').is_some_and(|(kind, pattern)| {
        matches!(kind, "domain" | "full" | "keyword" | "regexp" | "dotless") && !pattern.is_empty()
    })
}

pub(crate) fn rulesets_materialized(dir: &Path) -> bool {
    match BinaryRuleSetManifest::load(dir) {
        Ok(Some(_)) => true,
        Ok(None) => RULESET_CATALOG.iter().all(|spec| dir.join(format!("{}.json", spec.id)).is_file()),
        Err(()) => false,
    }
}

fn ruleset_error(id: &str) -> String {
    format!("Недоступен или повреждён локальный набор правил Xray «{id}»")
}

fn load_json_ruleset(dir: &Path, id: &str) -> Result<RuleSet, String> {
    let error = || ruleset_error(id);
    let raw = std::fs::read_to_string(dir.join(format!("{id}.json"))).map_err(|_| error())?;
    let set: RuleSet = serde_json::from_value(parse_unique_json(&raw).map_err(|_| error())?)
        .map_err(|_| error())?;
    if set.domain.is_empty() && set.ip.is_empty()
        || !set.domain.iter().all(|s| valid_domain(s))
        || !set.ip.iter().all(|s| valid_ip(s))
    {
        return Err(error());
    }
    Ok(set)
}

fn field(mut target: Value, name: &str, values: impl serde::Serialize) -> Value {
    target["type"] = json!("field");
    target[name] = json!(values);
    target
}

pub(crate) fn local_rules(
    doc: &ProfileDocument,
    dir: &Path,
    mut resolve_target: impl FnMut(&Rule) -> Result<Value, String>,
) -> Result<Vec<Value>, String> {
    let conn = doc.active_connection().ok_or("Нет активного профиля подключения")?;
    let profile = doc.active_route_profile().ok_or("Нет активного профиля маршрутов")?;
    let adblock = Rule {
        id: "mob-adblock".into(),
        matcher: RuleMatcher::RuleSet { id: "geosite:category-ads-all".into() },
        action: RuleAction::Block,
        only_engines: None,
    };
    let mut rules = Vec::new();
    let mut binary_manifest = None;
    for rule in conn.vpn_settings.adblock_enabled.then_some(&adblock).into_iter()
        .chain(profile.rules.iter().filter(|rule| rule.id != adblock.id))
    {
        if rule.only_engines.as_ref().is_some_and(|engines| !engines.contains(&EngineKind::Xray)) {
            continue;
        }
        let target = resolve_target(rule)?;
        match &rule.matcher {
            RuleMatcher::Domain { value } if !value.is_empty() => {
                rules.push(field(target, "domain", [format!("full:{value}")]));
            }
            RuleMatcher::DomainSuffix { value } if !value.is_empty() => {
                rules.push(field(target, "domain", [format!("domain:{value}")]));
            }
            RuleMatcher::Cidr { value, .. } if valid_ip(value) => {
                rules.push(field(target, "ip", [value]));
            }
            RuleMatcher::Process { name } if name.parse::<u32>().is_ok() => {
                rules.push(field(target, "process", [name]));
            }
            RuleMatcher::Process { .. } => return Err("Не определён UID приложения для правила Xray".into()),
            RuleMatcher::RuleSet { id } => {
                if RULESET_CATALOG.get(id).is_none() {
                    return Err("Неизвестный локальный набор правил Xray".into());
                }
                let manifest = binary_manifest
                    .get_or_insert_with(|| BinaryRuleSetManifest::load(dir))
                    .as_ref()
                    .map_err(|_| ruleset_error(id))?;
                let set = match manifest {
                    Some(manifest) => manifest.tags.get(id)
                        .ok_or_else(|| ruleset_error(id))?
                        .references(),
                    None => load_json_ruleset(dir, id)?,
                };
                if !set.domain.is_empty() {
                    let mut domain_rule = field(target.clone(), "domain", set.domain);
                    if rule.id == adblock.id {
                        domain_rule["ruleTag"] = json!("umiray.adblock");
                    }
                    rules.push(domain_rule);
                }
                if !set.ip.is_empty() {
                    rules.push(field(target, "ip", set.ip));
                }
            }
            _ => return Err("Некорректное условие локального правила Xray".into()),
        }
    }
    Ok(rules)
}

fn group_node<'a>(
    doc: &'a ProfileDocument,
    group_id: &'a str,
    outbounds: &BTreeMap<&str, Result<Value, String>>,
) -> Option<&'a Node> {
    let mut seen = BTreeSet::new();
    let mut pending = vec![group_id];
    while let Some(id) = pending.pop() {
        if !seen.insert(id) {
            continue;
        }
        let group = doc.groups.iter().find(|group| group.id == id)?;
        for node in group.node_ids.iter().filter_map(|id| doc.nodes.iter().find(|n| n.id == *id))
            .chain(doc.nodes.iter().filter(|node| group.source_ids.contains(&node.source_id)))
        {
            if matches!(outbounds.get(node.id.as_str()), Some(Ok(_))) {
                return Some(node);
            }
        }
        pending.extend(group.nested_group_ids.iter().rev().map(String::as_str));
    }
    None
}

pub(crate) struct ManagedConfig<'a> {
    pub temporary_target: bool,
    pub config: Value,
    pub active: &'a Node,
}

pub(crate) fn compile_managed<'a>(
    doc: &'a ProfileDocument,
    dir: &Path,
    default_direct: bool,
    forced_active: Option<&'a Node>,
    bootstrap: impl FnOnce(
        &'a Node, &BTreeMap<&str, Result<Value, String>>,
    ) -> Result<Option<&'a Node>, String>,
) -> Result<ManagedConfig<'a>, String> {
    let conn = doc.active_connection().ok_or("Нет активного профиля подключения")?;
    let profile = doc.active_route_profile().ok_or("Нет активного профиля маршрутов")?;
    let by_id = managed_outbounds(doc);
    let resolve_node = |id: &str| match by_id.get(id) {
        Some(Ok(_)) => Ok(node_tag(id)),
        Some(Err(reason)) => Err(reason.clone()),
        None => Err("Не найден узел локального правила Xray".to_owned()),
    };
    let (active, temporary_target) = if let Some(forced) = forced_active {
        resolve_node(&forced.id)?;
        (forced, true)
    } else {
        let active = match &conn.active_target {
            Some(RuleAction::Node { node_id }) => {
                resolve_node(node_id)?;
                doc.nodes.iter().find(|node| node.id == *node_id)
            }
            Some(RuleAction::Group { group_id }) => Some(group_node(doc, group_id, &by_id)
                .ok_or("В выбранной группе нет совместимых узлов Xray")?),
            _ => doc.nodes.iter().find(|node| matches!(by_id.get(node.id.as_str()), Some(Ok(_)))),
        }.ok_or_else(|| {
            if by_id.len() == 1 {
                if let Some((_, Err(reason))) = by_id.first_key_value() {
                    return reason.clone();
                }
            }
            "Нет совместимых управляемых узлов Xray".to_owned()
        })?;
        let bootstrap_target = bootstrap(active, &by_id)?;
        (bootstrap_target.unwrap_or(active), bootstrap_target.is_some())
    };
    let mut rules = local_rules(doc, dir, |rule| {
        if rule.id.starts_with("mob-cat-smart-") || rule.id.starts_with(SITE_PROXY_RULE_PREFIX) {
            return Ok(json!({"balancerTag": LIVE}));
        }
        Ok(match &rule.action {
            RuleAction::Block => json!({"outboundTag": BLOCK}),
            RuleAction::Direct => json!({"outboundTag": DIRECT}),
            RuleAction::Node { node_id } => json!({"outboundTag": resolve_node(node_id)?}),
            RuleAction::Group { group_id } => {
                if !doc.groups.iter().any(|group| group.id == *group_id && group.strategy == GroupStrategy::Select) {
                    return Err("Стратегия группы локального правила не поддерживается Android".into());
                }
                let node = group_node(doc, group_id, &by_id)
                    .ok_or("В группе локального правила нет совместимых узлов Xray")?;
                json!({"outboundTag": node_tag(&node.id)})
            }
        })
    })?;
    let default = if profile.default_action == RuleAction::Block || conn.active_target == Some(RuleAction::Block) {
        json!({"outboundTag": BLOCK})
    } else if default_direct || conn.active_target == Some(RuleAction::Direct) {
        json!({"outboundTag": DIRECT})
    } else {
        json!({"balancerTag": LIVE})
    };
    let local_rule_count = rules.len();
    rules.push(field(default, "network", "tcp,udp"));
    let mut outbounds = vec![json!({"protocol": "blackhole", "tag": BLOCK}),
                             json!({"protocol": "freedom", "tag": DIRECT})];
    outbounds.extend(by_id.into_values().filter_map(Result::ok));
    let balancers = [LIVE, PROBE].map(|tag| json!({
        "tag": tag, "selector": [NODE_PREFIX], "fallbackTag": node_tag(&active.id),
        "strategy": {"type": "random"},
    }));
    Ok(ManagedConfig { temporary_target, active,
        config: json!({
            "outbounds": outbounds,
            "umiray_local_rule_count": local_rule_count,
            "routing": {"domainStrategy":"AsIs", "rules":rules, "balancers":balancers},
            // В этой версии fallbackTag требует observatory. Замеры инициирует Smart.
            "observatory": {"subjectSelector":[]},
        }),
    })
}

/// В предпросмотр выводятся только видимые названия протоколов и размеры секций.
/// Вложенные XHTTP и полные профили могут хранить секреты в произвольных полях.
pub(crate) fn redacted_preview(config_json: &str) -> Result<String, String> {
    let config: Value = serde_json::from_str(config_json).map_err(|_| "Некорректный предпросмотр Xray")?;
    let protocols: Vec<_> = config["outbounds"].as_array().into_iter().flatten()
        .map(|outbound| match outbound["protocol"].as_str() {
            Some(p @ ("blackhole" | "freedom" | "vless" | "vmess" | "trojan" | "shadowsocks" | "hysteria" | "wireguard")) => p,
            _ => "[REDACTED]",
        })
        .collect();
    let count = |key| config["routing"][key].as_array().map_or(0, Vec::len);
    serde_json::to_string_pretty(&json!({
        "outbound_protocols": protocols,
        "routing": {"rules": count("rules"), "balancers": count("balancers")},
    })).map_err(|_| "Некорректный предпросмотр Xray".into())
}
