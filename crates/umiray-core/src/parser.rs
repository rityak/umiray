//! Парсер недоверенных подписок/ссылок/YAML/JSON и сверка узлов при обновлении (T-005, `storage.md`).
//!
//! Гарантии:
//! - жёсткие лимиты размера входа (`MAX_SUBSCRIPTION_BYTES`) и числа узлов (`MAX_NODES_PER_SOURCE`);
//! - источник узлов никогда не может изменить системные настройки, DNS, правила или пути (игнорируются);
//! - сообщения об ошибках не раскрывают сырые секреты (`UUID`, пароли, ключи);
//! - стабильная идентичность узлов через криптографический отпечаток (`compute_node_fingerprint`),
//!   не привязанный к отображаемому имени (`display_name`);
//! - при неоднозначном сопоставлении или пропаже активного узла возвращается явный конфликт без подмены.

use crate::domain::{Node, ProtocolConfig};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;
use url::Url;

pub const MAX_SUBSCRIPTION_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_NODES_PER_SOURCE: usize = 5_000;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ParseError {
    #[error("размер входной подписки превышает лимит ({actual} > {limit} байт)")]
    PayloadTooLarge { actual: usize, limit: usize },
    #[error("входная подписка пуста")]
    EmptyPayload,
    #[error("число узлов превышает лимит ({limit})")]
    TooManyNodes { limit: usize },
    #[error("не удалось распознать ни одного поддерживаемого узла")]
    NoSupportedNodes,
    #[error("некорректная структура YAML/JSON на входе")]
    MalformedStructuredConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DetectedFormat {
    UriList,
    Base64UriList,
    ClashYaml,
    SingBoxJson,
}

/// Узел, разобранный из внешнего недоверенного источника во временную модель.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedNode {
    pub display_name: String,
    pub fingerprint: String,
    pub protocol: ProtocolConfig,
}

/// Предупреждение о пропущенной записи/секции без вывода секретов.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseWarning {
    pub index: usize,
    pub reason: String,
}

/// Результат разбора недоверенного входа во временную модель.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseOutcome {
    pub format: DetectedFormat,
    pub nodes: Vec<ParsedNode>,
    pub ignored_untrusted_sections: Vec<String>,
    pub warnings: Vec<ParseWarning>,
}

/// Стабильный отпечаток узла, не зависящий от `display_name` и не содержащий открытых секретов.
///
/// Учитывает протокол, сервер, порт, транспорт, SNI и хэш отсортированных секретов,
/// чтобы:
/// - переименование узла провайдером сохраняло стабильный ID и локальные правки (`NodeOverride`);
/// - два узла на одном сервере с разными ключами не сливались ошибочно.
pub fn compute_node_fingerprint(cfg: &ProtocolConfig) -> String {
    let mut hasher = Sha256::new();
    hasher.update(cfg.protocol.to_ascii_lowercase().as_bytes());
    hasher.update(b"|");
    hasher.update(cfg.server.to_ascii_lowercase().as_bytes());
    hasher.update(b"|");
    hasher.update(cfg.port.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(
        cfg.transport
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_bytes(),
    );
    hasher.update(b"|");
    hasher.update(
        cfg.sni
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_bytes(),
    );
    hasher.update(b"|");
    for (k, v) in &cfg.secrets {
        hasher.update(k.to_ascii_lowercase().as_bytes());
        hasher.update(b"=");
        let secret_digest = Sha256::digest(v.as_bytes());
        hasher.update(secret_digest);
        hasher.update(b";");
    }
    let out = hasher.finalize();
    let mut hex = String::with_capacity(32);
    for byte in &out[..16] {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// Разбирает недоверенный текст подписки (URI-список, base64, Clash/Mihomo YAML, sing-box JSON).
pub fn parse_untrusted_payload(raw: &str) -> Result<ParseOutcome, ParseError> {
    if raw.len() > MAX_SUBSCRIPTION_BYTES {
        return Err(ParseError::PayloadTooLarge {
            actual: raw.len(),
            limit: MAX_SUBSCRIPTION_BYTES,
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ParseError::EmptyPayload);
    }

    // 1. sing-box JSON (или JSON-массив outbounds)
    if trimmed.starts_with('{') {
        return parse_singbox_json(trimmed);
    }

    // 2. Clash / Mihomo YAML (содержит ключ `proxies:`)
    if looks_like_clash_yaml(trimmed) {
        return parse_clash_yaml(trimmed);
    }

    // 3. Явный список URI (vless://, vmess://, trojan://, ss://, hysteria2://, hy2://, tuic://)
    if looks_like_uri_list(trimmed) {
        return parse_uri_lines(trimmed, DetectedFormat::UriList);
    }

    // 4. Base64-кодированный список URI
    if let Some(decoded) = try_decode_base64_utf8(trimmed) {
        if looks_like_uri_list(&decoded) {
            return parse_uri_lines(&decoded, DetectedFormat::Base64UriList);
        }
        if looks_like_clash_yaml(&decoded) {
            return parse_clash_yaml(&decoded);
        }
    }

    Err(ParseError::NoSupportedNodes)
}

fn looks_like_clash_yaml(text: &str) -> bool {
    text.lines()
        .any(|line| line.trim_start().starts_with("proxies:"))
}

fn looks_like_uri_list(text: &str) -> bool {
    text.lines().any(|line| {
        let l = line.trim();
        l.starts_with("vless://")
            || l.starts_with("vmess://")
            || l.starts_with("trojan://")
            || l.starts_with("ss://")
            || l.starts_with("hysteria2://")
            || l.starts_with("hy2://")
            || l.starts_with("tuic://")
    })
}

fn try_decode_base64_utf8(text: &str) -> Option<String> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.len() < 8 {
        return None;
    }
    let decoded = STANDARD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| URL_SAFE.decode(&compact))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&compact))
        .ok()?;
    String::from_utf8(decoded).ok()
}

fn parse_uri_lines(text: &str, format: DetectedFormat) -> Result<ParseOutcome, ParseError> {
    let mut nodes = Vec::new();
    let mut warnings = Vec::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if nodes.len() >= MAX_NODES_PER_SOURCE {
            return Err(ParseError::TooManyNodes {
                limit: MAX_NODES_PER_SOURCE,
            });
        }
        match parse_single_uri(line) {
            Ok(node) => nodes.push(node),
            Err(reason) => warnings.push(ParseWarning {
                index: idx + 1,
                reason,
            }),
        }
    }

    if nodes.is_empty() {
        return Err(ParseError::NoSupportedNodes);
    }

    Ok(ParseOutcome {
        format,
        nodes,
        ignored_untrusted_sections: Vec::new(),
        warnings,
    })
}

fn parse_single_uri(uri: &str) -> Result<ParsedNode, String> {
    if let Some(rest) = uri.strip_prefix("vmess://") {
        return parse_vmess_uri(rest);
    }
    if let Some(rest) = uri.strip_prefix("ss://") {
        return parse_ss_uri(rest);
    }

    let parsed = Url::parse(uri).map_err(|_| "некорректный синтаксис URI".to_string())?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    let protocol = match scheme.as_str() {
        "vless" => "vless",
        "trojan" => "trojan",
        "hysteria2" | "hy2" => "hysteria2",
        "tuic" => "tuic",
        other => return Err(format!("неподдерживаемая схема «{other}»")),
    };

    let server = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "отсутствует адрес сервера".to_string())?
        .to_string();
    let port = parsed
        .port()
        .ok_or_else(|| "отсутствует порт сервера".to_string())?;

    let mut secrets = BTreeMap::new();
    let username = percent_decode_lossy(parsed.username());
    let password = parsed.password().map(percent_decode_lossy);

    match protocol {
        "vless" => {
            if username.is_empty() {
                return Err("в ссылке vless отсутствует UUID".to_string());
            }
            secrets.insert("uuid".to_string(), username);
        }
        "trojan" | "hysteria2" => {
            if username.is_empty() {
                return Err(format!("в ссылке {protocol} отсутствует пароль"));
            }
            secrets.insert("password".to_string(), username);
        }
        "tuic" => {
            if username.is_empty() {
                return Err("в ссылке tuic отсутствует UUID".to_string());
            }
            secrets.insert("uuid".to_string(), username);
            if let Some(pw) = password {
                secrets.insert("password".to_string(), pw);
            }
        }
        _ => {}
    }

    let query: BTreeMap<String, String> = parsed
        .query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect();

    if let Some(pbk) = query.get("pbk").filter(|s| !s.is_empty()) {
        secrets.insert("public_key".to_string(), pbk.clone());
    }
    if let Some(sid) = query.get("sid").filter(|s| !s.is_empty()) {
        secrets.insert("short_id".to_string(), sid.clone());
    }
    if let Some(obfs_pw) = query.get("obfs-password").filter(|s| !s.is_empty()) {
        secrets.insert("obfs_password".to_string(), obfs_pw.clone());
    }

    let transport = query.get("type").cloned().or_else(|| {
        if protocol == "hysteria2" || protocol == "tuic" {
            Some("quic".to_string())
        } else {
            Some("tcp".to_string())
        }
    });
    let sni = query
        .get("sni")
        .or_else(|| query.get("peer"))
        .filter(|s| !s.is_empty())
        .cloned();
    let utls_fingerprint = query.get("fp").filter(|s| !s.is_empty()).cloned();
    let alpn = query
        .get("alpn")
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let flow = query.get("flow").filter(|s| !s.is_empty()).cloned();
    let mtu = query.get("mtu").and_then(|v| v.parse::<u16>().ok());

    let display_name = parsed
        .fragment()
        .map(percent_decode_lossy)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{protocol}-{server}:{port}"));

    let mut extra = BTreeMap::new();
    if let Some(path) = query.get("path").filter(|s| !s.is_empty()) {
        extra.insert("ws_path".to_string(), path.clone());
    }
    if let Some(host) = query.get("host").filter(|s| !s.is_empty()) {
        extra.insert("ws_host".to_string(), host.clone());
    }
    if let Some(svc) = query.get("servicename").filter(|s| !s.is_empty()) {
        extra.insert("grpc_service_name".to_string(), svc.clone());
    }
    if let Some(cc) = query
        .get("congestion_control")
        .or_else(|| query.get("congestion-controller"))
        .filter(|s| !s.is_empty())
    {
        extra.insert("congestion_control".to_string(), cc.clone());
    }

    let cfg = ProtocolConfig {
        protocol: protocol.to_string(),
        transport,
        server,
        port,
        sni,
        utls_fingerprint,
        alpn,
        flow,
        mux_enabled: false,
        mtu,
        extra,
        secrets,
    };
    let fingerprint = compute_node_fingerprint(&cfg);
    Ok(ParsedNode {
        display_name,
        fingerprint,
        protocol: cfg,
    })
}

fn parse_vmess_uri(encoded: &str) -> Result<ParsedNode, String> {
    let decoded = try_decode_base64_utf8(encoded)
        .ok_or_else(|| "некорректный base64 в ссылке vmess".to_string())?;
    let val: serde_json::Value = serde_json::from_str(&decoded)
        .map_err(|_| "некорректный JSON внутри ссылки vmess".to_string())?;

    let server = val
        .get("add")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "отсутствует поле add в vmess".to_string())?
        .to_string();
    let port = match val.get("port") {
        Some(serde_json::Value::Number(n)) => n.as_u64().and_then(|p| u16::try_from(p).ok()),
        Some(serde_json::Value::String(s)) => s.parse::<u16>().ok(),
        _ => None,
    }
    .ok_or_else(|| "отсутствует или некорректен порт в vmess".to_string())?;

    let uuid = val
        .get("id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "отсутствует поле id в vmess".to_string())?
        .to_string();

    let mut secrets = BTreeMap::new();
    secrets.insert("uuid".to_string(), uuid);

    let display_name = val
        .get("ps")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("vmess-{server}:{port}"));

    let transport = val
        .get("net")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let sni = val
        .get("sni")
        .or_else(|| val.get("host"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let utls_fingerprint = val
        .get("fp")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let alpn = val
        .get("alpn")
        .and_then(|v| v.as_str())
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let mut extra = BTreeMap::new();
    if let Some(path) = val
        .get("path")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        if transport.as_deref() == Some("grpc") {
            extra.insert("grpc_service_name".to_string(), path.to_string());
        } else {
            extra.insert("ws_path".to_string(), path.to_string());
        }
    }
    if let Some(host) = val
        .get("host")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        extra.insert("ws_host".to_string(), host.to_string());
    }

    let cfg = ProtocolConfig {
        protocol: "vmess".to_string(),
        transport,
        server,
        port,
        sni,
        utls_fingerprint,
        alpn,
        flow: None,
        mux_enabled: false,
        mtu: None,
        extra,
        secrets,
    };
    let fingerprint = compute_node_fingerprint(&cfg);
    Ok(ParsedNode {
        display_name,
        fingerprint,
        protocol: cfg,
    })
}

fn parse_ss_uri(rest: &str) -> Result<ParsedNode, String> {
    let (main_part, fragment) = match rest.split_once('#') {
        Some((m, f)) => (m, Some(percent_decode_lossy(f))),
        None => (rest, None),
    };
    let (authority_part, _query) = match main_part.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (main_part, None),
    };

    let (method, password, host_port) = if let Some((userinfo, hp)) = authority_part.split_once('@')
    {
        let decoded_ui = try_decode_base64_utf8(userinfo).unwrap_or_else(|| userinfo.to_string());
        let (m, p) = decoded_ui
            .split_once(':')
            .ok_or_else(|| "некорректные учётные данные ss".to_string())?;
        (m.to_string(), p.to_string(), hp.to_string())
    } else {
        let decoded = try_decode_base64_utf8(authority_part)
            .ok_or_else(|| "некорректный base64 в ссылке ss".to_string())?;
        let (userinfo, hp) = decoded
            .rsplit_once('@')
            .ok_or_else(|| "отсутствует разделитель @ в ссылке ss".to_string())?;
        let (m, p) = userinfo
            .split_once(':')
            .ok_or_else(|| "некорректный формат method:password в ss".to_string())?;
        (m.to_string(), p.to_string(), hp.to_string())
    };

    let (server, port_str) = host_port
        .rsplit_once(':')
        .ok_or_else(|| "отсутствует порт в ссылке ss".to_string())?;
    let port = port_str
        .parse::<u16>()
        .map_err(|_| "некорректный порт в ссылке ss".to_string())?;
    let server = server.trim_matches(['[', ']']).to_string();

    let mut secrets = BTreeMap::new();
    secrets.insert("method".to_string(), method);
    secrets.insert("password".to_string(), password);

    let display_name = fragment
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("ss-{server}:{port}"));

    let cfg = ProtocolConfig {
        protocol: "shadowsocks".to_string(),
        transport: Some("tcp".to_string()),
        server,
        port,
        sni: None,
        utls_fingerprint: None,
        alpn: Vec::new(),
        flow: None,
        mux_enabled: false,
        mtu: None,
        extra: BTreeMap::new(),
        secrets,
    };
    let fingerprint = compute_node_fingerprint(&cfg);
    Ok(ParsedNode {
        display_name,
        fingerprint,
        protocol: cfg,
    })
}

fn parse_clash_yaml(raw: &str) -> Result<ParseOutcome, ParseError> {
    let doc: serde_yaml::Value =
        serde_yaml::from_str(raw).map_err(|_| ParseError::MalformedStructuredConfig)?;
    let map = doc
        .as_mapping()
        .ok_or(ParseError::MalformedStructuredConfig)?;

    let mut ignored = Vec::new();
    for (k, _) in map {
        if let Some(key) = k.as_str() {
            if matches!(
                key,
                "dns"
                    | "rules"
                    | "tun"
                    | "external-controller"
                    | "external-controller-unix"
                    | "listeners"
                    | "secret"
                    | "hosts"
            ) {
                ignored.push(key.to_string());
            }
        }
    }

    let proxies = map
        .get(serde_yaml::Value::String("proxies".to_string()))
        .and_then(|v| v.as_sequence())
        .ok_or(ParseError::NoSupportedNodes)?;

    if proxies.len() > MAX_NODES_PER_SOURCE {
        return Err(ParseError::TooManyNodes {
            limit: MAX_NODES_PER_SOURCE,
        });
    }

    let mut nodes = Vec::new();
    let mut warnings = Vec::new();

    for (idx, item) in proxies.iter().enumerate() {
        match parse_clash_proxy_item(item) {
            Ok(node) => nodes.push(node),
            Err(reason) => warnings.push(ParseWarning {
                index: idx + 1,
                reason,
            }),
        }
    }

    if nodes.is_empty() {
        return Err(ParseError::NoSupportedNodes);
    }

    Ok(ParseOutcome {
        format: DetectedFormat::ClashYaml,
        nodes,
        ignored_untrusted_sections: ignored,
        warnings,
    })
}

fn parse_clash_proxy_item(val: &serde_yaml::Value) -> Result<ParsedNode, String> {
    let map = val
        .as_mapping()
        .ok_or_else(|| "запись узла YAML не является объектом".to_string())?;
    let get_str = |k: &str| -> Option<String> {
        map.get(serde_yaml::Value::String(k.to_string()))
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
    };

    let raw_type = get_str("type")
        .ok_or_else(|| "отсутствует поле type".to_string())?
        .to_ascii_lowercase();
    let protocol = match raw_type.as_str() {
        "vless" => "vless",
        "vmess" => "vmess",
        "trojan" => "trojan",
        "ss" | "shadowsocks" => "shadowsocks",
        "hysteria2" => "hysteria2",
        "tuic" => "tuic",
        "wireguard" => "wireguard",
        other => return Err(format!("неподдерживаемый тип узла «{other}»")),
    };

    let server = get_str("server")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "отсутствует поле server".to_string())?;
    let port = map
        .get(serde_yaml::Value::String("port".to_string()))
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| "отсутствует или некорректно поле port".to_string())?;

    let mut secrets = BTreeMap::new();
    for (yaml_key, secret_name) in [
        ("uuid", "uuid"),
        ("password", "password"),
        ("private-key", "private_key"),
        ("public-key", "public_key"),
        ("cipher", "method"),
        ("token", "token"),
    ] {
        if let Some(v) = get_str(yaml_key).filter(|s| !s.is_empty()) {
            secrets.insert(secret_name.to_string(), v);
        }
    }
    if let Some(reality) = map
        .get(serde_yaml::Value::String("reality-opts".to_string()))
        .and_then(|v| v.as_mapping())
    {
        if let Some(pbk) = reality
            .get(serde_yaml::Value::String("public-key".to_string()))
            .and_then(|v| v.as_str())
        {
            secrets.insert("public_key".to_string(), pbk.to_string());
        }
        if let Some(sid) = reality
            .get(serde_yaml::Value::String("short-id".to_string()))
            .and_then(|v| v.as_str())
        {
            secrets.insert("short_id".to_string(), sid.to_string());
        }
    }

    let display_name = get_str("name")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{protocol}-{server}:{port}"));
    let transport = get_str("network");
    let sni = get_str("servername").or_else(|| get_str("sni"));
    let utls_fingerprint = get_str("client-fingerprint");
    let flow = get_str("flow");
    let alpn = map
        .get(serde_yaml::Value::String("alpn".to_string()))
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();
    let mtu = map
        .get(serde_yaml::Value::String("mtu".to_string()))
        .and_then(|v| v.as_u64())
        .and_then(|m| u16::try_from(m).ok());

    let mut extra = BTreeMap::new();
    if let Some(ip) = get_str("ip").filter(|s| !s.is_empty()) {
        let addr = if ip.contains('/') {
            ip
        } else {
            format!("{ip}/32")
        };
        extra.insert("address".to_string(), addr);
    }
    if let Some(cc) = get_str("congestion-controller").filter(|s| !s.is_empty()) {
        extra.insert("congestion_control".to_string(), cc);
    }
    if let Some(ws_opts) = map
        .get(serde_yaml::Value::String("ws-opts".to_string()))
        .and_then(|v| v.as_mapping())
    {
        if let Some(path) = ws_opts
            .get(serde_yaml::Value::String("path".to_string()))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            extra.insert("ws_path".to_string(), path.to_string());
        }
        if let Some(host) = ws_opts
            .get(serde_yaml::Value::String("headers".to_string()))
            .and_then(|v| v.as_mapping())
            .and_then(|h| {
                h.get(serde_yaml::Value::String("Host".to_string()))
                    .or_else(|| h.get(serde_yaml::Value::String("host".to_string())))
            })
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            extra.insert("ws_host".to_string(), host.to_string());
        }
    }
    if let Some(grpc_opts) = map
        .get(serde_yaml::Value::String("grpc-opts".to_string()))
        .and_then(|v| v.as_mapping())
    {
        if let Some(svc) = grpc_opts
            .get(serde_yaml::Value::String("grpc-service-name".to_string()))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            extra.insert("grpc_service_name".to_string(), svc.to_string());
        }
    }

    let cfg = ProtocolConfig {
        protocol: protocol.to_string(),
        transport,
        server,
        port,
        sni,
        utls_fingerprint,
        alpn,
        flow,
        mux_enabled: false,
        mtu,
        extra,
        secrets,
    };
    let fingerprint = compute_node_fingerprint(&cfg);
    Ok(ParsedNode {
        display_name,
        fingerprint,
        protocol: cfg,
    })
}

fn parse_singbox_json(raw: &str) -> Result<ParseOutcome, ParseError> {
    let doc: serde_json::Value =
        serde_json::from_str(raw).map_err(|_| ParseError::MalformedStructuredConfig)?;
    let obj = doc
        .as_object()
        .ok_or(ParseError::MalformedStructuredConfig)?;

    let mut ignored = Vec::new();
    for key in ["dns", "route", "inbounds", "experimental", "log"] {
        if obj.contains_key(key) {
            ignored.push(key.to_string());
        }
    }

    let outbounds = obj
        .get("outbounds")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let endpoints = obj
        .get("endpoints")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    if outbounds.is_empty() && endpoints.is_empty() {
        return Err(ParseError::NoSupportedNodes);
    }
    if outbounds.len() + endpoints.len() > MAX_NODES_PER_SOURCE {
        return Err(ParseError::TooManyNodes {
            limit: MAX_NODES_PER_SOURCE,
        });
    }

    let mut nodes = Vec::new();
    let mut warnings = Vec::new();

    for (idx, item) in outbounds.iter().enumerate() {
        let kind = item
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if matches!(
            kind.as_str(),
            "direct" | "block" | "dns" | "selector" | "urltest"
        ) {
            continue;
        }
        match parse_singbox_outbound(item) {
            Ok(node) => nodes.push(node),
            Err(reason) => warnings.push(ParseWarning {
                index: idx + 1,
                reason,
            }),
        }
    }

    // sing-box 1.14+: WireGuard и часть туннелей задаются в верхнеуровневом массиве `endpoints`.
    for (idx, item) in endpoints.iter().enumerate() {
        match parse_singbox_endpoint(item) {
            Ok(node) => nodes.push(node),
            Err(reason) => warnings.push(ParseWarning {
                index: outbounds.len() + idx + 1,
                reason,
            }),
        }
    }

    if nodes.is_empty() {
        return Err(ParseError::NoSupportedNodes);
    }

    Ok(ParseOutcome {
        format: DetectedFormat::SingBoxJson,
        nodes,
        ignored_untrusted_sections: ignored,
        warnings,
    })
}

fn parse_singbox_outbound(item: &serde_json::Value) -> Result<ParsedNode, String> {
    let raw_type = item
        .get("type")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "отсутствует поле type".to_string())?
        .to_ascii_lowercase();
    let protocol = match raw_type.as_str() {
        "vless" | "vmess" | "trojan" | "shadowsocks" | "hysteria2" | "tuic" | "wireguard" => {
            raw_type
        }
        other => return Err(format!("неподдерживаемый тип outbound «{other}»")),
    };

    let server = item
        .get("server")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "отсутствует поле server".to_string())?
        .to_string();
    let port = item
        .get("server_port")
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| "отсутствует или некорректно поле server_port".to_string())?;

    let mut secrets = BTreeMap::new();
    for key in ["uuid", "password", "method", "private_key", "peer_public_key"] {
        if let Some(v) = item.get(key).and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            let norm_key = if key == "peer_public_key" {
                "public_key"
            } else {
                key
            };
            secrets.insert(norm_key.to_string(), v.to_string());
        }
    }

    let tls = item.get("tls");
    let sni = tls
        .and_then(|t| t.get("server_name"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let utls_fingerprint = tls
        .and_then(|t| t.get("utls"))
        .and_then(|u| u.get("fingerprint"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let alpn = tls
        .and_then(|t| t.get("alpn"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();
    if let Some(reality) = tls.and_then(|t| t.get("reality")) {
        if let Some(pbk) = reality.get("public_key").and_then(|v| v.as_str()) {
            secrets.insert("public_key".to_string(), pbk.to_string());
        }
        if let Some(sid) = reality.get("short_id").and_then(|v| v.as_str()) {
            secrets.insert("short_id".to_string(), sid.to_string());
        }
    }

    let transport = item
        .get("transport")
        .and_then(|t| t.get("type"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let flow = item
        .get("flow")
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let mtu = item
        .get("mtu")
        .and_then(|v| v.as_u64())
        .and_then(|m| u16::try_from(m).ok());
    let mux_enabled = item
        .get("multiplex")
        .and_then(|m| m.get("enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let display_name = item
        .get("tag")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("{protocol}-{server}:{port}"));

    let mut extra = BTreeMap::new();
    if let Some(tr) = item.get("transport") {
        if let Some(path) = tr.get("path").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            extra.insert("ws_path".to_string(), path.to_string());
        }
        if let Some(host) = tr
            .get("headers")
            .and_then(|h| h.get("Host").or_else(|| h.get("host")))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            extra.insert("ws_host".to_string(), host.to_string());
        }
        if let Some(svc) = tr
            .get("service_name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            extra.insert("grpc_service_name".to_string(), svc.to_string());
        }
    }
    if let Some(cc) = item
        .get("congestion_control")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        extra.insert("congestion_control".to_string(), cc.to_string());
    }
    if let Some(addr) = item
        .get("local_address")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        extra.insert("address".to_string(), addr.to_string());
    }

    let cfg = ProtocolConfig {
        protocol,
        transport,
        server,
        port,
        sni,
        utls_fingerprint,
        alpn,
        flow,
        mux_enabled,
        mtu,
        extra,
        secrets,
    };
    let fingerprint = compute_node_fingerprint(&cfg);
    Ok(ParsedNode {
        display_name,
        fingerprint,
        protocol: cfg,
    })
}

fn parse_singbox_endpoint(item: &serde_json::Value) -> Result<ParsedNode, String> {
    let raw_type = item
        .get("type")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "отсутствует поле type в endpoint".to_string())?
        .to_ascii_lowercase();
    if raw_type != "wireguard" {
        return Err(format!("неподдерживаемый тип endpoint «{raw_type}»"));
    }

    let peer = item
        .get("peers")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .ok_or_else(|| "в wireguard endpoint отсутствует массив peers".to_string())?;
    let server = peer
        .get("address")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "в wireguard endpoint отсутствует peers[0].address".to_string())?
        .to_string();
    let port = peer
        .get("port")
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| "в wireguard endpoint отсутствует или некорректен peers[0].port".to_string())?;

    let mut secrets = BTreeMap::new();
    if let Some(pk) = item
        .get("private_key")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        secrets.insert("private_key".to_string(), pk.to_string());
    }
    if let Some(pbk) = peer
        .get("public_key")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        secrets.insert("public_key".to_string(), pbk.to_string());
    }
    if let Some(psk) = peer
        .get("pre_shared_key")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        secrets.insert("pre_shared_key".to_string(), psk.to_string());
    }

    let mut extra = BTreeMap::new();
    if let Some(addr) = item
        .get("address")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        extra.insert("address".to_string(), addr.to_string());
    }

    let mtu = item
        .get("mtu")
        .and_then(|v| v.as_u64())
        .and_then(|m| u16::try_from(m).ok());
    let display_name = item
        .get("tag")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("wireguard-{server}:{port}"));

    let cfg = ProtocolConfig {
        protocol: "wireguard".to_string(),
        transport: Some("udp".to_string()),
        server,
        port,
        sni: None,
        utls_fingerprint: None,
        alpn: Vec::new(),
        flow: None,
        mux_enabled: false,
        mtu,
        extra,
        secrets,
    };
    let fingerprint = compute_node_fingerprint(&cfg);
    Ok(ParsedNode {
        display_name,
        fingerprint,
        protocol: cfg,
    })
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Причина конфликта при обновлении подписки (без подмены активного узла).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileConflict {
    pub code: String,
    pub message: String,
}

/// План согласованного обновления узлов источника.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcilePlan {
    pub resulting_nodes: Vec<Node>,
    pub added_count: usize,
    pub updated_count: usize,
    pub removed_ids: Vec<String>,
    pub preserved_overrides_count: usize,
    pub active_node_missing: bool,
    pub conflicts: Vec<ReconcileConflict>,
}

impl ReconcilePlan {
    pub fn is_unambiguous(&self) -> bool {
        self.conflicts.is_empty() && !self.active_node_missing
    }
}

/// Сопоставляет разобранные узлы подписки с существующими узлами источника (`storage.md`).
///
/// - Идентичность определяется по `external_key` (криптографическому отпечатку), а не по имени.
/// - Сохраняются `Node.id`, `favorite` и `NodeOverride` при переименовании узла провайдером.
/// - При дублях отпечатка во входной подписке или исчезновении активного узла возвращается конфликт,
///   чтобы вызывающая сторона показала его пользователю без молчаливой подмены активного узла.
pub fn reconcile_source_nodes(
    source_id: &str,
    existing_source_nodes: &[Node],
    parsed: &[ParsedNode],
    active_node_id: Option<&str>,
) -> ReconcilePlan {
    let mut existing_by_fp: BTreeMap<String, Vec<&Node>> = BTreeMap::new();
    for node in existing_source_nodes {
        let fp = node
            .external_key
            .clone()
            .unwrap_or_else(|| compute_node_fingerprint(&node.protocol));
        existing_by_fp.entry(fp).or_default().push(node);
    }

    let mut seen_incoming_fp: BTreeSet<String> = BTreeSet::new();
    let mut matched_existing_ids: BTreeSet<String> = BTreeSet::new();
    let mut resulting_nodes = Vec::with_capacity(parsed.len());
    let mut conflicts = Vec::new();
    let mut added_count = 0usize;
    let mut updated_count = 0usize;
    let mut preserved_overrides_count = 0usize;

    for (idx, incoming) in parsed.iter().enumerate() {
        if !seen_incoming_fp.insert(incoming.fingerprint.clone()) {
            conflicts.push(ReconcileConflict {
                code: "duplicate_fingerprint_in_source".to_string(),
                message: format!(
                    "Дублирующийся узел «{}» (позиция {}): совпадает отпечаток с другим узлом подписки",
                    incoming.display_name,
                    idx + 1
                ),
            });
            continue;
        }

        match existing_by_fp.get(&incoming.fingerprint) {
            Some(candidates) if candidates.len() == 1 => {
                let prev = candidates[0];
                matched_existing_ids.insert(prev.id.clone());
                if prev.override_cfg.as_ref().is_some_and(|o| !o.is_empty()) {
                    preserved_overrides_count += 1;
                }
                updated_count += 1;
                resulting_nodes.push(Node {
                    id: prev.id.clone(),
                    source_id: source_id.to_string(),
                    external_key: Some(incoming.fingerprint.clone()),
                    display_name: incoming.display_name.clone(),
                    favorite: prev.favorite,
                    protocol: incoming.protocol.clone(),
                    override_cfg: prev.override_cfg.clone(),
                    dialer_node_id: prev.dialer_node_id.clone(),
                });
            }
            Some(candidates) if candidates.len() > 1 => {
                conflicts.push(ReconcileConflict {
                    code: "ambiguous_existing_match".to_string(),
                    message: format!(
                        "Неоднозначное сопоставление узла «{}»: найдено {} существующих записей с тем же отпечатком",
                        incoming.display_name,
                        candidates.len()
                    ),
                });
            }
            _ => {
                added_count += 1;
                let stable_id = format!("node-{}-{}", source_id, &incoming.fingerprint[..12]);
                resulting_nodes.push(Node {
                    id: stable_id,
                    source_id: source_id.to_string(),
                    external_key: Some(incoming.fingerprint.clone()),
                    display_name: incoming.display_name.clone(),
                    favorite: false,
                    protocol: incoming.protocol.clone(),
                    override_cfg: None,
                    dialer_node_id: None,
                });
            }
        }
    }

    let mut removed_ids = Vec::new();
    for prev in existing_source_nodes {
        if !matched_existing_ids.contains(&prev.id) {
            removed_ids.push(prev.id.clone());
        }
    }

    let active_node_missing = active_node_id
        .is_some_and(|active| removed_ids.iter().any(|removed| removed == active));
    if active_node_missing {
        conflicts.push(ReconcileConflict {
            code: "active_node_removed".to_string(),
            message: "Активный узел отсутствует в обновлённой подписке; автоматическая подмена запрещена"
                .to_string(),
        });
    }

    ReconcilePlan {
        resulting_nodes,
        added_count,
        updated_count,
        removed_ids,
        preserved_overrides_count,
        active_node_missing,
        conflicts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::NodeOverride;

    #[test]
    fn parses_base64_uri_subscription_with_vless_trojan_and_ss() {
        let plain = "\
vless://11111111-2222-3333-4444-555555555555@edge1.invalid:443?type=tcp&security=reality&sni=cdn.invalid&fp=chrome&pbk=PUBKEY123&sid=abcd&flow=xtls-rprx-vision#FI%20Reality\n\
trojan://superpass@edge2.invalid:8443?sni=edge2.invalid#DE-Trojan\n\
ss://YWVzLTI1Ni1nY206c3NwYXNz@edge3.invalid:9000#NL-SS\n";
        let b64 = STANDARD.encode(plain);

        let parsed = parse_untrusted_payload(&b64).expect("parse base64 list");
        assert_eq!(parsed.format, DetectedFormat::Base64UriList);
        assert_eq!(parsed.nodes.len(), 3);
        assert_eq!(parsed.nodes[0].display_name, "FI Reality");
        assert_eq!(parsed.nodes[0].protocol.protocol, "vless");
        assert_eq!(
            parsed.nodes[0].protocol.secrets.get("uuid").map(String::as_str),
            Some("11111111-2222-3333-4444-555555555555")
        );
        assert_eq!(parsed.nodes[1].protocol.protocol, "trojan");
        assert_eq!(parsed.nodes[2].protocol.protocol, "shadowsocks");
    }

    #[test]
    fn clash_yaml_and_singbox_json_ignore_untrusted_system_sections() {
        let yaml = r#"
external-controller: 0.0.0.0:9090
dns:
  enable: true
rules:
  - MATCH,DIRECT
proxies:
  - name: "Tokyo Hysteria"
    type: hysteria2
    server: jp.invalid
    port: 443
    password: secret-hy2-password
    sni: jp.invalid
"#;
        let out = parse_untrusted_payload(yaml).expect("parse clash yaml");
        assert_eq!(out.format, DetectedFormat::ClashYaml);
        assert_eq!(out.nodes.len(), 1);
        assert!(out
            .ignored_untrusted_sections
            .contains(&"external-controller".to_string()));
        assert!(out.ignored_untrusted_sections.contains(&"dns".to_string()));
        assert!(out
            .ignored_untrusted_sections
            .contains(&"rules".to_string()));

        let sb = r#"{
            "dns": {"servers": []},
            "route": {"rules": []},
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "vless", "tag": "SG-1", "server": "sg.invalid", "server_port": 443, "uuid": "aaaa-bbbb"}
            ]
        }"#;
        let sb_out = parse_untrusted_payload(sb).expect("parse singbox json");
        assert_eq!(sb_out.format, DetectedFormat::SingBoxJson);
        assert_eq!(sb_out.nodes.len(), 1);
        assert_eq!(sb_out.nodes[0].display_name, "SG-1");
        assert!(sb_out
            .ignored_untrusted_sections
            .contains(&"route".to_string()));
    }

    #[test]
    fn reconcile_preserves_id_and_overrides_on_rename_and_flags_missing_active() {
        let initial = parse_untrusted_payload(
            "vless://11111111-2222-3333-4444-555555555555@edge1.invalid:443?sni=cdn.invalid#OldName",
        )
        .expect("parse");
        let existing = vec![Node {
            id: "node-stable-1".to_string(),
            source_id: "src-1".to_string(),
            external_key: Some(initial.nodes[0].fingerprint.clone()),
            display_name: "OldName".to_string(),
            favorite: true,
            protocol: initial.nodes[0].protocol.clone(),
            override_cfg: Some(NodeOverride {
                mtu: Some(1380),
                ..NodeOverride::default()
            }),
            dialer_node_id: None,
        }];

        // 1. Провайдер переименовал узел — ID, favorite и override должны сохраниться
        let renamed = parse_untrusted_payload(
            "vless://11111111-2222-3333-4444-555555555555@edge1.invalid:443?sni=cdn.invalid#NewFancyName",
        )
        .expect("parse renamed");
        let plan = reconcile_source_nodes("src-1", &existing, &renamed.nodes, Some("node-stable-1"));
        assert!(plan.is_unambiguous());
        assert_eq!(plan.resulting_nodes.len(), 1);
        assert_eq!(plan.resulting_nodes[0].id, "node-stable-1");
        assert_eq!(plan.resulting_nodes[0].display_name, "NewFancyName");
        assert!(plan.resulting_nodes[0].favorite);
        assert_eq!(
            plan.resulting_nodes[0]
                .override_cfg
                .as_ref()
                .and_then(|o| o.mtu),
            Some(1380)
        );
        assert_eq!(plan.preserved_overrides_count, 1);

        // 2. Активный узел исчез из подписки — должен вернуться конфликт без молчаливой подмены
        let replaced = parse_untrusted_payload(
            "vless://99999999-2222-3333-4444-555555555555@edge2.invalid:443#OtherNode",
        )
        .expect("parse replaced");
        let conflict_plan =
            reconcile_source_nodes("src-1", &existing, &replaced.nodes, Some("node-stable-1"));
        assert!(!conflict_plan.is_unambiguous());
        assert!(conflict_plan.active_node_missing);
        assert!(conflict_plan
            .conflicts
            .iter()
            .any(|c| c.code == "active_node_removed"));
    }

    #[test]
    fn rejects_oversized_payload() {
        let huge = "a".repeat(MAX_SUBSCRIPTION_BYTES + 1);
        assert!(matches!(
            parse_untrusted_payload(&huge),
            Err(ParseError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn parser_preserves_transport_extra_and_singbox_114_wireguard_endpoints() {
        let clash_yaml = r#"
proxies:
  - name: "WS-VMess"
    type: vmess
    server: 198.51.100.30
    port: 443
    uuid: 22222222-3333-4444-5555-666666666666
    network: ws
    servername: ws.example.com
    ws-opts:
      path: /tunnel
      headers:
        Host: ws.example.com
  - name: "WG-Clash"
    type: wireguard
    server: 198.51.100.31
    port: 51820
    ip: 10.66.0.2
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
    mtu: 1400
"#;
        let out = parse_untrusted_payload(clash_yaml).expect("parse clash yaml");
        assert_eq!(out.nodes.len(), 2);
        assert_eq!(
            out.nodes[0].protocol.extra.get("ws_path").map(String::as_str),
            Some("/tunnel")
        );
        assert_eq!(
            out.nodes[0].protocol.extra.get("ws_host").map(String::as_str),
            Some("ws.example.com")
        );
        assert_eq!(
            out.nodes[1].protocol.extra.get("address").map(String::as_str),
            Some("10.66.0.2/32")
        );

        let sb_114 = r#"{
            "endpoints": [
                {
                    "type": "wireguard",
                    "tag": "WG-SB114",
                    "address": ["10.77.0.2/32"],
                    "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "mtu": 1420,
                    "peers": [
                        {
                            "address": "198.51.100.32",
                            "port": 51820,
                            "public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
                            "allowed_ips": ["0.0.0.0/0"]
                        }
                    ]
                }
            ]
        }"#;
        let sb_out = parse_untrusted_payload(sb_114).expect("parse sing-box 1.14 endpoints");
        assert_eq!(sb_out.format, DetectedFormat::SingBoxJson);
        assert_eq!(sb_out.nodes.len(), 1);
        assert_eq!(sb_out.nodes[0].display_name, "WG-SB114");
        assert_eq!(sb_out.nodes[0].protocol.protocol, "wireguard");
        assert_eq!(
            sb_out.nodes[0].protocol.extra.get("address").map(String::as_str),
            Some("10.77.0.2/32")
        );
        assert_eq!(
            sb_out.nodes[0]
                .protocol
                .secrets
                .get("public_key")
                .map(String::as_str),
            Some("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=")
        );
    }
}
