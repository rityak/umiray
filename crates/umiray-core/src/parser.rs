//! Парсер недоверенных подписок/ссылок/YAML/JSON и сверка узлов при обновлении (T-005, `storage.md`).
//!
//! Гарантии:
//! - жёсткие лимиты размера входа (`MAX_SUBSCRIPTION_BYTES`) и числа узлов (`MAX_NODES_PER_SOURCE`);
//! - источник узлов никогда не может изменить системные настройки, DNS, правила или пути (игнорируются);
//! - сообщения об ошибках не раскрывают сырые секреты (`UUID`, пароли, ключи);
//! - стабильная идентичность узлов через криптографический отпечаток (`compute_node_fingerprint`),
//!   не привязанный к отображаемому имени (`display_name`);
//! - при неоднозначном сопоставлении или пропаже активного узла возвращается явный конфликт без подмены.

use crate::domain::{Node, ProtocolConfig, PROTOCOL_EXTRA_SECURITY_KEY};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::{
    de::{MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use thiserror::Error;
use url::Url;

mod wireguard;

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
    #[error("провайдер вернул служебное уведомление вместо узлов: {notices}")]
    ProviderNoticeOnly { notices: String },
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
    XrayJson,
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
        let key_lc = k.to_ascii_lowercase();
        if matches!(
            key_lc.as_str(),
            "vless_encryption" | "vmess_security" | "ss_plugin"
        ) {
            continue;
        }
        hasher.update(key_lc.as_bytes());
        hasher.update(b"=");
        let secret_digest = Sha256::digest(v.as_bytes());
        hasher.update(secret_digest);
        hasher.update(b";");
    }
    if let Some(mode) = cfg.extra.get("xhttp_mode") {
        let transport_identity = (
            mode,
            cfg.extra.get("xhttp_host"),
            cfg.extra.get("xhttp_path"),
            cfg.extra.get(PROTOCOL_EXTRA_SECURITY_KEY),
            &cfg.utls_fingerprint,
            &cfg.alpn,
            &cfg.flow,
        );
        hasher.update(b"xhttp:");
        hasher.update(serde_json::to_string(&transport_identity).expect("serializable XHTTP fields"));
    }
    let out = hasher.finalize();
    let mut hex = String::with_capacity(32);
    for byte in &out[..16] {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// Разбирает недоверенный текст подписки (URI, base64, Clash/Mihomo YAML, sing-box и Xray JSON).
pub fn parse_untrusted_payload(raw: &str) -> Result<ParseOutcome, ParseError> {
    parse_payload(raw, false)
}

/// Импорт управляемых узлов на Android. Полные профили Xray обрабатывает вызывающий код.
pub fn parse_android_payload(raw: &str) -> Result<ParseOutcome, ParseError> {
    parse_payload(raw, true)
}

fn parse_payload(raw: &str, android: bool) -> Result<ParseOutcome, ParseError> {
    if raw.len() > MAX_SUBSCRIPTION_BYTES {
        return Err(ParseError::PayloadTooLarge {
            actual: raw.len(),
            limit: MAX_SUBSCRIPTION_BYTES,
        });
    }
    let trimmed = if android {
        raw.trim_start_matches('\u{feff}').trim()
    } else {
        raw.trim()
    };
    if trimmed.is_empty() {
        return Err(ParseError::EmptyPayload);
    }

    if trimmed.starts_with('{') || (android && trimmed.starts_with('[')) {
        return parse_json_config(trimmed, android);
    }

    // 2. Clash / Mihomo YAML (содержит ключ `proxies:`)
    if looks_like_clash_yaml(trimmed) {
        return parse_clash_yaml(trimmed);
    }

    // 3. Явный список URI
    if looks_like_uri_list(trimmed) {
        return parse_uri_lines(trimmed, DetectedFormat::UriList, android);
    }

    // 4. Base64-кодированный список URI, Clash YAML или sing-box JSON
    if let Some(decoded) = try_decode_base64_utf8(trimmed) {
        let dec_trim = decoded.trim_start_matches('\u{feff}').trim();
        if dec_trim.starts_with('{') || (android && dec_trim.starts_with('[')) {
            return parse_json_config(dec_trim, android);
        }
        if looks_like_uri_list(dec_trim) {
            return parse_uri_lines(dec_trim, DetectedFormat::Base64UriList, android);
        }
        if looks_like_clash_yaml(dec_trim) {
            return parse_clash_yaml(dec_trim);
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
            || l.get(..5).is_some_and(|s| s.eq_ignore_ascii_case("wg://"))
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

fn parse_uri_lines(
    text: &str,
    format: DetectedFormat,
    android: bool,
) -> Result<ParseOutcome, ParseError> {
    let mut nodes = Vec::new();
    let mut warnings = Vec::new();
    let mut notices = Vec::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim_start_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Служебные заглушки провайдеров (Remnawave/CapyHub @0.0.0.0:1#App not supported / Лимит)
        if line.contains("@0.0.0.0:") {
            let note = line
                .split_once('#')
                .map(|(_, f)| percent_decode_lossy(f))
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "служебная заглушка провайдера".to_string());
            notices.push(note.clone());
            warnings.push(ParseWarning {
                index: idx + 1,
                reason: format!("служебное сообщение провайдера: {note}"),
            });
            continue;
        }
        if nodes.len() >= MAX_NODES_PER_SOURCE {
            return Err(ParseError::TooManyNodes {
                limit: MAX_NODES_PER_SOURCE,
            });
        }
        match parse_single_uri(line, android) {
            Ok(node) => nodes.push(node),
            Err(reason) => warnings.push(ParseWarning {
                index: idx + 1,
                reason,
            }),
        }
    }

    if nodes.is_empty() {
        if !notices.is_empty() {
            return Err(ParseError::ProviderNoticeOnly {
                notices: notices.join("; "),
            });
        }
        return Err(ParseError::NoSupportedNodes);
    }

    Ok(ParseOutcome {
        format,
        nodes,
        ignored_untrusted_sections: Vec::new(),
        warnings,
    })
}

fn parse_single_uri(uri: &str, android: bool) -> Result<ParsedNode, String> {
    if uri.get(..5).is_some_and(|s| s.eq_ignore_ascii_case("wg://")) {
        return wireguard::parse_xray_link(&uri[5..]);
    }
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

    let mut query: BTreeMap<String, String> = BTreeMap::new();
    let mut security_values: Vec<String> = Vec::new();
    let mut conflicting_tls_param: Option<String> = None;
    let is_xhttp_android = android
        && parsed
            .query_pairs()
            .any(|(key, value)| key.eq_ignore_ascii_case("type") && is_xhttp(&value));
    let mut allow_insecure_flag: Option<bool> = None;
    let mut pinned_cert: Option<String> = None;
    for (raw_k, raw_v) in parsed.query_pairs() {
        let mut k = raw_k.to_ascii_lowercase();
        if k == "peer" {
            k = "sni".to_string();
        }
        let v = raw_v.into_owned();
        if k == "security" {
            security_values.push(v.trim().to_ascii_lowercase());
        } else if !is_xhttp_android && matches!(k.as_str(), "allowinsecure" | "insecure") {
            if !v.trim().is_empty() {
                let enabled = parse_uri_bool_flag(&v)
                    .ok_or_else(|| "некорректный параметр allowInsecure в URI".to_string())?;
                if allow_insecure_flag.is_some_and(|prev| prev != enabled) {
                    return Err("противоречивые параметры allowInsecure в URI".to_string());
                }
                allow_insecure_flag = Some(enabled);
            }
        } else if !is_xhttp_android && matches!(k.as_str(), "pcs" | "pinsha256") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                if pinned_cert.as_deref().is_some_and(|prev| prev != trimmed) {
                    return Err("противоречивые параметры pinSHA256/pcs в URI".to_string());
                }
                pinned_cert = Some(trimmed.to_string());
            }
        } else if matches!(
            k.as_str(),
            "sni" | "alpn" | "fp" | "pbk" | "sid" | "flow" | "type"
        ) {
            if let Some(prev) = query.get(&k) {
                if prev.trim() != v.trim() {
                    conflicting_tls_param = Some(format!("conflicting_{k}"));
                }
            }
        }
        query.insert(k, v);
    }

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
        .filter(|s| !s.is_empty())
        .cloned();
    let utls_fingerprint = query.get("fp").filter(|s| !s.is_empty()).cloned();
    let alpn: Vec<String> = query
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
    let has_pbk = secrets.get("public_key").is_some_and(|s| !s.is_empty());
    let has_tls_hints = sni.is_some()
        || utls_fingerprint.is_some()
        || !alpn.is_empty()
        || flow.is_some();
    let security_conflict = security_values.len() > 1
        && security_values.iter().any(|v| v != &security_values[0]);
    let raw_security = security_values
        .first()
        .filter(|s| !s.is_empty())
        .cloned();
    if security_conflict {
        extra.insert(
            PROTOCOL_EXTRA_SECURITY_KEY.to_string(),
            "ambiguous:conflicting_security_params".to_string(),
        );
    } else if let Some(conflict_key) = conflicting_tls_param {
        extra.insert(
            PROTOCOL_EXTRA_SECURITY_KEY.to_string(),
            format!("ambiguous:{conflict_key}"),
        );
    } else {
        match protocol {
            "trojan" | "hysteria2" | "tuic" => {
                let sec_val = match raw_security.as_deref() {
                    None | Some("tls") => {
                        if has_pbk {
                            "reality".to_string()
                        } else {
                            "tls".to_string()
                        }
                    }
                    Some("reality") => {
                        if has_pbk {
                            "reality".to_string()
                        } else {
                            "ambiguous:reality_without_pbk".to_string()
                        }
                    }
                    Some("none") | Some("plain") => "ambiguous:mandatory_tls_conflict".to_string(),
                    Some(other) => format!("ambiguous:{other}"),
                };
                extra.insert(PROTOCOL_EXTRA_SECURITY_KEY.to_string(), sec_val);
            }
            "vless" => match raw_security.as_deref() {
                Some("tls") => {
                    extra.insert(
                        PROTOCOL_EXTRA_SECURITY_KEY.to_string(),
                        if has_pbk { "reality" } else { "tls" }.to_string(),
                    );
                }
                Some("reality") => {
                    extra.insert(
                        PROTOCOL_EXTRA_SECURITY_KEY.to_string(),
                        if has_pbk {
                            "reality"
                        } else {
                            "ambiguous:reality_without_pbk"
                        }
                        .to_string(),
                    );
                }
                Some("none") | Some("plain") => {
                    let sec_val = if has_pbk || has_tls_hints {
                        "ambiguous:none_with_tls_fields"
                    } else {
                        "none"
                    };
                    extra.insert(PROTOCOL_EXTRA_SECURITY_KEY.to_string(), sec_val.to_string());
                }
                Some(other) => {
                    extra.insert(
                        PROTOCOL_EXTRA_SECURITY_KEY.to_string(),
                        format!("ambiguous:{other}"),
                    );
                }
                None => {
                    if has_pbk {
                        extra.insert(PROTOCOL_EXTRA_SECURITY_KEY.to_string(), "reality".to_string());
                    } else if has_tls_hints {
                        extra.insert(PROTOCOL_EXTRA_SECURITY_KEY.to_string(), "tls".to_string());
                    }
                }
            },
            _ => {}
        }
    }
    if let Some(path) = query.get("path").filter(|s| !s.is_empty()) {
        extra.insert("ws_path".to_string(), path.clone());
    }
    if let Some(host) = query.get("host").filter(|s| !s.is_empty()) {
        extra.insert("ws_host".to_string(), host.clone());
    }
    if let Some(svc) = query.get("servicename").filter(|s| !s.is_empty()) {
        extra.insert("grpc_service_name".to_string(), svc.clone());
    }
    let non_empty_query = |keys: &[&str]| {
        keys.iter()
            .find_map(|k| query.get(*k).map(|s| s.trim()).filter(|s| !s.is_empty()))
    };
    if let Some(cc) = non_empty_query(&["congestion_control", "congestion-controller"]) {
        extra.insert("congestion_control".to_string(), cc.to_string());
    }
    if !is_xhttp_android {
        let resolved_sec = extra.get(PROTOCOL_EXTRA_SECURITY_KEY).cloned();
        if allow_insecure_flag == Some(true) {
            if android && resolved_sec.as_deref() != Some("tls") {
                return Err("параметры TLS требуют security=tls".to_string());
            }
            extra.insert("allow_insecure".to_string(), "true".to_string());
        }
        if let Some(pin) = pinned_cert {
            if android && resolved_sec.as_deref() != Some("tls") {
                return Err("параметры TLS требуют security=tls".to_string());
            }
            extra.insert("pinned_peer_cert_sha256".to_string(), pin);
        }
        for (uri_key, extra_key) in [
            ("ech", "ech_config_list"),
            ("peerverifyname", "verify_peer_cert_by_name"),
        ] {
            if let Some(val) = query.get(uri_key).filter(|s| !s.is_empty()) {
                if android && resolved_sec.as_deref() != Some("tls") {
                    return Err("параметры TLS требуют security=tls".to_string());
                }
                extra.insert(extra_key.to_string(), val.clone());
            }
        }
        for (uri_key, extra_key) in [
            ("spx", "spider_x"),
            ("pqv", "mldsa65_verify"),
        ] {
            if let Some(val) = query.get(uri_key).filter(|s| !s.is_empty()) {
                if android && resolved_sec.as_deref() != Some("reality") {
                    if protocol == "vless"
                        && uri_key == "spx"
                        && val == "/"
                        && resolved_sec.as_deref() == Some("tls")
                    {
                        continue;
                    }
                    return Err("параметры REALITY требуют security=reality".to_string());
                }
                extra.insert(extra_key.to_string(), val.clone());
            }
        }
        if let Some(encryption) = query
            .get("encryption")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            if protocol == "vless" && encryption != "none" {
                secrets.insert("vless_encryption".to_string(), encryption.to_string());
            }
        }
        let transport_lc = transport.as_deref().unwrap_or("").to_ascii_lowercase();
        if transport_lc == "grpc" {
            if let Some(authority) = query.get("authority").filter(|s| !s.is_empty()) {
                extra.insert("grpc_authority".to_string(), authority.clone());
            }
            if let Some(mode) = query.get("mode").filter(|s| !s.is_empty()) {
                extra.insert("grpc_mode".to_string(), mode.clone());
            }
        }
        if matches!(transport_lc.as_str(), "tcp" | "raw") {
            if let Some(header_type) = query.get("headertype").filter(|s| !s.is_empty()) {
                extra.insert("header_type".to_string(), header_type.clone());
            }
        }
        if protocol == "hysteria2" {
            if let Some(obfs) = query
                .get("obfs")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
            {
                extra.insert("obfs".to_string(), obfs.to_string());
            }
            if let Some(mport) = query.get("mport").filter(|s| !s.trim().is_empty()) {
                extra.insert("port_hop".to_string(), mport.trim().to_string());
            }
            if let Some(hop_interval) = non_empty_query(&["hop-interval", "hop_interval"]) {
                extra.insert("hop_interval".to_string(), hop_interval.to_string());
            }
            if let Some(up) = non_empty_query(&["upmbps", "up"]) {
                extra.insert("up_mbps".to_string(), up.to_string());
            }
            if let Some(down) = non_empty_query(&["downmbps", "down"]) {
                extra.insert("down_mbps".to_string(), down.to_string());
            }
            if let Some(realm) = query.get("realm").filter(|s| !s.trim().is_empty()) {
                extra.insert("realm".to_string(), realm.trim().to_string());
            }
        }
    }

    let mut cfg = ProtocolConfig {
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
    if is_xhttp_android {
        preserve_xhttp_uri(&parsed, &mut cfg)?;
    }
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
    let UniqueJsonValue(val) = serde_json::from_str(&decoded)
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
    let raw_tls = match val.get("tls") {
        Some(serde_json::Value::Bool(true)) => Some("tls".to_string()),
        Some(serde_json::Value::Bool(false)) => Some("none".to_string()),
        Some(serde_json::Value::String(s)) => {
            let norm = s.trim().to_ascii_lowercase();
            if norm.is_empty() || norm == "none" || norm == "plain" {
                Some("none".to_string())
            } else {
                Some(norm)
            }
        }
        _ => None,
    };
    let explicit_tls_enabled = raw_tls.as_deref() == Some("tls");
    let non_empty_field = |k: &str| {
        val.get(k)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
    };
    let sni = if explicit_tls_enabled {
        non_empty_field("sni")
            .or_else(|| non_empty_field("host"))
            .map(ToString::to_string)
    } else {
        non_empty_field("sni").map(ToString::to_string)
    };
    let utls_fingerprint = val
        .get("fp")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let alpn: Vec<String> = val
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
    match raw_tls.as_deref() {
        Some("tls") => {
            extra.insert(PROTOCOL_EXTRA_SECURITY_KEY.to_string(), "tls".to_string());
        }
        Some("none") => {
            let has_tls_hints = sni.is_some() || utls_fingerprint.is_some() || !alpn.is_empty();
            extra.insert(
                PROTOCOL_EXTRA_SECURITY_KEY.to_string(),
                if has_tls_hints {
                    "ambiguous:none_with_tls_fields"
                } else {
                    "none"
                }
                .to_string(),
            );
        }
        Some(other) => {
            extra.insert(
                PROTOCOL_EXTRA_SECURITY_KEY.to_string(),
                format!("ambiguous:{other}"),
            );
        }
        None => {
            if sni.is_some() || utls_fingerprint.is_some() || !alpn.is_empty() {
                extra.insert(PROTOCOL_EXTRA_SECURITY_KEY.to_string(), "tls".to_string());
            }
        }
    }
    if let Some(scy) = non_empty_field("scy") {
        let norm = scy.trim().to_ascii_lowercase();
        if norm != "auto" {
            secrets.insert("vmess_security".to_string(), norm);
        }
    }
    match val.get("aid") {
        Some(serde_json::Value::Number(n)) if n.as_u64() != Some(0) => {
            extra.insert("alter_id".to_string(), n.to_string());
        }
        Some(serde_json::Value::String(s)) => {
            let trimmed = s.trim();
            if !trimmed.is_empty() && trimmed != "0" {
                extra.insert("alter_id".to_string(), trimmed.to_string());
            }
        }
        _ => {}
    }
    if let Some(allow) = parse_json_insecure_flag(&val)? {
        if allow {
            extra.insert("allow_insecure".to_string(), "true".to_string());
        }
    }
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
        if transport.as_deref() == Some("grpc") {
            extra.insert("grpc_authority".to_string(), host.to_string());
        } else {
            extra.insert("ws_host".to_string(), host.to_string());
        }
    }
    if transport.as_deref() == Some("grpc") {
        if let Some(mode) = non_empty_field("type").filter(|s| !s.eq_ignore_ascii_case("none")) {
            extra.insert("grpc_mode".to_string(), mode.to_string());
        }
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
    let (authority_part, query) = match main_part.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (main_part, None),
    };

    let (method, password, host_port) = if let Some((userinfo, hp)) = authority_part.split_once('@')
    {
        let decoded_ui = try_decode_base64_utf8(userinfo)
            .or_else(|| try_decode_base64_utf8(&percent_decode_lossy(userinfo)))
            .unwrap_or_else(|| percent_decode_lossy(userinfo));
        let (m, p) = decoded_ui
            .split_once(':')
            .ok_or_else(|| "некорректные учётные данные ss".to_string())?;
        let hp = hp.strip_suffix('/').unwrap_or(hp);
        (m.to_string(), p.to_string(), hp.to_string())
    } else {
        let authority_no_slash = authority_part.strip_suffix('/');
        let decoded = try_decode_base64_utf8(authority_part)
            .or_else(|| authority_no_slash.and_then(try_decode_base64_utf8))
            .ok_or_else(|| "некорректный base64 в ссылке ss".to_string())?;
        let (userinfo, hp) = decoded
            .rsplit_once('@')
            .ok_or_else(|| "отсутствует разделитель @ в ссылке ss".to_string())?;
        let (m, p) = userinfo
            .split_once(':')
            .ok_or_else(|| "некорректный формат method:password в ss".to_string())?;
        let hp = hp.strip_suffix('/').unwrap_or(hp);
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

    let mut extra = BTreeMap::new();
    if let Some(q) = query {
        for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
            if k.eq_ignore_ascii_case("plugin") && !v.trim().is_empty() {
                secrets.insert("ss_plugin".to_string(), v.trim().to_string());
                extra.insert("has_plugin".to_string(), "true".to_string());
            }
        }
    }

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
    let alpn: Vec<String> = map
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
    let has_pbk = secrets.get("public_key").is_some_and(|s| !s.is_empty());
    let has_tls_hints = sni.is_some() || utls_fingerprint.is_some() || !alpn.is_empty() || flow.is_some();
    let yaml_tls = map.get(serde_yaml::Value::String("tls".to_string()));
    let yaml_tls_parsed: Result<Option<bool>, &'static str> = match yaml_tls {
        None => Ok(None),
        Some(serde_yaml::Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err("ambiguous:invalid_yaml_tls_type"),
    };
    match protocol {
        "trojan" | "hysteria2" | "tuic" => {
            let sec_val = match yaml_tls_parsed {
                Err(code) => code,
                Ok(Some(false)) => "ambiguous:mandatory_tls_conflict",
                Ok(Some(true)) | Ok(None) => {
                    if has_pbk {
                        "reality"
                    } else {
                        "tls"
                    }
                }
            };
            extra.insert(PROTOCOL_EXTRA_SECURITY_KEY.to_string(), sec_val.to_string());
        }
        "vless" | "vmess" => match yaml_tls_parsed {
            Err(code) => {
                extra.insert(PROTOCOL_EXTRA_SECURITY_KEY.to_string(), code.to_string());
            }
            Ok(Some(true)) => {
                extra.insert(
                    PROTOCOL_EXTRA_SECURITY_KEY.to_string(),
                    if has_pbk { "reality" } else { "tls" }.to_string(),
                );
            }
            Ok(Some(false)) => {
                let sec_val = if has_pbk || has_tls_hints {
                    "ambiguous:tls_false_conflict"
                } else {
                    "none"
                };
                extra.insert(PROTOCOL_EXTRA_SECURITY_KEY.to_string(), sec_val.to_string());
            }
            Ok(None) => {
                if has_pbk {
                    extra.insert(PROTOCOL_EXTRA_SECURITY_KEY.to_string(), "reality".to_string());
                } else if has_tls_hints {
                    extra.insert(PROTOCOL_EXTRA_SECURITY_KEY.to_string(), "tls".to_string());
                }
            }
        },
        _ => {}
    }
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

// Проверяем уникальность ключей до свёртки JSON в Value, включая вложенные поля TLS.
struct UniqueJsonValue(serde_json::Value);
impl<'de> Deserialize<'de> for UniqueJsonValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = UniqueJsonValue;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("JSON value without duplicate object keys")
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(v.into()))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(v.into()))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(v.into()))
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| UniqueJsonValue(n.into()))
                    .ok_or_else(|| E::custom("invalid number"))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(v.into()))
            }
            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(v.into()))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::Null))
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                self.visit_unit()
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
                let mut v = Vec::new();
                while let Some(x) = a.next_element::<UniqueJsonValue>()? {
                    v.push(x.0)
                }
                Ok(UniqueJsonValue(v.into()))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
                let mut m = serde_json::Map::new();
                while let Some((k, x)) = a.next_entry::<String, UniqueJsonValue>()? {
                    if m.contains_key(&k) {
                        return Err(serde::de::Error::custom("duplicate JSON key"));
                    }
                    m.insert(k, x.0);
                }
                Ok(UniqueJsonValue(m.into()))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Разбор без потери повторных ключей. Вызывающий код ограничивает размер входа.
pub fn parse_unique_json(raw: &str) -> Result<serde_json::Value, ParseError> {
    serde_json::from_str::<UniqueJsonValue>(raw)
        .map(|value| value.0)
        .map_err(|_| ParseError::MalformedStructuredConfig)
}

fn parse_json_config(raw: &str, android: bool) -> Result<ParseOutcome, ParseError> {
    let doc = parse_unique_json(raw)?;
    if android {
        if let Some(items) = doc.as_array() {
            if items.iter().any(|item| item.get("outbounds").is_some()) {
                return Err(ParseError::MalformedStructuredConfig);
            }
            return parse_json_nodes(items, &[], Vec::new(), true);
        }
        if doc.get("protocol").is_some() {
            return parse_json_nodes(std::slice::from_ref(&doc), &[], Vec::new(), true);
        }
    }
    let obj = doc
        .as_object()
        .ok_or(ParseError::MalformedStructuredConfig)?;

    if obj.get("protocol").and_then(|v| v.as_str()) == Some("wireguard") {
        let node = wireguard::parse_xray_outbound(&doc).map_err(|_| ParseError::NoSupportedNodes)?;
        return Ok(ParseOutcome {
            format: DetectedFormat::XrayJson,
            nodes: vec![node],
            ignored_untrusted_sections: Vec::new(),
            warnings: Vec::new(),
        });
    }

    let mut ignored = Vec::new();
    for key in ["dns", "route", "routing", "inbounds", "experimental", "log"] {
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

    if android && outbounds.iter().any(|item| item.get("protocol").is_some())
        && ["routing", "observatory", "burstObservatory", "inbounds"]
            .iter()
            .any(|key| obj.contains_key(*key))
    {
        return Err(ParseError::MalformedStructuredConfig);
    }
    parse_json_nodes(outbounds, endpoints, ignored, android)
}

fn parse_json_nodes(
    outbounds: &[Value],
    endpoints: &[Value],
    ignored_untrusted_sections: Vec<String>,
    android: bool,
) -> Result<ParseOutcome, ParseError> {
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
    let mut xray = false;

    for (idx, item) in outbounds.iter().enumerate() {
        if item.get("protocol").and_then(Value::as_str) == Some("wireguard")
            || (android && item.get("protocol").is_some())
        {
            xray = true;
            if android && matches!(
                item.get("protocol").and_then(Value::as_str),
                Some("freedom" | "blackhole" | "dns" | "loopback")
            ) {
                continue;
            }
            let result = if android {
                parse_xray_outbound(item)
            } else {
                wireguard::parse_xray_outbound(item)
            };
            match result {
                Ok(node) => nodes.push(node),
                Err(reason) => warnings.push(ParseWarning { index: idx + 1, reason }),
            }
            continue;
        }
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
        format: if xray { DetectedFormat::XrayJson } else { DetectedFormat::SingBoxJson },
        nodes,
        ignored_untrusted_sections,
        warnings,
    })
}

// Контракт с генератором Xray (T-028 D). Общие поля адреса, TLS, flow и ALPN
// лежат в ProtocolConfig, UUID, пароль, REALITY public_key/short_id — в secrets.
// extra: security, xhttp_host/path/mode, ws_host/path, grpc_service_name.
// secrets: vless_encryption (кроме none), vmess_security (кроме auto);
// xray_settings, xray_transport, xray_tls, xray_reality — JSON-объекты с
// оставшимися полями соответствующих блоков. В xray_transport вложенный
// XHTTP extra сохраняется целиком, в том числе downloadSettings и xmux.
// xray_uri_query хранит неприменённые параметры URI для совместимости импорта.
fn preserve_xhttp_uri(url: &Url, cfg: &mut ProtocolConfig) -> Result<(), String> {
    let mut query = BTreeMap::new();
    for (name, value) in url.query_pairs() {
        let name = name.to_ascii_lowercase();
        if query.get(&name).is_some_and(|previous| previous != &value) {
            return Err("противоречивые параметры XHTTP URI".into());
        }
        query.insert(name, value);
    }

    if cfg.port == 0
        || (cfg.protocol == "vless" && url.password().is_some())
        || !cfg.transport.as_deref().is_some_and(is_xhttp)
    {
        return Err("некорректный адрес или транспорт XHTTP URI".into());
    }
    if query.get("security").is_some_and(|security| security.eq_ignore_ascii_case("tls"))
        && cfg.secrets.contains_key("public_key")
    {
        return Err("параметры TLS и REALITY в XHTTP URI конфликтуют".into());
    }
    cfg.resolve_tls_security()
        .map_err(|_| "неоднозначная или неполная защита XHTTP URI")?;
    cfg.transport = Some("xhttp".into());

    let mut transport = Map::new();
    for name in ["host", "path", "mode"] {
        if let Some(value) = query.remove(name) {
            transport.insert(name.into(), Value::String(value.into_owned()));
        }
    }
    if let Some(raw) = query.remove("extra") {
        let value = parse_unique_json(&raw).map_err(|_| "некорректный JSON в XHTTP extra")?;
        if !value.is_object() {
            return Err("XHTTP extra должен быть объектом".into());
        }
        validate_xray_extension(&value)?;
        transport.insert("extra".into(), value);
    }
    preserve_xray_transport(cfg, "xhttp", transport)?;

    if let Some(encryption) = query.remove("encryption") {
        let trimmed = encryption.trim();
        if !trimmed.is_empty() {
            if cfg.protocol != "vless" {
                return Err("некорректный параметр encryption в XHTTP URI".into());
            }
            if trimmed != "none" {
                cfg.secrets.insert("vless_encryption".into(), trimmed.to_string());
            }
        }
    }
    let mut reality = Map::new();
    for (uri, json) in [("spx", "spiderX"), ("pqv", "mldsa65Verify")] {
        if let Some(value) = query.remove(uri) {
            if cfg.extra.get(PROTOCOL_EXTRA_SECURITY_KEY).map(String::as_str) != Some("reality") {
                if cfg.protocol == "vless"
                    && uri == "spx"
                    && value == "/"
                    && cfg.extra.get(PROTOCOL_EXTRA_SECURITY_KEY).map(String::as_str) == Some("tls")
                {
                    continue;
                }
                return Err("параметры REALITY требуют security=reality".into());
            }
            reality.insert(json.into(), Value::String(value.into_owned()));
        }
    }
    put_xray_object(&mut cfg.secrets, "xray_reality", reality);

    let mut tls = Map::new();
    for (uri, json) in [
        ("ech", "echConfigList"),
        ("peerverifyname", "verifyPeerCertByName"),
    ] {
        if let Some(value) = query.remove(uri) {
            if !value.trim().is_empty() {
                tls.insert(json.into(), Value::String(value.into_owned()));
            }
        }
    }
    let pcs = query.remove("pcs");
    let pin_sha256 = query.remove("pinsha256");
    let pinned_cert = match (
        pcs.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        pin_sha256.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(a), Some(b)) if a != b => {
            return Err("противоречивые параметры pinSHA256/pcs в XHTTP URI".into());
        }
        (Some(a), _) | (None, Some(a)) => Some(a.to_string()),
        (None, None) => None,
    };
    if let Some(pin) = pinned_cert {
        tls.insert("pinnedPeerCertSha256".into(), Value::String(pin));
    }
    let allow_insecure = query.remove("allowinsecure");
    let insecure = query.remove("insecure");
    let mut allow_insecure_flag: Option<bool> = None;
    for raw in [allow_insecure.as_deref(), insecure.as_deref()]
        .into_iter()
        .flatten()
    {
        if raw.trim().is_empty() {
            continue;
        }
        let enabled = parse_uri_bool_flag(raw)
            .ok_or("некорректный параметр allowInsecure в XHTTP URI")?;
        if allow_insecure_flag.is_some_and(|prev| prev != enabled) {
            return Err("противоречивые параметры allowInsecure в XHTTP URI".into());
        }
        allow_insecure_flag = Some(enabled);
    }
    if allow_insecure_flag == Some(true) {
        tls.insert("allowInsecure".into(), Value::Bool(true));
    }
    if !tls.is_empty() && cfg.extra.get(PROTOCOL_EXTRA_SECURITY_KEY).map(String::as_str) != Some("tls") {
        return Err("параметры TLS требуют security=tls".into());
    }
    put_xray_object(&mut cfg.secrets, "xray_tls", tls);

    for name in ["type", "security", "sni", "peer", "alpn", "fp", "pbk", "sid", "flow"] {
        query.remove(name);
    }
    if !query.is_empty() {
        cfg.secrets.insert(
            "xray_uri_query".into(),
            serde_json::to_string(&query).expect("serializable URI query"),
        );
    }
    Ok(())
}

fn parse_uri_bool_flag(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" => Some(true),
        "0" | "false" => Some(false),
        _ => None,
    }
}

fn parse_json_insecure_flag(val: &Value) -> Result<Option<bool>, String> {
    let Some(obj) = val.as_object() else {
        return Ok(None);
    };
    let mut flag: Option<bool> = None;
    for (k, v) in obj {
        if matches!(k.to_ascii_lowercase().as_str(), "allowinsecure" | "insecure") {
            let parsed = match v {
                Value::Bool(b) => *b,
                Value::Number(n) => match n.as_u64() {
                    Some(1) => true,
                    Some(0) => false,
                    _ => return Err("некорректный параметр allowInsecure в vmess".to_string()),
                },
                Value::String(s) if s.trim().is_empty() => continue,
                Value::String(s) => parse_uri_bool_flag(s)
                    .ok_or_else(|| "некорректный параметр allowInsecure в vmess".to_string())?,
                _ => return Err("некорректный параметр allowInsecure в vmess".to_string()),
            };
            if flag.is_some_and(|prev| prev != parsed) {
                return Err("противоречивые параметры allowInsecure в vmess".to_string());
            }
            flag = Some(parsed);
        }
    }
    Ok(flag)
}

fn is_xhttp(transport: &str) -> bool {
    transport.eq_ignore_ascii_case("xhttp") || transport.eq_ignore_ascii_case("splithttp")
}

fn put_xray_object(fields: &mut BTreeMap<String, String>, key: &str, value: Map<String, Value>) {
    if !value.is_empty() {
        fields.insert(key.into(), Value::Object(value).to_string());
    }
}

fn take_xray_field(object: &mut Map<String, Value>, field: &str) -> Option<Value> {
    let key = object.keys().find(|key| key.eq_ignore_ascii_case(field))?.clone();
    object.remove(&key)
}

fn take_xray_string(object: &mut Map<String, Value>, field: &str) -> Result<Option<String>, String> {
    take_xray_field(object, field).map(|value| match value {
        Value::String(value) => Ok(value),
        _ => Err(format!("в Xray поле {field} должно быть строкой")),
    }).transpose()
}

fn take_xray_object(object: &mut Map<String, Value>, field: &str) -> Result<Option<Map<String, Value>>, String> {
    take_xray_field(object, field).map(|value| match value {
        Value::Object(value) => Ok(value),
        _ => Err(format!("в Xray поле {field} должно быть объектом")),
    }).transpose()
}

fn xray_single_object(value: Value, field: &str) -> Result<Map<String, Value>, String> {
    let Some([Value::Object(item)]) = value.as_array().map(Vec::as_slice) else {
        return Err(format!("в Xray {field} требуется ровно одна запись"));
    };
    Ok(item.clone())
}

// Go сопоставляет JSON-поля без учёта регистра. Проверяем коллизии и
// системные параметры также внутри XHTTP extra/downloadSettings.
fn validate_xray_extension(value: &Value) -> Result<(), String> {
    match value {
        Value::Object(object) => {
            let mut keys = BTreeSet::new();
            for (key, value) in object {
                let key = key.to_ascii_lowercase();
                if matches!(
                    key.as_str(),
                    "env" | "fd" | "inbounds" | "outbounds" | "dns" | "routing" | "log" | "api"
                        | "certificatefile" | "keyfile" | "masterkeylog"
                        | "sockopt" | "echsockopt" | "finalmask" | "proxysettings"
                        | "masquerade" | "reverse"
                ) {
                    return Err("управляемый узел Xray содержит системные параметры".into());
                }
                if matches!(key.as_str(), "address" | "port")
                    && value.as_str().is_some_and(|s| s.starts_with("env:"))
                {
                    return Err("управляемый узел Xray содержит ссылку на окружение".into());
                }
                if !keys.insert(key) {
                    return Err("неоднозначный регистр полей Xray JSON".into());
                }
                validate_xray_extension(value)?;
            }
        }
        Value::Array(values) => {
            for value in values {
                validate_xray_extension(value)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn preserve_xray_transport(
    cfg: &mut ProtocolConfig,
    transport: &str,
    mut options: Map<String, Value>,
) -> Result<(), String> {
    match transport {
        "xhttp" => {
            if options.get("extra").is_some_and(|extra| !extra.is_object()) {
                return Err("XHTTP extra должен быть объектом".into());
            }
            let path = take_xray_string(&mut options, "path")?.filter(|s| !s.is_empty());
            let host = take_xray_string(&mut options, "host")?.filter(|s| !s.is_empty());
            for (key, value) in [("path", path), ("host", host)] {
                if let Some(value) = value {
                    cfg.extra.insert(format!("ws_{key}"), value.clone());
                    cfg.extra.insert(format!("xhttp_{key}"), value);
                }
            }
            let mode = take_xray_string(&mut options, "mode")?
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "auto".into());
            if !matches!(mode.as_str(), "auto" | "packet-up" | "stream-up" | "stream-one") {
                return Err("неподдерживаемый mode транспорта XHTTP".into());
            }
            cfg.extra.insert("xhttp_mode".into(), mode);
        }
        "ws" | "httpupgrade" => {
            for (field, key) in [("path", "ws_path"), ("host", "ws_host")] {
                if let Some(value) = take_xray_string(&mut options, field)?.filter(|s| !s.is_empty()) {
                    cfg.extra.insert(key.into(), value);
                }
            }
        }
        "grpc" => {
            if let Some(value) = take_xray_string(&mut options, "serviceName")?.filter(|s| !s.is_empty()) {
                cfg.extra.insert("grpc_service_name".into(), value);
            }
        }
        _ => {}
    }
    put_xray_object(&mut cfg.secrets, "xray_transport", options);
    Ok(())
}

fn parse_xray_outbound(item: &Value) -> Result<ParsedNode, String> {
    validate_xray_extension(item)?;
    if item.get("protocol").and_then(Value::as_str) == Some("wireguard") {
        return wireguard::parse_xray_outbound(item);
    }
    let mut item = item.as_object().cloned().ok_or("ожидался объект Xray outbound")?;
    let protocol = match take_xray_string(&mut item, "protocol")?.as_deref() {
        Some("vless") => "vless",
        Some("vmess") => "vmess",
        Some("trojan") => "trojan",
        Some("shadowsocks") => "shadowsocks",
        Some("hysteria") => "hysteria2",
        _ => return Err("неподдерживаемый protocol Xray outbound".into()),
    };
    let name = take_xray_string(&mut item, "tag")?;
    let settings = take_xray_object(&mut item, "settings")?.ok_or("отсутствует settings Xray")?;
    let stream = take_xray_object(&mut item, "streamSettings")?.unwrap_or_default();
    if !item.is_empty() {
        return Err("неподдерживаемые поля управляемого Xray outbound".into());
    }

    let mut settings = normalize_xray_settings(protocol, settings)?;
    let server = take_xray_string(&mut settings, "address")?
        .filter(|s| !s.trim().is_empty())
        .and_then(|s| {
            if let Ok(ip) = s.parse::<std::net::Ipv6Addr>() {
                return Some(format!("[{ip}]"));
            }
            url::Host::parse(&s).ok().map(|host| host.to_string())
        })
        .ok_or("отсутствует или некорректно поле address Xray")?;
    let port = take_xray_field(&mut settings, "port")
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p != 0)
        .ok_or("отсутствует или некорректно поле port Xray")?;
    let display_name = name.filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{protocol}-{server}:{port}"));
    let mut cfg = ProtocolConfig {
        protocol: protocol.into(),
        transport: None,
        server,
        port,
        sni: None,
        utls_fingerprint: None,
        alpn: Vec::new(),
        flow: None,
        mux_enabled: false,
        mtu: None,
        extra: BTreeMap::new(),
        secrets: BTreeMap::new(),
    };
    let secret_fields: &[(&str, &str)] = match protocol {
        "vless" | "vmess" => &[("id", "uuid")],
        "trojan" => &[("password", "password")],
        "shadowsocks" => &[("method", "method"), ("password", "password")],
        _ => &[],
    };
    for &(field, key) in secret_fields {
        let value = take_xray_string(&mut settings, field)?
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| format!("отсутствует или пустое поле {field} Xray"))?;
        cfg.secrets.insert(key.into(), value);
    }
    if protocol == "vless" {
        cfg.flow = take_xray_string(&mut settings, "flow")?.filter(|s| !s.is_empty());
        let value = take_xray_string(&mut settings, "encryption")?
            .filter(|s| !s.is_empty())
            .ok_or("отсутствует или пустое поле encryption Xray VLESS")?;
        if value != "none" {
            cfg.secrets.insert("vless_encryption".into(), value);
        }
    }
    if protocol == "vmess" {
        if let Some(value) = take_xray_string(&mut settings, "security")?
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("auto"))
        {
            cfg.secrets.insert("vmess_security".into(), value);
        }
    }
    if protocol == "hysteria2" && take_xray_field(&mut settings, "version").and_then(|v| v.as_u64()) != Some(2) {
        return Err("ожидалась версия 2 в Xray settings Hysteria".into());
    }
    cfg.mux_enabled = settings.keys().any(|key| key.eq_ignore_ascii_case("multiplex"));
    put_xray_object(&mut cfg.secrets, "xray_settings", settings);
    parse_xray_stream(&mut cfg, stream)?;

    let fingerprint = compute_node_fingerprint(&cfg);
    Ok(ParsedNode { display_name, fingerprint, protocol: cfg })
}

/// Переводит односерверные настройки старых Xray outbound в плоскую форму.
/// Остальные поля полного профиля и его ссылки проверяет вызывающий код.
pub fn normalize_xray_settings(
    protocol: &str,
    mut settings: Map<String, Value>,
) -> Result<Map<String, Value>, String> {
    let legacy = match protocol {
        "vless" | "vmess" => "vnext",
        "trojan" | "shadowsocks" => "servers",
        _ => return Ok(settings),
    };
    if let Some(value) = take_xray_field(&mut settings, legacy) {
        if !settings.is_empty() {
            return Err("в Xray смешаны плоский и вложенный форматы settings".into());
        }
        settings = xray_single_object(value, legacy)?;
        if legacy == "vnext" {
            let users = take_xray_field(&mut settings, "users").ok_or("отсутствует vnext.users")?;
            if settings.len() != 2 || !["address", "port"].iter().all(|field| {
                settings.keys().any(|key| key.eq_ignore_ascii_case(field))
            }) {
                return Err("в Xray vnext сервер должен содержать address и port".into());
            }
            let user_fields: &[&str] = if protocol == "vless" {
                &["id", "flow", "encryption", "level", "email", "testpre", "testseed"]
            } else {
                &["id", "security", "alterId", "level", "email", "experiments"]
            };
            for (key, value) in xray_single_object(users, "vnext.users")? {
                if !user_fields.iter().any(|field| key.eq_ignore_ascii_case(field))
                    || settings.keys().any(|other| other.eq_ignore_ascii_case(&key))
                {
                    return Err("неподдерживаемые или дублирующиеся поля пользователя Xray vnext".into());
                }
                settings.insert(key, value);
            }
        } else {
            let fields: &[&str] = if protocol == "trojan" {
                &["address", "port", "password", "level", "email"]
            } else {
                &["address", "port", "method", "password", "level", "email"]
            };
            if settings.keys().any(|key| !fields.iter().any(|field| key.eq_ignore_ascii_case(field))) {
                return Err("неподдерживаемые поля Xray settings.servers".into());
            }
        }
    }
    if protocol == "vmess" && take_xray_field(&mut settings, "alterId").is_some_and(|v| v.as_u64() != Some(0)) {
        return Err("устаревший VMess alterId должен равняться нулю".into());
    }
    Ok(settings)
}

fn parse_xray_stream(cfg: &mut ProtocolConfig, mut stream: Map<String, Value>) -> Result<(), String> {
    let network = take_xray_string(&mut stream, "network")?;
    let method = take_xray_string(&mut stream, "method")?;
    if network.is_some() && method.is_some() {
        return Err("в Xray указаны одновременно network и method".into());
    }
    let network = network.or(method).unwrap_or_else(|| "tcp".into()).to_ascii_lowercase();
    let (transport, names): (&str, &[&str]) = match network.as_str() {
        "raw" | "tcp" => ("tcp", &["rawSettings", "tcpSettings"]),
        "xhttp" | "splithttp" => ("xhttp", &["xhttpSettings", "splithttpSettings"]),
        "ws" | "websocket" => ("ws", &["wsSettings"]),
        "grpc" => ("grpc", &["grpcSettings"]),
        "httpupgrade" => ("httpupgrade", &["httpupgradeSettings"]),
        "hysteria" => ("hysteria", &["hysteriaSettings"]),
        "kcp" | "mkcp" => ("kcp", &["kcpSettings"]),
        "http" | "h2" | "h3" => (network.as_str(), &["httpSettings"]),
        _ => (network.as_str(), &[]),
    };
    let mut options = None;
    for name in names {
        if let Some(value) = take_xray_object(&mut stream, name)? {
            if options.replace(value).is_some() {
                return Err("дублирующиеся блоки выбранного транспорта Xray".into());
            }
        }
    }
    let mut options = options.unwrap_or_default();
    if cfg.protocol == "hysteria2" {
        if transport != "hysteria"
            || take_xray_field(&mut options, "version").and_then(|v| v.as_u64()) != Some(2)
        {
            return Err("ожидался транспорт Xray Hysteria версии 2".into());
        }
        let password = take_xray_string(&mut options, "auth")?
            .filter(|s| !s.is_empty())
            .ok_or("отсутствует auth транспорта Xray Hysteria")?;
        cfg.secrets.insert("password".into(), password);
    }
    cfg.transport = Some(transport.into());
    preserve_xray_transport(cfg, transport, options)?;

    let security = take_xray_string(&mut stream, "security")?
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "none".into())
        .to_ascii_lowercase();
    let tls = take_xray_object(&mut stream, "tlsSettings")?;
    let reality = take_xray_object(&mut stream, "realitySettings")?;
    if !stream.is_empty()
        || (tls.is_some() && security != "tls")
        || (reality.is_some() && security != "reality")
    {
        return Err("противоречивые или неподдерживаемые поля streamSettings Xray".into());
    }
    match security.as_str() {
        "tls" => preserve_xray_security(cfg, tls.unwrap_or_default(), false)?,
        "reality" => preserve_xray_security(cfg, reality.unwrap_or_default(), true)?,
        "none" => {}
        _ => return Err("неподдерживаемый режим защиты Xray".into()),
    }
    cfg.extra.insert(PROTOCOL_EXTRA_SECURITY_KEY.into(), security);
    Ok(())
}

fn preserve_xray_security(
    cfg: &mut ProtocolConfig,
    mut options: Map<String, Value>,
    reality: bool,
) -> Result<(), String> {
    cfg.sni = take_xray_string(&mut options, "serverName")?.filter(|s| !s.is_empty());
    cfg.utls_fingerprint = take_xray_string(&mut options, "fingerprint")?.filter(|s| !s.is_empty());
    if reality {
        let password = take_xray_string(&mut options, "password")?.filter(|s| !s.trim().is_empty());
        let public_key = take_xray_string(&mut options, "publicKey")?.filter(|s| !s.trim().is_empty());
        if password.is_some() && public_key.is_some() && password != public_key {
            return Err("противоречивые поля ключа Xray REALITY".into());
        }
        let key = password.or(public_key).ok_or("отсутствует ключ Xray REALITY")?;
        cfg.secrets.insert("public_key".into(), key);
        if let Some(value) = take_xray_string(&mut options, "shortId")?.filter(|s| !s.is_empty()) {
            cfg.secrets.insert("short_id".into(), value);
        }
        if options.keys().any(|key| ["privateKey", "target", "dest", "mldsa65Seed", "serverNames", "shortIds"]
            .iter().any(|field| key.eq_ignore_ascii_case(field)))
        {
            return Err("ожидались клиентские поля Xray REALITY".into());
        }
    } else if let Some(alpn) = take_xray_field(&mut options, "alpn") {
        cfg.alpn = match alpn {
            Value::String(alpn) => alpn.split(',').map(str::to_owned).collect(),
            value => serde_json::from_value::<Vec<String>>(value)
                .map_err(|_| "в Xray alpn ожидается строка или массив строк")?,
        };
    }
    let key = if reality { "xray_reality" } else { "xray_tls" };
    put_xray_object(&mut cfg.secrets, key, options);
    Ok(())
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
    let alpn: Vec<String> = tls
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
    let has_pbk = secrets.get("public_key").is_some_and(|s| !s.is_empty());
    let has_tls_hints = sni.is_some()
        || utls_fingerprint.is_some()
        || !alpn.is_empty()
        || flow.is_some();

    // Строгий разбор блока `tls` в sing-box JSON (P0):
    // отклоняем не-объект `tls`, не-булевое значение `tls.enabled` (например, `"true"`),
    // наличие блока `tls` без поля `enabled` (например, только `server_name`), а также
    // не-булевое/неполное `tls.reality.enabled`.
    let parsed_sb_tls: Result<Option<(bool, bool)>, &'static str> = match tls {
        None => Ok(None),
        Some(serde_json::Value::Object(tls_obj)) => {
            let enabled = match tls_obj.get("enabled") {
                Some(serde_json::Value::Bool(b)) => Ok(*b),
                Some(_) => Err("ambiguous:invalid_tls_enabled_type"),
                None => Err("ambiguous:missing_tls_enabled"),
            };
            let has_tls_parameters = tls_obj.keys().any(|key| key != "enabled");
            let reality_enabled = match tls_obj.get("reality") {
                None => Ok(false),
                Some(serde_json::Value::Object(r_obj)) => match r_obj.get("enabled") {
                    Some(serde_json::Value::Bool(b)) => Ok(*b),
                    Some(_) => Err("ambiguous:invalid_reality_enabled_type"),
                    None => Err("ambiguous:missing_reality_enabled"),
                },
                Some(_) => Err("ambiguous:invalid_reality_block_type"),
            };
            match (enabled, reality_enabled) {
                (Ok(false), Ok(false)) if has_tls_parameters => Err("ambiguous:disabled_tls_has_parameters"),
                (Ok(en), Ok(re)) => Ok(Some((en, re))),
                (Err(code), _) | (_, Err(code)) => Err(code),
            }
        }
        Some(_) => Err("ambiguous:invalid_tls_block_type"),
    };

    match protocol.as_str() {
        "trojan" | "hysteria2" | "tuic" => {
            let sec_val = match parsed_sb_tls {
                Err(code) => code,
                Ok(Some((false, _))) => "ambiguous:mandatory_tls_conflict",
                Ok(Some((true, sb_reality_enabled))) => {
                    if sb_reality_enabled || has_pbk {
                        if has_pbk {
                            "reality"
                        } else {
                            "ambiguous:reality_without_pbk"
                        }
                    } else {
                        "tls"
                    }
                }
                Ok(None) => {
                    if has_pbk {
                        "reality"
                    } else {
                        "tls"
                    }
                }
            };
            extra.insert(PROTOCOL_EXTRA_SECURITY_KEY.to_string(), sec_val.to_string());
        }
        "vless" | "vmess" => match parsed_sb_tls {
            Err(code) => {
                extra.insert(PROTOCOL_EXTRA_SECURITY_KEY.to_string(), code.to_string());
            }
            Ok(Some((true, sb_reality_enabled))) => {
                let sec_val = if sb_reality_enabled || has_pbk {
                    if has_pbk {
                        "reality"
                    } else {
                        "ambiguous:reality_without_pbk"
                    }
                } else {
                    "tls"
                };
                extra.insert(PROTOCOL_EXTRA_SECURITY_KEY.to_string(), sec_val.to_string());
            }
            Ok(Some((false, sb_reality_enabled))) => {
                let sec_val = if sb_reality_enabled || has_pbk || has_tls_hints {
                    "ambiguous:tls_false_conflict"
                } else {
                    "none"
                };
                extra.insert(PROTOCOL_EXTRA_SECURITY_KEY.to_string(), sec_val.to_string());
            }
            Ok(None) => {
                let sec_val = if has_pbk || has_tls_hints {
                    "ambiguous:missing_tls_block"
                } else {
                    "none"
                };
                extra.insert(PROTOCOL_EXTRA_SECURITY_KEY.to_string(), sec_val.to_string());
            }
        },
        _ => {}
    }
    if let Some(tr) = item.get("transport") {
        if let Some(path) = tr.get("path").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            extra.insert("ws_path".to_string(), path.to_string());
        }
        if let Some(host) = tr
            .get("headers")
            .and_then(|h| h.get("Host").or_else(|| h.get("host")))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| tr.get("host").and_then(|v| v.as_str()).filter(|s| !s.is_empty()))
            .or_else(|| {
                tr.get("host")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
            })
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

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct LegacyXhttpIdentity {
    fingerprint: String,
    host: Option<String>,
    path: Option<String>,
    security: Option<String>,
    fingerprint_tls: Option<String>,
    alpn: Vec<String>,
    flow: Option<String>,
}

impl LegacyXhttpIdentity {
    fn new(cfg: &ProtocolConfig) -> Self {
        let mut legacy = cfg.clone();
        legacy.transport = Some("xhttp".into());
        legacy.extra.remove("xhttp_mode");
        legacy.secrets.retain(|key, _| {
            !matches!(
                key.as_str(),
                "xray_transport" | "xray_uri_query" | "xray_settings" | "xray_tls"
                    | "xray_reality" | "vless_encryption" | "vmess_security" | "ss_plugin"
            )
        });
        Self {
            fingerprint: compute_node_fingerprint(&legacy),
            host: cfg.extra.get("ws_host").cloned(),
            path: cfg.extra.get("ws_path").cloned(),
            security: cfg.extra.get(PROTOCOL_EXTRA_SECURITY_KEY).cloned(),
            fingerprint_tls: cfg.utls_fingerprint.clone(),
            alpn: cfg.alpn.clone(),
            flow: cfg.flow.clone(),
        }
    }
}

fn legacy_vmess_empty_sni_fingerprint(cfg: &ProtocolConfig) -> Option<String> {
    if !cfg.protocol.eq_ignore_ascii_case("vmess") || cfg.sni.is_none() {
        return None;
    }
    let fallback_host = cfg
        .extra
        .get("ws_host")
        .or_else(|| cfg.extra.get("grpc_authority"));
    if fallback_host != cfg.sni.as_ref() {
        return None;
    }
    let mut legacy = cfg.clone();
    legacy.sni = None;
    Some(compute_node_fingerprint(&legacy))
}

/// Сверяет узлы Android, сохраняя ID старого XHTTP только при однозначном совпадении
/// известных параметров. История проб должна сверять external_key.
pub fn reconcile_android_source_nodes(
    source_id: &str,
    existing_source_nodes: &[Node],
    parsed: &[ParsedNode],
    active_node_id: Option<&str>,
) -> ReconcilePlan {
    let mut previous: BTreeMap<_, Vec<_>> = BTreeMap::new();
    let mut current_keys = BTreeSet::new();
    for (index, node) in existing_source_nodes.iter().enumerate() {
        if node.protocol.transport.as_deref().is_some_and(is_xhttp)
            && !node.protocol.extra.contains_key("xhttp_mode")
        {
            previous
                .entry(LegacyXhttpIdentity::new(&node.protocol))
                .or_default()
                .push(index);
        } else {
            current_keys.insert(
                node.external_key
                    .clone()
                    .unwrap_or_else(|| compute_node_fingerprint(&node.protocol)),
            );
        }
    }
    if previous.is_empty() {
        return reconcile_source_nodes(source_id, existing_source_nodes, parsed, active_node_id);
    }
    let mut incoming: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for node in parsed
        .iter()
        .filter(|node| node.protocol.extra.contains_key("xhttp_mode"))
    {
        incoming
            .entry(LegacyXhttpIdentity::new(&node.protocol))
            .or_default()
            .push(&node.fingerprint);
    }
    let mut existing = existing_source_nodes.to_vec();
    let mut ambiguous_xhttp = false;
    for (key, previous) in previous {
        let Some(incoming) = incoming.get(&key) else {
            continue;
        };
        match (previous.as_slice(), incoming.as_slice()) {
            ([index], [fingerprint]) if !current_keys.contains(*fingerprint) => {
                existing[*index].external_key = Some((*fingerprint).clone());
            }
            _ => ambiguous_xhttp = true,
        }
    }
    let mut plan = reconcile_source_nodes(source_id, &existing, parsed, active_node_id);
    if ambiguous_xhttp {
        plan.conflicts.push(ReconcileConflict {
            code: "ambiguous_legacy_xhttp".into(),
            message: "Несколько записей XHTTP совпадают с параметрами старого узла".into(),
        });
    }
    plan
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
    // 1:1 миграция старых VMess-узлов с пустым SNI (где раньше sni был None, а теперь
    // наследуется из ws_host/grpc_authority при tls=tls) для ПК и Android.
    let incoming_fps: BTreeSet<&str> = parsed.iter().map(|n| n.fingerprint.as_str()).collect();
    let mut existing_keys: BTreeSet<String> = BTreeSet::new();
    let mut legacy_vmess_prev: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, node) in existing_source_nodes.iter().enumerate() {
        let fp = node
            .external_key
            .clone()
            .unwrap_or_else(|| compute_node_fingerprint(&node.protocol));
        if node.protocol.protocol.eq_ignore_ascii_case("vmess")
            && node.protocol.sni.is_none()
            && !incoming_fps.contains(fp.as_str())
        {
            legacy_vmess_prev.entry(fp.clone()).or_default().push(idx);
        }
        existing_keys.insert(fp);
    }
    let mut migrated_existing: Option<Vec<Node>> = None;
    if !legacy_vmess_prev.is_empty() {
        let mut legacy_vmess_inc: BTreeMap<String, Vec<&String>> = BTreeMap::new();
        for node in parsed {
            if !existing_keys.contains(&node.fingerprint) {
                if let Some(old_fp) = legacy_vmess_empty_sni_fingerprint(&node.protocol) {
                    legacy_vmess_inc
                        .entry(old_fp)
                        .or_default()
                        .push(&node.fingerprint);
                }
            }
        }
        for (old_fp, prev_indices) in legacy_vmess_prev {
            if let Some(inc_fps) = legacy_vmess_inc.get(&old_fp) {
                if let ([index], [new_fp]) = (prev_indices.as_slice(), inc_fps.as_slice()) {
                    let list = migrated_existing
                        .get_or_insert_with(|| existing_source_nodes.to_vec());
                    list[*index].external_key = Some((*new_fp).clone());
                }
            }
        }
    }
    let existing_slice: &[Node] = migrated_existing.as_deref().unwrap_or(existing_source_nodes);

    let mut existing_by_fp: BTreeMap<String, Vec<&Node>> = BTreeMap::new();
    for node in existing_slice {
        let fp = node
            .external_key
            .clone()
            .unwrap_or_else(|| compute_node_fingerprint(&node.protocol));
        existing_by_fp.entry(fp).or_default().push(node);
    }

    // Резервируем все ID существующих узлов, которые будут сохранены в этом обновлении,
    // чтобы новые узлы (в т.ч. после миграций XHTTP/VMess) никогда не получили дубликат ID.
    let mut used_ids: BTreeSet<String> = BTreeSet::new();
    let mut pre_seen_fp: BTreeSet<&str> = BTreeSet::new();
    for incoming in parsed {
        if pre_seen_fp.insert(incoming.fingerprint.as_str()) {
            if let Some(candidates) = existing_by_fp.get(&incoming.fingerprint) {
                if candidates.len() == 1 {
                    used_ids.insert(candidates[0].id.clone());
                }
            }
        }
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
                let base_id = format!("node-{}-{}", source_id, &incoming.fingerprint[..12]);
                let stable_id = if used_ids.insert(base_id.clone()) {
                    base_id
                } else {
                    let full_id = format!("node-{}-{}", source_id, incoming.fingerprint);
                    if used_ids.insert(full_id.clone()) {
                        full_id
                    } else {
                        let mut suffix = 2usize;
                        loop {
                            let candidate = format!("{full_id}-{suffix}");
                            if used_ids.insert(candidate.clone()) {
                                break candidate;
                            }
                            suffix += 1;
                        }
                    }
                };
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
    for prev in existing_slice {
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
    fn reconcile_preserves_lte_override_on_rename_and_reorder() {
        use crate::domain::LteNodeOverride;

        let initial = parse_untrusted_payload(
            "trojan://pw@a.invalid:443#First\ntrojan://pw@b.invalid:443#Second",
        )
        .unwrap();
        let mut existing = reconcile_source_nodes("sub", &[], &initial.nodes, None).resulting_nodes;
        let first = existing
            .iter_mut()
            .find(|node| node.display_name == "First")
            .unwrap();
        let id = first.id.clone();
        let override_cfg = NodeOverride {
            lte_classification: Some(LteNodeOverride::Regular),
            ..Default::default()
        };
        assert!(!override_cfg.is_empty());
        first.override_cfg = Some(override_cfg.clone());

        let reordered = parse_untrusted_payload(
            "trojan://pw@b.invalid:443#Second\ntrojan://pw@a.invalid:443#First%20LTE",
        )
        .unwrap();
        let plan = reconcile_source_nodes("sub", &existing, &reordered.nodes, Some(&id));
        assert!(plan.is_unambiguous());
        let renamed = plan
            .resulting_nodes
            .iter()
            .find(|node| node.id == id)
            .unwrap();
        assert_eq!(renamed.display_name, "First LTE");
        assert_eq!(renamed.override_cfg, Some(override_cfg));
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

    #[test]
    fn preserves_explicit_tls_security_ws_host_and_rejects_ambiguous_plaintext_downgrade() {
        use crate::domain::ResolvedTls;

        // 1. VLESS TCP с security=tls БЕЗ SNI, fp, alpn, pbk обязан сохранить TLS
        let tls_no_sni = parse_untrusted_payload(
            "vless://11111111-2222-3333-4444-555555555555@node1.example.com:443?security=tls&type=tcp#NoSni",
        )
        .expect("parse tls no sni");
        assert_eq!(
            tls_no_sni.nodes[0].protocol.resolve_tls_security(),
            Ok(ResolvedTls::Tls)
        );

        // 2. Контрольный профиль без TLS работает только при явном security=none
        let plain = parse_untrusted_payload(
            "vless://11111111-2222-3333-4444-555555555555@node2.example.com:80?security=none&type=tcp#Plain",
        )
        .expect("parse explicit none");
        assert_eq!(
            plain.nodes[0].protocol.resolve_tls_security(),
            Ok(ResolvedTls::None)
        );

        // 3. Отсутствующий security (или ранее сохранённый профиль до T-025) не деградирует молча в plaintext
        let legacy = parse_untrusted_payload(
            "vless://11111111-2222-3333-4444-555555555555@node3.example.com:443?type=tcp#Legacy",
        )
        .expect("parse legacy");
        assert!(legacy.nodes[0].protocol.resolve_tls_security().is_err());

        // 4. Неоднозначный security=reality без pbk и неизвестный security=xtls отклоняются
        let bad_reality = parse_untrusted_payload(
            "vless://11111111-2222-3333-4444-555555555555@node4.example.com:443?security=reality&type=tcp#BadReal",
        )
        .expect("parse bad reality");
        assert!(bad_reality.nodes[0].protocol.resolve_tls_security().is_err());

        let bad_trojan = parse_untrusted_payload(
            "trojan://secretpass@node5.example.com:443?security=none#BadTrojan",
        )
        .expect("parse bad trojan");
        assert!(bad_trojan.nodes[0].protocol.resolve_tls_security().is_err());

        // 5. WS Host сохраняется в extra["ws_host"] вместе с security=tls
        let ws = parse_untrusted_payload(
            "vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443?security=tls&type=ws&path=%2Fws&host=cdn.example.com#WS",
        )
        .expect("parse ws");
        assert_eq!(
            ws.nodes[0].protocol.resolve_tls_security(),
            Ok(ResolvedTls::Tls)
        );
        assert_eq!(
            ws.nodes[0].protocol.extra.get("ws_host").map(String::as_str),
            Some("cdn.example.com")
        );
        assert_eq!(
            ws.nodes[0].protocol.extra.get("ws_path").map(String::as_str),
            Some("/ws")
        );
    }

    #[test]
    fn handles_capyhub_provider_placeholders_and_trojan_ws_base64() {
        // Заглушки Remnawave/CapyHub (@0.0.0.0:1#App not supported) не должны становиться узлами
        let placeholder_only = STANDARD.encode(
            "vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1?encryption=none&type=tcp&security=none#App%20not%20supported\n",
        );
        let err = parse_untrusted_payload(&placeholder_only).expect_err("placeholder only must fail");
        assert!(matches!(err, ParseError::ProviderNoticeOnly { .. }), "got {err:?}");
        assert!(err.to_string().contains("App not supported"));

        // Реальный смешанный формат CapyHub (VLESS Reality + Trojan WS + служебная заглушка)
        let mixed = STANDARD.encode(
            "vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1?security=none#Info\n\
             vless://11111111-2222-3333-4444-555555555555@pl.example.invalid:443?encryption=none&flow=xtls-rprx-vision&type=tcp&security=reality&sni=cdn.example.invalid&fp=firefox&pbk=PUBKEY&sid=abcd#Poland\n\
             trojan://secretpass@nl.example.invalid:443?type=ws&path=%2Fws&host=ws.example.invalid&security=tls&sni=ws.example.invalid&fp=safari&alpn=http/1.1#Netherlands\n",
        );
        let out = parse_untrusted_payload(&mixed).expect("parse mixed capyhub");
        assert_eq!(out.nodes.len(), 2);
        assert_eq!(out.nodes[0].protocol.protocol, "vless");
        assert_eq!(out.nodes[1].protocol.protocol, "trojan");
        assert_eq!(
            out.nodes[1].protocol.extra.get("ws_host").map(String::as_str),
            Some("ws.example.invalid")
        );
        assert_eq!(
            out.nodes[1].protocol.extra.get("ws_path").map(String::as_str),
            Some("/ws")
        );
    }

    #[test]
    fn rejects_duplicate_json_keys_before_tls_resolution() {
        for fields in [
            r#""tls":{"enabled":true,"enabled":false}"#,
            r#""tls":{"enabled":false,"enabled":true}"#,
            r#""tls":{"enabled":true},"tls":{"enabled":false}"#,
            r#""tls":{"enabled":false},"tls":{"enabled":true}"#,
            r#""tls":{"enabled":true,"enab\u006ced":false}"#,
        ] {
            let raw = format!(
                r#"{{"outbounds":[{{"type":"vless","server":"n.invalid","server_port":443,"uuid":"test",{fields}}}]}}"#
            );
            assert!(matches!(
                parse_untrusted_payload(&raw),
                Err(ParseError::MalformedStructuredConfig)
            ));
        }
        let vmess = r#"{"add":"n.invalid","port":443,"id":"test","tls":"tls","tls":"none"}"#;
        assert!(parse_vmess_uri(&base64::engine::general_purpose::STANDARD.encode(vmess)).is_err());
    }

    #[test]
    fn rejects_conflicting_vless_security_params_in_both_orders_and_cases_and_malformed_json_tls() {
        use crate::domain::ResolvedTls;

        // 1. Конфликт security=tls&security=none в обоих порядках и при разном регистре ключей
        for uri in [
            "vless://11111111-2222-3333-4444-555555555555@node.invalid:443?security=tls&security=none&type=tcp#Order1",
            "vless://11111111-2222-3333-4444-555555555555@node.invalid:443?security=none&security=tls&type=tcp#Order2",
            "vless://11111111-2222-3333-4444-555555555555@node.invalid:443?security=tls&SECURITY=none&type=tcp#CaseMix",
            "vless://11111111-2222-3333-4444-555555555555@node.invalid:443?SECURITY=none&Security=tls&type=tcp#CaseMixRev",
            "vless://11111111-2222-3333-4444-555555555555@node.invalid:443?security=tls&security=&type=tcp#EmptyDup",
            "vless://11111111-2222-3333-4444-555555555555@node.invalid:443?security=reality&security=none&pbk=ABC#RealNone",
        ] {
            let parsed = parse_untrusted_payload(uri).expect("parses node with ambiguous marker");
            assert_eq!(parsed.nodes.len(), 1);
            let err = parsed.nodes[0]
                .protocol
                .resolve_tls_security()
                .expect_err(&format!("must reject conflicting URI: {uri}"));
            assert!(
                err.contains("conflicting_security_params"),
                "unexpected error for {uri}: {err}"
            );
        }

        // Идентичный дубль security=tls&SECURITY=tls без конфликта допустим
        let same_dup = parse_untrusted_payload(
            "vless://11111111-2222-3333-4444-555555555555@node.invalid:443?security=tls&SECURITY=tls&type=tcp#SameDup",
        )
        .expect("parse same dup");
        assert_eq!(
            same_dup.nodes[0].protocol.resolve_tls_security(),
            Ok(ResolvedTls::Tls)
        );

        // 2. sing-box JSON: tls.server_name без enabled, строка "enabled":"true", не-объект tls,
        //    строка reality.enabled, enabled:false с server_name — все отклоняются!
        let bad_sb_cases = [
            (
                "missing_enabled_with_sni",
                r#"{"outbounds":[{"type":"vless","tag":"Bad1","server":"n.invalid","server_port":443,"uuid":"1111-2222","tls":{"server_name":"sni.invalid"}}]}"#,
            ),
            (
                "string_enabled_true",
                r#"{"outbounds":[{"type":"vless","tag":"Bad2","server":"n.invalid","server_port":443,"uuid":"1111-2222","tls":{"enabled":"true","server_name":"sni.invalid"}}]}"#,
            ),
            (
                "string_enabled_false",
                r#"{"outbounds":[{"type":"vless","tag":"Bad3","server":"n.invalid","server_port":443,"uuid":"1111-2222","tls":{"enabled":"false"}}]}"#,
            ),
            (
                "non_object_tls",
                r#"{"outbounds":[{"type":"vless","tag":"Bad4","server":"n.invalid","server_port":443,"uuid":"1111-2222","tls":"true"}]}"#,
            ),
            (
                "false_with_sni",
                r#"{"outbounds":[{"type":"vless","tag":"Bad5","server":"n.invalid","server_port":443,"uuid":"1111-2222","tls":{"enabled":false,"server_name":"sni.invalid"}}]}"#,
            ),
            (
                "string_reality_enabled",
                r#"{"outbounds":[{"type":"vless","tag":"Bad6","server":"n.invalid","server_port":443,"uuid":"1111-2222","tls":{"enabled":true,"reality":{"enabled":"true","public_key":"PUBKEY"}}}]}"#,
            ),
            (
                "empty_tls_object",
                r#"{"outbounds":[{"type":"vless","tag":"Bad7","server":"n.invalid","server_port":443,"uuid":"1111-2222","tls":{}}]}"#,
            ),
        ];
        for (label, payload) in bad_sb_cases {
            let parsed = parse_untrusted_payload(payload).expect(label);
            assert!(
                parsed.nodes[0].protocol.resolve_tls_security().is_err(),
                "sing-box JSON case {label} must be rejected"
            );
        }

        // 3. Корректные булевы значения в sing-box JSON работают как ожидалось (TLS, REALITY, explicit none)
        let good_sb = r#"{"outbounds":[
            {"type":"vless","tag":"TlsOk","server":"n.invalid","server_port":443,"uuid":"1111-2222","tls":{"enabled":true}},
            {"type":"vless","tag":"RealityOk","server":"n.invalid","server_port":443,"uuid":"1111-2222","tls":{"enabled":true,"server_name":"sni.invalid","reality":{"enabled":true,"public_key":"PUBKEY"}}},
            {"type":"vless","tag":"PlainOk","server":"n.invalid","server_port":80,"uuid":"1111-2222","tls":{"enabled":false}}
        ]}"#;
        let good_parsed = parse_untrusted_payload(good_sb).expect("good sb");
        assert_eq!(good_parsed.nodes[0].protocol.resolve_tls_security(), Ok(ResolvedTls::Tls));
        assert_eq!(good_parsed.nodes[1].protocol.resolve_tls_security(), Ok(ResolvedTls::Reality));
        assert_eq!(good_parsed.nodes[2].protocol.resolve_tls_security(), Ok(ResolvedTls::None));

        // 4. Clash YAML со строкой вместо bool в tls также отклоняется
        let bad_yaml = "proxies:\n  - name: BadYaml\n    type: vless\n    server: n.invalid\n    port: 443\n    uuid: 1111-2222\n    tls: \"true\"\n";
        let yaml_parsed = parse_untrusted_payload(bad_yaml).expect("parse bad yaml");
        assert!(yaml_parsed.nodes[0].protocol.resolve_tls_security().is_err());
    }
}
