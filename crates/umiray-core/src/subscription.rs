//! Общая загрузка и обновление подписок по HTTP(S) для ПК и Android (D-014, D-016, T-025).
//!
//! Гарантии безопасности и маршрутизации (T-025):
//! - **Без прямого повтора после ответа провайдера:** если локальный прокси получил HTTP-ответ
//!   от сервера подписки (`DeviceLimitReached`, `HttpStatus`, `PayloadTooLarge`, `InvalidUtf8`),
//!   исходная ошибка возвращается немедленно — повторный прямой запрос НЕ выполняется.
//!   Откат на прямой канал допускается только при сетевом сбое прокси/транспорта и только если
//!   это разрешено `SubscriptionRouteMode::AutoFallbackDirect`.
//! - **Защита HWID и заголовков устройства:**
//!   - заголовки `X-Hwid`, `X-Device-Os`, `X-Ver-Os`, `X-Device-Model` НИКОГДА не отправляются
//!     на внешний незашифрованный `http://` (допускаются только `https://` и loopback `127.0.0.1`/`localhost`/`::1` для локальных стендов);
//!   - при перенаправлении (301/302/303/307/308) на другой origin `(scheme, host, port)` все
//!     идентификационные заголовки немедленно снимаются;
//!   - в режиме `DeviceIdentityPolicy::AutoOnDemand` (по умолчанию) первый запрос идёт только с
//!     `User-Agent: umiray/<ver>` без HWID; заголовки устройства передаются повторно по тому же
//!     маршруту только если источник явно требует идентификацию (заголовок
//!     `x-hwid-*`, заглушка Remnawave/CapyHub `@0.0.0.0:1`).
//! - Поддерживает условный `If-None-Match` (`ETag` -> `304 Not Modified`), жёсткий лимит размера
//!   (`MAX_SUBSCRIPTION_BYTES = 4 МиБ`), разбор заголовков `Subscription-Userinfo`, `Profile-Title`,
//!   `Profile-Update-Interval`, `Support-Url` и `Profile-Web-Page-Url`.
//! - Никогда не включает сырой URL подписки в сообщения об ошибках.

use crate::domain::{SourceSubscriptionMetadata, SubscriptionUserinfo};
use crate::parser::{parse_untrusted_payload, ParseError, MAX_SUBSCRIPTION_BYTES};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::net::IpAddr;
use std::time::Duration;
use thiserror::Error;
use url::Url;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_REDIRECTS: usize = 5;
/// Единый User-Agent как в десктопном Umiray 1.x (`umiray/<ver>`): панели вроде Remnawave/CapyHub
/// выбирают формат ответа по User-Agent и `X-Hwid`.
const USER_AGENT: &str = concat!("umiray/", env!("CARGO_PKG_VERSION"));

/// Идентификационные заголовки устройства для панелей подписок (Remnawave/CapyHub/XTLS).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionDeviceHeaders {
    pub hwid: String,
    pub device_os: String,
    pub ver_os: String,
    pub device_model: String,
}

/// Политика маршрута загрузки подписки.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SubscriptionRouteMode {
    /// Авто: при активном локальном прокси сначала через прокси, при СЕТЕВОМ сбое — напрямую.
    /// После ответа провайдера (лимит устройств / HTTP-статус / переполнение) прямой повтор запрещён.
    #[default]
    AutoFallbackDirect,
    /// Строго через локальный прокси: прямой канал запрещён даже при сетевом сбое.
    ProxyOnly,
    /// Только напрямую (без локального прокси).
    DirectOnly,
}

/// Политика отправки идентификационных заголовков (`X-Hwid`, `X-Device-*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeviceIdentityPolicy {
    /// По умолчанию: сначала без HWID; отправка заголовков устройства только при явном требовании
    /// источника (`x-hwid-*`, заглушка Remnawave/CapyHub `@0.0.0.0:1`)
    /// и строго по HTTPS (или loopback) на исходный origin.
    #[default]
    AutoOnDemand,
    /// Отправлять заголовки устройства сразу (для источников, подтверждённо требующих HWID),
    /// но по-прежнему строго по HTTPS (или loopback) и без передачи на другой origin при редиректе.
    AlwaysIfSafe,
    /// Никогда не отправлять заголовки устройства (публичные/статические источники).
    Never,
}

/// Проверяет формат `X-Hwid` по правилу панелей Remnawave/XTLS: `[a-zA-Z0-9=-]{10,64}`.
pub fn is_valid_hwid(id: &str) -> bool {
    let trimmed = id.trim();
    (10..=64).contains(&trimmed.len())
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '=' || c == '-')
}

/// Формирует дефолтные заголовки устройства (паритет с Umiray 1.x `Machine::id` на ПК).
pub fn default_device_headers() -> SubscriptionDeviceHeaders {
    let hwid = resolve_default_hwid();
    SubscriptionDeviceHeaders {
        hwid,
        device_os: default_device_os().to_string(),
        ver_os: default_os_version(),
        device_model: if cfg!(target_os = "android") {
            "Android".to_string()
        } else {
            "PC".to_string()
        },
    }
}

fn resolve_default_hwid() -> String {
    if let Ok(env_id) = std::env::var("UMIRAY_HWID") {
        let trimmed = env_id.trim();
        if is_valid_hwid(trimmed) {
            return trimmed.to_string();
        }
    }
    #[cfg(debug_assertions)]
    if let Some(dev_id) = option_env!("UMIRAY_DEV_HWID") {
        let trimmed = dev_id.trim();
        if is_valid_hwid(trimmed) {
            return trimmed.to_string();
        }
    }
    #[cfg(target_os = "linux")]
    if let Some(raw) = ["/etc/machine-id", "/var/lib/dbus/machine-id"]
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok())
    {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let digest = Sha256::digest(format!("umiray:{trimmed}").as_bytes());
            return digest[..16]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
        }
    }
    // Детерминированный запасной ID совместимого формата (на Android перезаписывается из Kotlin)
    let fallback = Sha256::digest(b"umiray-default-device-id");
    fallback[..16].iter().map(|b| format!("{b:02x}")).collect()
}

fn default_device_os() -> &'static str {
    if cfg!(target_os = "android") {
        "Android"
    } else if cfg!(windows) {
        "Windows"
    } else if cfg!(target_os = "macos") {
        "macOS"
    } else {
        "Linux"
    }
}

fn default_os_version() -> String {
    #[cfg(target_os = "linux")]
    if let Ok(text) = std::fs::read_to_string("/etc/os-release") {
        let field = |name: &str| {
            text.lines()
                .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
                .map(|v| v.trim_matches('"').to_string())
        };
        if let Some(id) = field("ID") {
            return match field("VERSION_ID") {
                Some(ver) => format!("{id} {ver}"),
                None => id,
            };
        }
    }
    "unknown".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FetchTransportUsed {
    LocalProxy,
    Direct,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SubscriptionFetchOutcome {
    NotModified {
        transport: FetchTransportUsed,
        etag: Option<String>,
        #[serde(default)]
        metadata: SourceSubscriptionMetadata,
    },
    Downloaded {
        transport: FetchTransportUsed,
        body: String,
        etag: Option<String>,
        userinfo: Option<SubscriptionUserinfo>,
        update_interval_hours: Option<u32>,
        #[serde(default)]
        profile_title: Option<String>,
        #[serde(default)]
        support_url: Option<String>,
        #[serde(default)]
        web_page_url: Option<String>,
    },
}

#[derive(Debug, Error)]
pub enum SubscriptionFetchError {
    #[error("поддерживаются только URL со схемой http:// или https://")]
    UnsupportedScheme,
    #[error("превышен лимит перенаправлений при загрузке подписки")]
    TooManyRedirects,
    #[error("размер ответа подписки превышает лимит {MAX_SUBSCRIPTION_BYTES} байт")]
    PayloadTooLarge,
    #[error("достигнут лимит устройств в подписке (x-hwid-max-devices-reached) — освободите слот или укажите свой HWID")]
    DeviceLimitReached,
    #[error("сервер подписки вернул HTTP {status}")]
    HttpStatus { status: u16 },
    #[error("сетевая ошибка загрузки подписки: {reason}")]
    Network { reason: String },
    #[error("загрузка прервана после ответа сервера подписки: {reason}")]
    ResponseInterrupted { reason: String },
    #[error("ответ подписки не является корректным UTF-8")]
    InvalidUtf8,
}

impl SubscriptionFetchError {
    /// Возвращает `true`, если ошибка вызвана сбоем сети/прокси до получения ответа провайдера.
    /// Ошибки ответа провайдера (лимит устройств, HTTP-статус, лимит размера, UTF-8) не подлежат
    /// повторному прямому запросу.
    pub fn is_transport_failure(&self) -> bool {
        matches!(self, SubscriptionFetchError::Network { .. })
    }
}

/// Загружает подписку по URL в режиме «Авто»: при наличии `active_proxy_port` сначала через
/// локальный прокси `127.0.0.1:{port}`, при СЕТЕВОМ сбое — откат на прямой канал.
pub fn fetch_subscription_auto(
    url: &str,
    etag: Option<&str>,
    active_proxy_port: Option<u16>,
) -> Result<SubscriptionFetchOutcome, SubscriptionFetchError> {
    fetch_subscription_auto_with_options(url, etag, active_proxy_port, None, None)
}

/// Загружает подписку по URL с опциональной Basic-авторизацией на локальном прокси (`user:pass`).
pub fn fetch_subscription_auto_with_auth(
    url: &str,
    etag: Option<&str>,
    active_proxy_port: Option<u16>,
    proxy_auth: Option<(&str, &str)>,
) -> Result<SubscriptionFetchOutcome, SubscriptionFetchError> {
    fetch_subscription_auto_with_options(url, etag, active_proxy_port, proxy_auth, None)
}

/// Полный вариант загрузки подписки с сессионной авторизацией локального прокси и заголовками HWID
/// (по умолчанию `AutoFallbackDirect` + `AutoOnDemand`).
pub fn fetch_subscription_auto_with_options(
    url: &str,
    etag: Option<&str>,
    active_proxy_port: Option<u16>,
    proxy_auth: Option<(&str, &str)>,
    device_headers: Option<&SubscriptionDeviceHeaders>,
) -> Result<SubscriptionFetchOutcome, SubscriptionFetchError> {
    fetch_subscription_with_policy(
        url,
        etag,
        active_proxy_port,
        proxy_auth,
        device_headers,
        DeviceIdentityPolicy::AutoOnDemand,
        SubscriptionRouteMode::AutoFallbackDirect,
    )
}

/// Полный настраиваемый загрузчик подписок с явными политиками маршрута и идентификации устройства.
pub fn fetch_subscription_with_policy(
    url: &str,
    etag: Option<&str>,
    active_proxy_port: Option<u16>,
    proxy_auth: Option<(&str, &str)>,
    device_headers: Option<&SubscriptionDeviceHeaders>,
    identity_policy: DeviceIdentityPolicy,
    route_mode: SubscriptionRouteMode,
) -> Result<SubscriptionFetchOutcome, SubscriptionFetchError> {
    let trimmed = url.trim();
    let parsed_initial = Url::parse(trimmed).map_err(|_| SubscriptionFetchError::UnsupportedScheme)?;
    if !matches!(parsed_initial.scheme(), "https" | "http") {
        return Err(SubscriptionFetchError::UnsupportedScheme);
    }

    let owned_default;
    let headers = match device_headers {
        Some(h) if is_valid_hwid(&h.hwid) => h,
        _ => {
            owned_default = default_device_headers();
            &owned_default
        }
    };

    let try_proxy = match route_mode {
        SubscriptionRouteMode::DirectOnly => false,
        SubscriptionRouteMode::AutoFallbackDirect => active_proxy_port.is_some(),
        SubscriptionRouteMode::ProxyOnly => {
            if active_proxy_port.is_none() {
                return Err(SubscriptionFetchError::Network {
                    reason: "proxy_required_but_disconnected".to_string(),
                });
            }
            true
        }
    };

    if try_proxy {
        let port = active_proxy_port.expect("checked above");
        let proxy_url = match proxy_auth {
            Some((u, p)) if !u.is_empty() && !p.is_empty() => {
                format!("http://{u}:{p}@127.0.0.1:{port}")
            }
            _ => format!("http://127.0.0.1:{port}"),
        };
        let proxy = ureq::Proxy::new(&proxy_url).map_err(|e| SubscriptionFetchError::Network {
            reason: format!("invalid_proxy:{e}"),
        })?;
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(CONNECT_TIMEOUT)
            .timeout_read(READ_TIMEOUT)
            .redirects(0)
            .proxy(proxy)
            .build();
        match fetch_with_identity_policy(
            &agent,
            &parsed_initial,
            etag,
            FetchTransportUsed::LocalProxy,
            headers,
            identity_policy,
        ) {
            Ok(outcome) => return Ok(outcome),
            Err(err) => {
                // КРИТИЧНО (P1): ответ провайдера (лимит устройств, HTTP-статус, лимит тела)
                // НИКОГДА не вызывает повторный прямой запрос с HWID!
                if !err.is_transport_failure()
                    || matches!(route_mode, SubscriptionRouteMode::ProxyOnly)
                {
                    return Err(err);
                }
            }
        }
    }

    let direct_agent = ureq::AgentBuilder::new()
        .timeout_connect(CONNECT_TIMEOUT)
        .timeout_read(READ_TIMEOUT)
        .redirects(0)
        .build();
    fetch_with_identity_policy(
        &direct_agent,
        &parsed_initial,
        etag,
        FetchTransportUsed::Direct,
        headers,
        identity_policy,
    )
}

fn is_loopback_host(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let clean = host.trim_matches(['[', ']']);
    if clean.eq_ignore_ascii_case("localhost") {
        return true;
    }
    clean.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Разрешает ли URL передачу идентификационных заголовков (`X-Hwid`, `X-Device-*`).
/// На внешний незашифрованный `http://` заголовки идентификации НИКОГДА не отправляются.
fn is_safe_identity_url(url: &Url) -> bool {
    match url.scheme() {
        "https" => true,
        "http" => is_loopback_host(url),
        _ => false,
    }
}

fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme().eq_ignore_ascii_case(b.scheme())
        && a.host_str()
            .zip(b.host_str())
            .is_some_and(|(ha, hb)| ha.eq_ignore_ascii_case(hb))
        && a.port_or_known_default() == b.port_or_known_default()
}

/// Известные публичные статические хосты, которым заголовки устройства панели не требуются.
fn is_known_non_identifying_host(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let h = host.to_ascii_lowercase();
    matches!(
        h.as_str(),
        "raw.githubusercontent.com"
            | "gist.githubusercontent.com"
            | "pastebin.com"
            | "gitlab.com"
    )
}

fn body_looks_like_identity_challenge(body: &str) -> bool {
    matches!(parse_untrusted_payload(body.trim()), Err(ParseError::ProviderNoticeOnly { .. }))
}

struct SingleFetchMeta {
    outcome: Result<SubscriptionFetchOutcome, SubscriptionFetchError>,
    saw_hwid_hint_header: bool,
    crossed_origin: bool,
}

fn fetch_with_identity_policy(
    agent: &ureq::Agent,
    initial_url: &Url,
    etag: Option<&str>,
    transport: FetchTransportUsed,
    headers: &SubscriptionDeviceHeaders,
    policy: DeviceIdentityPolicy,
) -> Result<SubscriptionFetchOutcome, SubscriptionFetchError> {
    let url_allows_identity =
        is_safe_identity_url(initial_url) && !is_known_non_identifying_host(initial_url);

    match policy {
        DeviceIdentityPolicy::Never => {
            fetch_following_redirects(agent, initial_url, etag, transport, None).outcome
        }
        DeviceIdentityPolicy::AlwaysIfSafe => {
            let hdrs = url_allows_identity.then_some(headers);
            fetch_following_redirects(agent, initial_url, etag, transport, hdrs).outcome
        }
        DeviceIdentityPolicy::AutoOnDemand => {
            // Шаг 1: запрос БЕЗ заголовков идентификации (только User-Agent и If-None-Match).
            // Источники, которым HWID не нужен, получают ответ сразу и никогда не видят X-Hwid.
            let first = fetch_following_redirects(agent, initial_url, etag, transport, None);
            if !url_allows_identity || first.crossed_origin {
                return first.outcome;
            }

            let needs_identity_retry = match &first.outcome {
                Ok(SubscriptionFetchOutcome::NotModified { .. }) => false,
                Ok(SubscriptionFetchOutcome::Downloaded { body, .. }) => {
                    first.saw_hwid_hint_header || body_looks_like_identity_challenge(body)
                }
                Err(SubscriptionFetchError::DeviceLimitReached) => false,
                Err(SubscriptionFetchError::HttpStatus { .. }) => first.saw_hwid_hint_header,
                Err(_) => false,
            };

            if !needs_identity_retry {
                return first.outcome;
            }

            // Шаг 2: источник потребовал идентификацию (например, Remnawave/CapyHub) —
            // повторяем строго по ТОМУ ЖЕ маршруту (agent), только на исходный безопасный origin.
            let retry = fetch_following_redirects(agent, initial_url, etag, transport, Some(headers));
            match (first.outcome, retry.outcome) {
                (_, Ok(ok)) => Ok(ok),
                (_, Err(SubscriptionFetchError::DeviceLimitReached)) => {
                    Err(SubscriptionFetchError::DeviceLimitReached)
                }
                // После запроса идентификации маршрут уже выбран. Даже обрыв
                // второго запроса не разрешает повторить подписку напрямую.
                (Err(provider), Err(_)) => Err(provider),
                (Ok(_), Err(SubscriptionFetchError::Network { reason })) => {
                    Err(SubscriptionFetchError::ResponseInterrupted { reason })
                }
                (_, Err(err)) => Err(err),
            }
        }
    }
}

fn has_hwid_hint_header(resp: &ureq::Response) -> bool {
    resp.headers_names().into_iter().any(|name| {
        let lower = name.to_ascii_lowercase();
        lower.starts_with("x-hwid-") && lower != "x-hwid-max-devices-reached"
    })
}

fn decode_profile_title(raw: &str) -> Option<String> {
    let text = match raw.trim().strip_prefix("base64:") {
        Some(enc) => {
            let compact: String = enc.chars().filter(|c| !c.is_whitespace()).collect();
            let bytes = STANDARD
                .decode(&compact)
                .or_else(|_| STANDARD_NO_PAD.decode(&compact))
                .or_else(|_| URL_SAFE.decode(&compact))
                .or_else(|_| URL_SAFE_NO_PAD.decode(&compact))
                .ok()?;
            String::from_utf8(bytes).ok()?
        }
        None => raw.to_string(),
    };
    let clean = text.trim();
    (!clean.is_empty()).then(|| clean.to_string())
}

fn parse_metadata_url(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let (scheme, address) = raw.split_once("://")?;
    if raw.len() > 2048
        || !scheme.eq_ignore_ascii_case("https")
        || address.starts_with('/')
        || raw.contains('\\')
        || raw.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return None;
    }
    let authority = address.split(['/', '?', '#']).next()?;
    if authority.contains('@') {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    url.host_str()?;
    Some(url.into())
}

fn fetch_following_redirects(
    agent: &ureq::Agent,
    initial_url: &Url,
    etag: Option<&str>,
    transport: FetchTransportUsed,
    identity_headers: Option<&SubscriptionDeviceHeaders>,
) -> SingleFetchMeta {
    let mut current_url = initial_url.clone();
    let mut crossed_origin = false;
    let mut saw_hwid_hint_header = false;

    for hop in 0..=MAX_REDIRECTS {
        let send_identity = identity_headers.is_some()
            && !crossed_origin
            && is_safe_identity_url(&current_url);

        let mut req = agent.get(current_url.as_str()).set("User-Agent", USER_AGENT);
        if send_identity {
            if let Some(headers) = identity_headers {
                req = req
                    .set("X-Hwid", headers.hwid.trim())
                    .set("X-Device-Os", headers.device_os.trim())
                    .set("X-Ver-Os", headers.ver_os.trim())
                    .set("X-Device-Model", headers.device_model.trim());
            }
        }
        let sent_etag = etag.filter(|s| !s.trim().is_empty() && !crossed_origin);
        if let Some(tag) = sent_etag {
            req = req.set("If-None-Match", tag);
        }

        let resp = match req.call() {
            Ok(r) | Err(ureq::Error::Status(304, r)) => r,
            Err(ureq::Error::Status(code, r)) => {
                if has_hwid_hint_header(&r) {
                    saw_hwid_hint_header = true;
                }
                if r.header("x-hwid-max-devices-reached")
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
                {
                    return SingleFetchMeta {
                        outcome: Err(SubscriptionFetchError::DeviceLimitReached),
                        saw_hwid_hint_header,
                        crossed_origin,
                    };
                }
                return SingleFetchMeta {
                    outcome: Err(SubscriptionFetchError::HttpStatus { status: code }),
                    saw_hwid_hint_header,
                    crossed_origin,
                };
            }
            Err(ureq::Error::Transport(t)) => {
                return SingleFetchMeta {
                    outcome: Err(if hop == 0 {
                        SubscriptionFetchError::Network { reason: t.kind().to_string() }
                    } else {
                        SubscriptionFetchError::ResponseInterrupted { reason: t.kind().to_string() }
                    }),
                    saw_hwid_hint_header,
                    crossed_origin,
                };
            }
        };

        if has_hwid_hint_header(&resp) {
            saw_hwid_hint_header = true;
        }
        if resp
            .header("x-hwid-max-devices-reached")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
        {
            return SingleFetchMeta {
                outcome: Err(SubscriptionFetchError::DeviceLimitReached),
                saw_hwid_hint_header,
                crossed_origin,
            };
        }

        let status = resp.status();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let Some(loc) = resp.header("location").map(str::trim).filter(|s| !s.is_empty()) else {
                return SingleFetchMeta {
                    outcome: Err(SubscriptionFetchError::HttpStatus { status }),
                    saw_hwid_hint_header,
                    crossed_origin,
                };
            };
            let next_url = match current_url.join(loc) {
                Ok(u) if matches!(u.scheme(), "https" | "http") => u,
                _ => {
                    return SingleFetchMeta {
                        outcome: Err(SubscriptionFetchError::UnsupportedScheme),
                        saw_hwid_hint_header,
                        crossed_origin,
                    };
                }
            };
            // При перенаправлении на другой origin (схема/хост/порт) снимаем заголовки устройства!
            if !same_origin(initial_url, &next_url) {
                crossed_origin = true;
            }
            current_url = next_url;
            continue;
        }

        let new_etag = resp.header("etag").filter(|_| !crossed_origin).map(ToString::to_string);
        let userinfo = resp.header("subscription-userinfo").and_then(parse_subscription_userinfo);
        let profile_title = resp.header("profile-title").and_then(decode_profile_title);
        let update_interval_hours = resp
            .header("profile-update-interval")
            .and_then(|v| v.trim().parse::<u32>().ok())
            .filter(|&h| h > 0);
        let support_url = resp.header("support-url").and_then(parse_metadata_url);
        let web_page_url = resp.header("profile-web-page-url").and_then(parse_metadata_url);

        if status == 304 {
            return SingleFetchMeta {
                outcome: match sent_etag {
                    Some(tag) => Ok(SubscriptionFetchOutcome::NotModified {
                        transport,
                        etag: new_etag.or_else(|| Some(tag.to_owned())),
                        metadata: SourceSubscriptionMetadata {
                            userinfo,
                            profile_title,
                            update_interval_hours,
                            support_url,
                            web_page_url,
                            ..Default::default()
                        },
                    }),
                    None => Err(SubscriptionFetchError::HttpStatus { status }),
                },
                saw_hwid_hint_header,
                crossed_origin,
            };
        }

        let mut reader = resp.into_reader().take((MAX_SUBSCRIPTION_BYTES + 1) as u64);
        let mut buf = Vec::new();
        if let Err(e) = reader.read_to_end(&mut buf) {
            return SingleFetchMeta {
                outcome: Err(SubscriptionFetchError::ResponseInterrupted {
                    reason: e.kind().to_string(),
                }),
                saw_hwid_hint_header,
                crossed_origin,
            };
        }
        if buf.len() > MAX_SUBSCRIPTION_BYTES {
            return SingleFetchMeta {
                outcome: Err(SubscriptionFetchError::PayloadTooLarge),
                saw_hwid_hint_header,
                crossed_origin,
            };
        }
        let body = match String::from_utf8(buf) {
            Ok(b) => b,
            Err(_) => {
                return SingleFetchMeta {
                    outcome: Err(SubscriptionFetchError::InvalidUtf8),
                    saw_hwid_hint_header,
                    crossed_origin,
                };
            }
        };
        return SingleFetchMeta {
            outcome: Ok(SubscriptionFetchOutcome::Downloaded {
                transport,
                body,
                etag: new_etag,
                userinfo,
                update_interval_hours,
                profile_title,
                support_url,
                web_page_url,
            }),
            saw_hwid_hint_header,
            crossed_origin,
        };
    }

    SingleFetchMeta {
        outcome: Err(SubscriptionFetchError::TooManyRedirects),
        saw_hwid_hint_header,
        crossed_origin,
    }
}

/// Разбирает стандартный заголовок `Subscription-Userinfo: upload=1; download=2; total=3; expire=4`.
pub fn parse_subscription_userinfo(header: &str) -> Option<SubscriptionUserinfo> {
    let mut info = SubscriptionUserinfo::default();
    let mut found = false;
    for part in header.split(';') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        let Ok(num) = v.trim().parse::<u64>() else {
            continue;
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "upload" => {
                info.upload_bytes = num;
                found = true;
            }
            "download" => {
                info.download_bytes = num;
                found = true;
            }
            "total" => {
                info.total_bytes = num;
                found = true;
            }
            "expire" => {
                info.expire_unix = Some(num);
                found = true;
            }
            _ => {}
        }
    }
    found.then_some(info)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    };
    use std::thread;

    #[test]
    fn metadata_links_accept_only_absolute_https_without_credentials() {
        assert_eq!(
            parse_metadata_url(" https://support.example/help?id=1 ").as_deref(),
            Some("https://support.example/help?id=1")
        );
        for invalid in [
            "http://example.org",
            "javascript:alert(1)",
            "//example.org",
            "https:example.org",
            "https:///example.org",
            "https://",
            "https://user:pass@example.org",
            "https://@example.org",
            "https://x.\nexample.org",
            "https://example.org/a b",
        ] {
            assert_eq!(parse_metadata_url(invalid), None, "{invalid:?}");
        }
        assert_eq!(
            parse_metadata_url(&format!("https://example.org/{}", "a".repeat(2048))),
            None
        );
    }

    #[test]
    fn fetches_subscription_parses_userinfo_handles_304_and_falls_back_from_dead_proxy() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req_text = String::from_utf8_lossy(&req_buf[..n]);
                let lower = req_text.to_ascii_lowercase();
                assert!(lower.contains("user-agent: umiray/"), "UA missing: {req_text}");
                // Источник отдаёт валидные узлы без требования идентификации — HWID не должен утекать!
                assert!(!lower.contains("x-hwid:"), "unexpected X-Hwid leak to non-identifying source: {req_text}");
                assert!(!lower.contains("x-device-model:"), "unexpected X-Device-Model leak: {req_text}");
                if req_text.contains("If-None-Match: \"v1\"") {
                    let resp = "HTTP/1.1 304 Not Modified\r\nETag: \"v2\"\r\nProfile-Title: Renewed\r\nSubscription-Userinfo: total=2000\r\nProfile-Update-Interval: 24\r\nSupport-Url: https://help.example/new\r\nProfile-Web-Page-Url: http://unsafe.example/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                } else {
                    let body =
                        "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#Node-1\n";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nProfile-Title: base64:Q2FweUh1Yg==\r\nSubscription-Userinfo: upload=100; download=200; total=1000; expire=1800000000\r\nProfile-Update-Interval: 12\r\nSupport-Url: https://help.example/contact\r\nProfile-Web-Page-Url: https://portal.example/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
        });

        let url = format!("http://127.0.0.1:{port}/sub");
        let first = fetch_subscription_auto(&url, None, Some(1)).expect("first fetch");
        match first {
            SubscriptionFetchOutcome::Downloaded {
                transport,
                body,
                etag,
                userinfo,
                update_interval_hours,
                profile_title,
                support_url,
                web_page_url,
            } => {
                assert_eq!(transport, FetchTransportUsed::Direct);
                assert!(body.contains("vless://"));
                assert_eq!(etag.as_deref(), Some("\"v1\""));
                assert_eq!(profile_title.as_deref(), Some("CapyHub"));
                let ui = userinfo.expect("userinfo parsed");
                assert_eq!(ui.upload_bytes, 100);
                assert_eq!(ui.download_bytes, 200);
                assert_eq!(ui.total_bytes, 1000);
                assert_eq!(ui.expire_unix, Some(1800000000));
                assert_eq!(update_interval_hours, Some(12));
                assert_eq!(support_url.as_deref(), Some("https://help.example/contact"));
                assert_eq!(web_page_url.as_deref(), Some("https://portal.example/"));
            }
            other => panic!("expected Downloaded, got {other:?}"),
        }

        let second = fetch_subscription_auto(&url, Some("\"v1\""), None).expect("second fetch");
        let SubscriptionFetchOutcome::NotModified { transport, etag, metadata } = second else {
            panic!("expected NotModified, got {second:?}");
        };
        assert_eq!(transport, FetchTransportUsed::Direct);
        assert_eq!(etag.as_deref(), Some("\"v2\""));
        assert_eq!(metadata.userinfo.unwrap().total_bytes, 2000);
        assert_eq!(metadata.profile_title.as_deref(), Some("Renewed"));
        assert_eq!(metadata.update_interval_hours, Some(24));
        assert_eq!(metadata.support_url.as_deref(), Some("https://help.example/new"));
        assert_eq!(metadata.web_page_url, None);

        server.join().unwrap();
    }

    #[test]
    fn generic_forbidden_does_not_authorize_device_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/sub", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 4096];
            let n = stream.read(&mut request).unwrap();
            let headers = String::from_utf8_lossy(&request[..n]).to_ascii_lowercase();
            assert!(!headers.contains("x-hwid:") && !headers.contains("x-device-"));
            stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
            drop(stream);
            listener
        });
        // Держим порт открытым до завершения вызова, чтобы обнаружить даже
        // повтор с тем же HTTP-статусом. Второе соединение получит ответ.
        let client = thread::spawn(move || fetch_subscription_auto(&url, None, None));
        let listener = server.join().unwrap();
        listener.set_nonblocking(true).unwrap();
        while !client.is_finished() {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
                panic!("unexpected HWID retry on generic 403");
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(listener.accept().is_err());
        assert!(matches!(
            client.join().unwrap(),
            Err(SubscriptionFetchError::HttpStatus { status: 403 })
        ));
    }

    #[test]
    fn sends_custom_hwid_on_panel_challenge_and_detects_device_limit_header() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let custom_hwid = "0123456789abcdef0123456789abcdef";

        // Имитация панели CapyHub/Remnawave: без X-Hwid возвращает заглушку @0.0.0.0:1,
        // а при повторном запросе с X-Hwid — лимит устройств.
        let server = thread::spawn(move || {
            for step in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req_text = String::from_utf8_lossy(&req_buf[..n]);
                if step == 0 {
                    assert!(!req_text.to_ascii_lowercase().contains("x-hwid:"));
                    let placeholder = "vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1?security=none#App%20not%20supported\n";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        placeholder.len(),
                        placeholder
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else {
                    assert!(
                        req_text.contains(custom_hwid),
                        "expected custom HWID on panel retry: {req_text}"
                    );
                    let resp = "HTTP/1.1 200 OK\r\nx-hwid-max-devices-reached: true\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
        });

        let headers = SubscriptionDeviceHeaders {
            hwid: custom_hwid.to_string(),
            device_os: "Android".to_string(),
            ver_os: "16".to_string(),
            device_model: "A001T".to_string(),
        };
        let err = fetch_subscription_auto_with_options(
            &format!("http://127.0.0.1:{port}/sub"),
            None,
            None,
            None,
            Some(&headers),
        )
        .expect_err("must detect device limit");
        assert!(matches!(err, SubscriptionFetchError::DeviceLimitReached));
        server.join().unwrap();
    }

    #[test]
    fn provider_device_limit_and_http_error_never_retry_directly_while_network_failure_obeys_route_mode() {
        let custom_hwid = "synth-hwid-1122334455667788";
        let headers = SubscriptionDeviceHeaders {
            hwid: custom_hwid.to_string(),
            device_os: "Android".to_string(),
            ver_os: "16".to_string(),
            device_model: "SynthPhone".to_string(),
        };

        // Заглушка 1 (имитация локального прокси): отвечает HTTP 200 с x-hwid-max-devices-reached: true
        let proxy_limit = TcpListener::bind("127.0.0.1:0").expect("bind proxy limit");
        let proxy_limit_port = proxy_limit.local_addr().unwrap().port();
        // Заглушка 2 (прямой сервер): не должна получить НИ ОДНОГО запроса!
        let direct_stub = TcpListener::bind("127.0.0.1:0").expect("bind direct stub");
        direct_stub.set_nonblocking(true).unwrap();
        let direct_port = direct_stub.local_addr().unwrap().port();
        let direct_hits = Arc::new(AtomicUsize::new(0));
        let direct_hits_srv = direct_hits.clone();
        let stop_direct = Arc::new(AtomicUsize::new(0));
        let stop_direct_srv = stop_direct.clone();

        let direct_handle = thread::spawn(move || {
            while stop_direct_srv.load(Ordering::Relaxed) == 0 {
                if let Ok((mut stream, _)) = direct_stub.accept() {
                    direct_hits_srv.fetch_add(1, Ordering::SeqCst);
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                } else {
                    thread::sleep(Duration::from_millis(10));
                }
            }
        });

        let proxy_limit_handle = thread::spawn(move || {
            let (mut stream, _) = proxy_limit.accept().expect("accept proxy");
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let resp = "HTTP/1.1 200 OK\r\nx-hwid-max-devices-reached: true\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes());
        });

        let err_limit = fetch_subscription_with_policy(
            &format!("http://127.0.0.1:{direct_port}/sub"),
            None,
            Some(proxy_limit_port),
            None,
            Some(&headers),
            DeviceIdentityPolicy::AlwaysIfSafe,
            SubscriptionRouteMode::AutoFallbackDirect,
        )
        .expect_err("device limit must be preserved");
        assert!(
            matches!(err_limit, SubscriptionFetchError::DeviceLimitReached),
            "expected DeviceLimitReached, got {err_limit:?}"
        );
        proxy_limit_handle.join().unwrap();
        assert_eq!(
            direct_hits.load(Ordering::SeqCst),
            0,
            "direct server must NOT receive a fallback request after provider DeviceLimitReached"
        );

        // HTTP 403 от провайдера через прокси также НЕ вызывает прямой повтор
        let proxy_403 = TcpListener::bind("127.0.0.1:0").expect("bind proxy 403");
        let proxy_403_port = proxy_403.local_addr().unwrap().port();
        let proxy_403_handle = thread::spawn(move || {
            let (mut stream, _) = proxy_403.accept().expect("accept proxy 403");
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes());
        });
        let err_403 = fetch_subscription_with_policy(
            &format!("http://127.0.0.1:{direct_port}/sub"),
            None,
            Some(proxy_403_port),
            None,
            Some(&headers),
            DeviceIdentityPolicy::AlwaysIfSafe,
            SubscriptionRouteMode::AutoFallbackDirect,
        )
        .expect_err("HTTP 403 must be preserved");
        assert!(matches!(err_403, SubscriptionFetchError::HttpStatus { status: 403 }));
        proxy_403_handle.join().unwrap();
        assert_eq!(
            direct_hits.load(Ordering::SeqCst),
            0,
            "direct server must NOT receive a fallback request after provider HTTP 403"
        );

        // Прокси исчезает сразу после одного ответа. Любая попытка нового
        // соединения с ним завершится отказом, а прямой сервер остаётся доступен.
        for (response, expected) in [
            ("403 Forbidden\r\nX-Hwid-Required: true\r\nContent-Length: 0\r\n\r\n", "403"),
            ("200 OK\r\nX-Hwid-Required: true\r\nContent-Length: 0\r\n\r\n", "interrupted"),
            ("302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n", "interrupted"),
            ("200 OK\r\nContent-Length: 100\r\n\r\nshort", "interrupted"),
            ("200 OK\r\nContent-Length: 6\r\n\r\n<html>", "html"),
        ] {
            let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = proxy.local_addr().unwrap().port();
            let handle = thread::spawn(move || {
                let (mut stream, _) = proxy.accept().unwrap();
                drop(proxy);
                let mut buf = [0; 4096];
                let n = stream.read(&mut buf).unwrap();
                assert!(!String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase().contains("x-hwid:"));
                write!(stream, "HTTP/1.1 {response}").unwrap();
            });
            let result = fetch_subscription_auto_with_options(
                &format!("http://127.0.0.1:{direct_port}/sub"), None, Some(port), None, Some(&headers)
            );
            handle.join().unwrap();
            assert_eq!(direct_hits.load(Ordering::SeqCst), 0, "direct retry for {response}");
            match expected {
                "403" => assert!(matches!(result, Err(SubscriptionFetchError::HttpStatus { status: 403 }))),
                "html" => assert!(matches!(result, Ok(SubscriptionFetchOutcome::Downloaded { .. }))),
                _ => assert!(matches!(result, Err(SubscriptionFetchError::ResponseInterrupted { .. })), "{response}: {result:?}"),
            }
        }

        // При сетевом сбое прокси в режиме ProxyOnly прямой запрос тоже ЗАПРЕЩЁН
        let err_proxy_only = fetch_subscription_with_policy(
            &format!("http://127.0.0.1:{direct_port}/sub"),
            None,
            Some(1), // мёртвый порт прокси -> сетевой сбой
            None,
            Some(&headers),
            DeviceIdentityPolicy::AlwaysIfSafe,
            SubscriptionRouteMode::ProxyOnly,
        )
        .expect_err("ProxyOnly must fail without touching direct");
        assert!(matches!(err_proxy_only, SubscriptionFetchError::Network { .. }));
        assert_eq!(
            direct_hits.load(Ordering::SeqCst),
            0,
            "ProxyOnly must forbid direct fallback on network failure"
        );

        stop_direct.store(1, Ordering::Relaxed);
        direct_handle.join().unwrap();
    }

    #[test]
    fn strips_device_headers_on_external_cleartext_http_and_cross_origin_redirect() {
        let custom_hwid = "synth-hwid-secret-99887766";
        let headers = SubscriptionDeviceHeaders {
            hwid: custom_hwid.to_string(),
            device_os: "Android".to_string(),
            ver_os: "16".to_string(),
            device_model: "SecretModel".to_string(),
        };

        // 1. Внешний незашифрованный HTTP (через локальный прокси-стенд):
        //    даже при AlwaysIfSafe заголовки X-Hwid / X-Device-* НЕ отправляются!
        let proxy_ext = TcpListener::bind("127.0.0.1:0").expect("bind ext proxy");
        let proxy_ext_port = proxy_ext.local_addr().unwrap().port();
        let captured_ext = Arc::new(Mutex::new(String::new()));
        let captured_ext_srv = captured_ext.clone();
        let ext_handle = thread::spawn(move || {
            let (mut stream, _) = proxy_ext.accept().expect("accept ext");
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            *captured_ext_srv.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = "vless://11111111-2222-3333-4444-555555555555@n.invalid:443?security=tls#N\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        });

        let ext_res = fetch_subscription_with_policy(
            "http://external-provider.example/sub",
            None,
            Some(proxy_ext_port),
            None,
            Some(&headers),
            DeviceIdentityPolicy::AlwaysIfSafe,
            SubscriptionRouteMode::ProxyOnly,
        )
        .expect("external http fetch via proxy");
        assert!(matches!(ext_res, SubscriptionFetchOutcome::Downloaded { .. }));
        ext_handle.join().unwrap();
        let req_ext = captured_ext.lock().unwrap().to_ascii_lowercase();
        assert!(req_ext.contains("user-agent: umiray/"));
        assert!(!req_ext.contains("x-hwid"), "X-Hwid leaked on external HTTP: {req_ext}");
        assert!(!req_ext.contains("x-device-os"), "X-Device-Os leaked on external HTTP: {req_ext}");
        assert!(!req_ext.contains("x-device-model"), "X-Device-Model leaked on external HTTP: {req_ext}");
        assert!(!req_ext.contains(&custom_hwid.to_ascii_lowercase()));

        // 2. Перенаправление (302) на другой origin (другой порт): второй получатель НЕ получает HWID!
        let target_srv = TcpListener::bind("127.0.0.1:0").expect("bind target");
        let target_port = target_srv.local_addr().unwrap().port();
        let origin_srv = TcpListener::bind("127.0.0.1:0").expect("bind origin");
        let origin_port = origin_srv.local_addr().unwrap().port();

        let captured_origin = Arc::new(Mutex::new(String::new()));
        let captured_target = Arc::new(Mutex::new(String::new()));
        let co = captured_origin.clone();
        let ct = captured_target.clone();

        let h_origin = thread::spawn(move || {
            let (mut stream, _) = origin_srv.accept().expect("accept origin");
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            *co.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).to_string();
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/mirror\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes());
        });
        let h_target = thread::spawn(move || {
            let (mut stream, _) = target_srv.accept().expect("accept target");
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            *ct.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = "vless://11111111-2222-3333-4444-555555555555@n.invalid:443?security=tls#Mirrored\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        });

        let redir_res = fetch_subscription_with_policy(
            &format!("http://127.0.0.1:{origin_port}/sub"),
            Some("origin-only"),
            None,
            None,
            Some(&headers),
            DeviceIdentityPolicy::AlwaysIfSafe,
            SubscriptionRouteMode::DirectOnly,
        )
        .expect("redirect fetch");
        assert!(matches!(redir_res, SubscriptionFetchOutcome::Downloaded { .. }));
        h_origin.join().unwrap();
        h_target.join().unwrap();

        let req_origin = captured_origin.lock().unwrap().to_ascii_lowercase();
        let req_target = captured_target.lock().unwrap().to_ascii_lowercase();
        assert!(req_origin.contains("if-none-match: origin-only"));
        assert!(!req_target.contains("if-none-match:"));
        assert!(req_origin.contains(&custom_hwid.to_ascii_lowercase()));
        assert!(!req_target.contains("x-hwid"), "X-Hwid leaked across redirect: {req_target}");
        assert!(!req_target.contains("x-device-model"), "X-Device-Model leaked across redirect: {req_target}");
        assert!(!req_target.contains(&custom_hwid.to_ascii_lowercase()));
    }
}
