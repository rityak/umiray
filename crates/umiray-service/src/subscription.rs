//! Загрузка и обновление подписок по HTTP(S) в `umiray-service` (MVP 2.0, D-014, D-016).
//!
//! Механизм доставки (согласован с владельцем):
//! - **Авто:** если VPN подключён (`mixed_port`), сначала пробует загрузку через локальный
//!   HTTP-прокси `http://127.0.0.1:{mixed_port}`, при сбое откатывается на прямой канал
//!   (Service Network); если VPN отключён — сразу идёт напрямую.
//! - Поддерживает условный `If-None-Match` (`ETag` -> `304 Not Modified`), жёсткий лимит размера
//!   (`MAX_SUBSCRIPTION_BYTES = 4 МиБ`), разбор заголовков `Subscription-Userinfo` и
//!   `Profile-Update-Interval`.
//! - Никогда не включает сырой URL подписки в сообщения об ошибках.

use serde::{Deserialize, Serialize};
use std::io::Read;
use std::time::Duration;
use thiserror::Error;
use umiray_core::domain::SubscriptionUserinfo;
use umiray_core::parser::MAX_SUBSCRIPTION_BYTES;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(20);
const USER_AGENT: &str = "Umiray/2.0 (clash-verge; sing-box)";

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
    },
    Downloaded {
        transport: FetchTransportUsed,
        body: String,
        etag: Option<String>,
        userinfo: Option<SubscriptionUserinfo>,
        update_interval_hours: Option<u32>,
    },
}

#[derive(Debug, Error)]
pub enum SubscriptionFetchError {
    #[error("поддерживаются только URL со схемой http:// или https://")]
    UnsupportedScheme,
    #[error("размер ответа подписки превышает лимит {MAX_SUBSCRIPTION_BYTES} байт")]
    PayloadTooLarge,
    #[error("сервер подписки вернул HTTP {status}")]
    HttpStatus { status: u16 },
    #[error("сетевая ошибка загрузки подписки: {reason}")]
    Network { reason: String },
    #[error("ответ подписки не является корректным UTF-8")]
    InvalidUtf8,
}

/// Загружает подписку по URL в режиме «Авто»: при наличии `active_proxy_port` сначала через
/// локальный прокси `127.0.0.1:{port}`, при ошибке — откат на прямой канал.
pub fn fetch_subscription_auto(
    url: &str,
    etag: Option<&str>,
    active_proxy_port: Option<u16>,
) -> Result<SubscriptionFetchOutcome, SubscriptionFetchError> {
    let trimmed = url.trim();
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return Err(SubscriptionFetchError::UnsupportedScheme);
    }

    if let Some(port) = active_proxy_port {
        let proxy_url = format!("http://127.0.0.1:{port}");
        if let Ok(proxy) = ureq::Proxy::new(&proxy_url) {
            let agent = ureq::AgentBuilder::new()
                .timeout_connect(CONNECT_TIMEOUT)
                .timeout_read(READ_TIMEOUT)
                .proxy(proxy)
                .build();
            if let Ok(outcome) = fetch_with_agent(&agent, trimmed, etag, FetchTransportUsed::LocalProxy)
            {
                return Ok(outcome);
            }
        }
    }

    let direct_agent = ureq::AgentBuilder::new()
        .timeout_connect(CONNECT_TIMEOUT)
        .timeout_read(READ_TIMEOUT)
        .build();
    fetch_with_agent(&direct_agent, trimmed, etag, FetchTransportUsed::Direct)
}

fn fetch_with_agent(
    agent: &ureq::Agent,
    url: &str,
    etag: Option<&str>,
    transport: FetchTransportUsed,
) -> Result<SubscriptionFetchOutcome, SubscriptionFetchError> {
    let mut req = agent.get(url).set("User-Agent", USER_AGENT);
    if let Some(tag) = etag.filter(|s| !s.trim().is_empty()) {
        req = req.set("If-None-Match", tag);
    }

    let resp = match req.call() {
        Ok(r) => r,
        Err(ureq::Error::Status(304, r)) => {
            let new_etag = r
                .header("etag")
                .map(ToString::to_string)
                .or_else(|| etag.map(ToString::to_string));
            return Ok(SubscriptionFetchOutcome::NotModified {
                transport,
                etag: new_etag,
            });
        }
        Err(ureq::Error::Status(code, _)) => {
            return Err(SubscriptionFetchError::HttpStatus { status: code });
        }
        Err(ureq::Error::Transport(t)) => {
            return Err(SubscriptionFetchError::Network {
                reason: t.kind().to_string(),
            });
        }
    };

    if resp.status() == 304 {
        return Ok(SubscriptionFetchOutcome::NotModified {
            transport,
            etag: resp
                .header("etag")
                .map(ToString::to_string)
                .or_else(|| etag.map(ToString::to_string)),
        });
    }

    let new_etag = resp.header("etag").map(ToString::to_string);
    let userinfo = resp
        .header("subscription-userinfo")
        .and_then(parse_subscription_userinfo);
    let update_interval_hours = resp
        .header("profile-update-interval")
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|&h| h > 0);

    let mut reader = resp.into_reader().take((MAX_SUBSCRIPTION_BYTES + 1) as u64);
    let mut buf = Vec::new();
    reader
        .read_to_end(&mut buf)
        .map_err(|e| SubscriptionFetchError::Network {
            reason: e.kind().to_string(),
        })?;
    if buf.len() > MAX_SUBSCRIPTION_BYTES {
        return Err(SubscriptionFetchError::PayloadTooLarge);
    }
    let body = String::from_utf8(buf).map_err(|_| SubscriptionFetchError::InvalidUtf8)?;
    Ok(SubscriptionFetchOutcome::Downloaded {
        transport,
        body,
        etag: new_etag,
        userinfo,
        update_interval_hours,
    })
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
    use std::thread;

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
                if req_text.contains("If-None-Match: \"v1\"") {
                    let resp = "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                } else {
                    let body = "vless://11111111-2222-3333-4444-555555555555@example.com:443#Node-1\n";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nSubscription-Userinfo: upload=100; download=200; total=1000; expire=1800000000\r\nProfile-Update-Interval: 12\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
        });

        let url = format!("http://127.0.0.1:{port}/sub");
        // Передаём неработающий порт прокси (1): проверяем авто-откат на прямой канал
        let first = fetch_subscription_auto(&url, None, Some(1)).expect("first fetch");
        match first {
            SubscriptionFetchOutcome::Downloaded {
                transport,
                body,
                etag,
                userinfo,
                update_interval_hours,
            } => {
                assert_eq!(transport, FetchTransportUsed::Direct);
                assert!(body.contains("vless://"));
                assert_eq!(etag.as_deref(), Some("\"v1\""));
                let ui = userinfo.expect("userinfo parsed");
                assert_eq!(ui.upload_bytes, 100);
                assert_eq!(ui.download_bytes, 200);
                assert_eq!(ui.total_bytes, 1000);
                assert_eq!(ui.expire_unix, Some(1800000000));
                assert_eq!(update_interval_hours, Some(12));
            }
            other => panic!("expected Downloaded, got {other:?}"),
        }

        // Повтор с тем же ETag -> 304 Not Modified
        let second = fetch_subscription_auto(&url, Some("\"v1\""), None).expect("second fetch");
        assert!(matches!(
            second,
            SubscriptionFetchOutcome::NotModified {
                transport: FetchTransportUsed::Direct,
                ..
            }
        ));

        server.join().unwrap();
    }
}
