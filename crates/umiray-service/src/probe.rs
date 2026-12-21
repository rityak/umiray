//! Живой HTTP-прокси зонд (`>= 32 КиБ` против тихого TCP stall, D-016, S-009)
//! и разбор строк журнала живых сетевых ядер (`Mihomo`/`Miray`/`sing-box`, S-008).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};
use umiray_core::diagnostics::{DiagnosticEvent, LogLevel};
use umiray_core::domain::EngineKind;
use umiray_core::verify::MIN_STALL_CHECK_BYTES;

/// Выполняет реальный HTTP-запрос через локальный `mixed_port` запущенного ядра (`127.0.0.1:<port>`),
/// измеряя фактический объём принятого тела ответа (`transferred_bytes`) с жёстким таймаутом чтения.
///
/// Если туннель/сервер замолкает после, например, 16 КиБ (тихий TCP stall), чтение завершается по таймауту
/// с `transferred_bytes < MIN_STALL_CHECK_BYTES` (`32 KiB`), что гарантирует `passes_stall_check() == false`.
pub fn probe_http_proxy_transfer(
    proxy_port: u16,
    target_host_port: &str,
    target_path: &str,
    io_timeout: Duration,
) -> umiray_core::diagnostics::TunnelProbeResult {
    let started = Instant::now();
    let proxy_addr = format!("127.0.0.1:{proxy_port}");
    let Ok(sock_addr) = proxy_addr.parse() else {
        return umiray_core::diagnostics::TunnelProbeResult {
            reachable: false,
            transferred_bytes: 0,
            latency_ms: 0,
            detail: format!("некорректный адрес прокси {proxy_addr}"),
        };
    };

    let mut stream = match TcpStream::connect_timeout(&sock_addr, io_timeout) {
        Ok(s) => s,
        Err(e) => {
            return umiray_core::diagnostics::TunnelProbeResult {
                reachable: false,
                transferred_bytes: 0,
                latency_ms: started.elapsed().as_millis() as u64,
                detail: format!("не удалось подключиться к mixed_port {proxy_port}: {e}"),
            };
        }
    };

    let _ = stream.set_read_timeout(Some(io_timeout));
    let _ = stream.set_write_timeout(Some(io_timeout));

    let path = if target_path.starts_with('/') {
        target_path.to_string()
    } else {
        format!("/{target_path}")
    };
    let req = format!(
        "GET http://{target_host_port}{path} HTTP/1.1\r\nHost: {target_host_port}\r\nConnection: close\r\nUser-Agent: umiray-probe/2.0\r\n\r\n"
    );
    if let Err(e) = stream.write_all(req.as_bytes()).and_then(|_| stream.flush()) {
        return umiray_core::diagnostics::TunnelProbeResult {
            reachable: false,
            transferred_bytes: 0,
            latency_ms: started.elapsed().as_millis() as u64,
            detail: format!("ошибка отправки запроса через mixed_port {proxy_port}: {e}"),
        };
    }

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut read_err: Option<String> = None;
    let max_read_bytes = MIN_STALL_CHECK_BYTES.saturating_mul(8);
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() >= max_read_bytes {
                    break;
                }
            }
            Err(e) => {
                read_err = Some(e.to_string());
                break;
            }
        }
    }

    let latency_ms = started.elapsed().as_millis() as u64;
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4);

    let (status_ok, body_bytes) = match header_end {
        Some(pos) => {
            let head = String::from_utf8_lossy(&raw[..pos]);
            let ok = head
                .lines()
                .next()
                .is_some_and(|l| l.contains(" 200 ") || l.ends_with(" 200"));
            (ok, raw.len().saturating_sub(pos))
        }
        None => (false, 0),
    };

    let reachable = status_ok && read_err.is_none();
    let detail = match (status_ok, read_err) {
        (true, None) => format!("HTTP 200 через mixed_port {proxy_port}: принято {body_bytes} Б"),
        (true, Some(e)) => format!(
            "обрыв/stall после HTTP 200 (принято {body_bytes} Б через mixed_port {proxy_port}): {e}"
        ),
        (false, Some(e)) => format!("ошибка чтения через mixed_port {proxy_port}: {e}"),
        (false, None) => format!("неожиданный HTTP-ответ через mixed_port {proxy_port}"),
    };

    umiray_core::diagnostics::TunnelProbeResult {
        reachable,
        transferred_bytes: body_bytes,
        latency_ms,
        detail,
    }
}

/// Разбирает строку stderr/stdout живого ядра (`Mihomo`/`Miray`/`sing-box`) в структурированное событие `DiagnosticEvent` (S-008).
pub fn parse_core_log_line(
    engine: EngineKind,
    timestamp: u64,
    raw_line: &str,
) -> DiagnosticEvent {
    let trimmed = raw_line.trim();
    let lower = trimmed.to_ascii_lowercase();
    let level = if lower.contains("level=error")
        || lower.contains("level=fatal")
        || lower.contains(" error ")
        || lower.contains(" fatal ")
        || lower.starts_with("error")
        || lower.starts_with("fatal")
    {
        LogLevel::Error
    } else if lower.contains("level=warning")
        || lower.contains("level=warn")
        || lower.contains(" warn ")
    {
        LogLevel::Warn
    } else if lower.contains("level=debug") || lower.contains(" debug ") {
        LogLevel::Debug
    } else {
        LogLevel::Info
    };

    // Пытаемся извлечь домен/маршрут из типичных строк Mihomo/sing-box (для подсчёта атрибуции S-008)
    let domain = extract_domain_token(trimmed);
    let route_action = if lower.contains("match") && lower.contains("direct")
        || lower.contains("outbound/direct")
    {
        Some("direct".to_string())
    } else if lower.contains("reject") || lower.contains("block") {
        Some("block".to_string())
    } else {
        None
    };

    DiagnosticEvent {
        id: 0,
        timestamp,
        level,
        source: format!("core:{engine:?}").to_ascii_lowercase(),
        message: trimmed.to_string(),
        code: Some("core_runtime_log".to_string()),
        engine: Some(engine),
        node_id: None,
        group_id: None,
        domain,
        route_action,
        session_id: None,
    }
}

fn extract_domain_token(line: &str) -> Option<String> {
    // Например: `to example.com:443` или `connection to 127.0.0.1:8080`
    for marker in ["to ", "--> ", "host="] {
        if let Some(idx) = line.find(marker) {
            let rest = &line[idx + marker.len()..];
            let token = rest
                .split(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == ',' || c == ']')
                .next()
                .unwrap_or_default();
            let host = token.split(':').next().unwrap_or_default().trim();
            if !host.is_empty() && (host.contains('.') || host == "localhost") {
                return Some(host.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mihomo_and_singbox_log_lines_with_level_and_domain_attribution() {
        let mh = parse_core_log_line(
            EngineKind::Mihomo,
            100,
            r#"time="2026-12-21T10:00:00+08:00" level=info msg="[TCP] 127.0.0.1:50000 --> example.com:443 match RuleSet using DIRECT""#,
        );
        assert_eq!(mh.level, LogLevel::Info);
        assert_eq!(mh.domain.as_deref(), Some("example.com"));
        assert_eq!(mh.route_action.as_deref(), Some("direct"));

        let sb = parse_core_log_line(
            EngineKind::SingBox,
            101,
            "ERROR[0002] outbound/direct[direct]: dial tcp to broken.invalid:443: i/o timeout",
        );
        assert_eq!(sb.level, LogLevel::Error);
        assert_eq!(sb.domain.as_deref(), Some("broken.invalid"));
        assert_eq!(sb.route_action.as_deref(), Some("direct"));
    }
}
