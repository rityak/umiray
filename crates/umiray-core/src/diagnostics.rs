//! Диагностика, ограниченный журнал событий, лимит параллельности пинга и проверка тихого TCP stall (T-010, D-016).

use crate::domain::EngineKind;
use crate::redaction::scrub_secrets;
use crate::verify::passes_stall_threshold;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

pub const DEFAULT_JOURNAL_CAPACITY: usize = 2000;
pub const DEFAULT_QUERY_LIMIT: usize = 50;
pub const MAX_QUERY_LIMIT: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

/// Структурированная запись диагностического журнала (без сырых секретов).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticEvent {
    pub id: u64,
    pub timestamp: u64,
    pub level: LogLevel,
    pub source: String,
    pub message: String,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub engine: Option<EngineKind>,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub group_id: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub route_action: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
}

/// Параметры целевой выборки диагностических событий (GUI / CLI / MCP, `diagnostics.md`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalQuery {
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub engine: Option<EngineKind>,
    #[serde(default)]
    pub levels: Vec<LogLevel>,
    #[serde(default)]
    pub since_ts: Option<u64>,
    #[serde(default)]
    pub limit: Option<usize>,
    /// Возвращать события со строго большим `id > cursor`.
    #[serde(default)]
    pub cursor: Option<u64>,
}

/// Страница результатов диагностического журнала с метаданными усечения и атрибуции.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalPage {
    pub events: Vec<DiagnosticEvent>,
    pub total_matched: usize,
    pub truncated: bool,
    pub unattributed_count: usize,
    pub next_cursor: Option<u64>,
}

/// Ограниченное кольцо диагностических событий с обязательной очисткой секретов на входе.
#[derive(Debug, Clone)]
pub struct EventJournal {
    capacity: usize,
    next_id: u64,
    entries: VecDeque<DiagnosticEvent>,
}

impl Default for EventJournal {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_JOURNAL_CAPACITY)
    }
}

impl EventJournal {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            next_id: 1,
            entries: VecDeque::new(),
        }
    }

    /// Добавляет событие в кольцо, предварительно маскируя все известные секреты.
    pub fn push_scrubbed(&mut self, mut event: DiagnosticEvent, known_secrets: &[&str]) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        event.id = id;
        event.message = scrub_secrets(&event.message, known_secrets);
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(event);
        id
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Выполняет фильтрованную постраничную выборку (не отправляет весь журнал целиком по умолчанию).
    pub fn query(&self, q: &JournalQuery) -> JournalPage {
        let limit = q
            .limit
            .unwrap_or(DEFAULT_QUERY_LIMIT)
            .clamp(1, MAX_QUERY_LIMIT);

        let domain_filter = q.domain.as_deref().map(|d| d.to_ascii_lowercase());
        let mut matched: Vec<DiagnosticEvent> = Vec::new();
        let mut unattributed_count = 0usize;

        for ev in &self.entries {
            if let Some(cursor) = q.cursor {
                if ev.id <= cursor {
                    continue;
                }
            }
            if let Some(since) = q.since_ts {
                if ev.timestamp < since {
                    continue;
                }
            }
            if !q.levels.is_empty() && !q.levels.contains(&ev.level) {
                continue;
            }
            if let Some(eng) = q.engine {
                if ev.engine != Some(eng) {
                    continue;
                }
            }
            if let Some(nid) = &q.node_id {
                if ev.node_id.as_deref() != Some(nid.as_str()) {
                    continue;
                }
            }
            if let Some(ref dom) = domain_filter {
                match &ev.domain {
                    Some(d) if d.to_ascii_lowercase().contains(dom.as_str()) => {}
                    _ => continue,
                }
            }
            if ev.node_id.is_none() && ev.domain.is_none() {
                unattributed_count += 1;
            }
            matched.push(ev.clone());
        }

        let total_matched = matched.len();
        let truncated = total_matched > limit;
        if truncated {
            matched.truncate(limit);
        }
        let next_cursor = if truncated {
            matched.last().map(|e| e.id)
        } else {
            None
        };

        JournalPage {
            events: matched,
            total_matched,
            truncated,
            unattributed_count,
            next_cursor,
        }
    }
}

/// Ограничитель параллельности TLS-рукопожатий для `nodes_ping` и фоновых проверок (D-016, S-008).
#[derive(Debug, Clone)]
pub struct PingRateLimiter {
    max_global: usize,
    max_per_sni: usize,
    active_global: usize,
    active_by_sni: BTreeMap<String, usize>,
}

impl Default for PingRateLimiter {
    fn default() -> Self {
        Self::new(8, 2)
    }
}

impl PingRateLimiter {
    pub fn new(max_global: usize, max_per_sni: usize) -> Self {
        Self {
            max_global: max_global.max(1),
            max_per_sni: max_per_sni.max(1),
            active_global: 0,
            active_by_sni: BTreeMap::new(),
        }
    }

    /// Пытается выделить слот под замер задержки для указанного SNI.
    pub fn try_acquire(&mut self, sni: &str) -> bool {
        if self.active_global >= self.max_global {
            return false;
        }
        let key = sni.to_ascii_lowercase();
        let current = self.active_by_sni.get(&key).copied().unwrap_or(0);
        if current >= self.max_per_sni {
            return false;
        }
        self.active_global += 1;
        self.active_by_sni.insert(key, current + 1);
        true
    }

    pub fn release(&mut self, sni: &str) {
        let key = sni.to_ascii_lowercase();
        if let Some(count) = self.active_by_sni.get_mut(&key) {
            if *count > 0 {
                *count -= 1;
                self.active_global = self.active_global.saturating_sub(1);
            }
            if *count == 0 {
                self.active_by_sni.remove(&key);
            }
        }
    }

    /// Экспоненциальный backoff (мс) при сбоях, ограниченный 30 секундами.
    pub fn backoff_ms(attempt: u32) -> u64 {
        let shift = attempt.min(6);
        (500u64 << shift).min(30_000)
    }
}

/// Результат проверки туннеля с контролем реального объёма передачи против тихого TCP stall (D-016).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelProbeResult {
    pub reachable: bool,
    pub transferred_bytes: usize,
    pub latency_ms: u64,
    pub detail: String,
}

impl TunnelProbeResult {
    /// Истинно только при успешном соединении И передаче >= 32 КиБ (ловит тихий stall на 15–20 КБ).
    pub fn passes_stall_check(&self) -> bool {
        self.reachable && passes_stall_threshold(self.transferred_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_scrubs_secrets_enforces_capacity_and_paginates_filters() {
        let mut journal = EventJournal::with_capacity(5);
        for i in 0..7 {
            journal.push_scrubbed(
                DiagnosticEvent {
                    id: 0,
                    timestamp: 1000 + i,
                    level: if i % 2 == 0 {
                        LogLevel::Error
                    } else {
                        LogLevel::Info
                    },
                    source: "core".to_string(),
                    message: format!("connect failed with uuid=SECRET-UUID-123 step={i}"),
                    code: Some("tls_err".to_string()),
                    engine: Some(EngineKind::SingBox),
                    node_id: Some("node-42".to_string()),
                    group_id: None,
                    domain: Some("example.com".to_string()),
                    route_action: None,
                    session_id: Some("sess-1".to_string()),
                },
                &["SECRET-UUID-123"],
            );
        }

        // Кольцо ограничено 5 записями
        assert_eq!(journal.len(), 5);

        let page1 = journal.query(&JournalQuery {
            domain: Some("example.com".to_string()),
            levels: vec![LogLevel::Error],
            limit: Some(1),
            ..JournalQuery::default()
        });
        assert_eq!(page1.events.len(), 1);
        assert!(page1.truncated);
        assert!(page1.next_cursor.is_some());
        assert!(!page1.events[0].message.contains("SECRET-UUID-123"));
        assert!(page1.events[0].message.contains("[REDACTED]"));

        let page2 = journal.query(&JournalQuery {
            domain: Some("example.com".to_string()),
            levels: vec![LogLevel::Error],
            limit: Some(10),
            cursor: page1.next_cursor,
            ..JournalQuery::default()
        });
        assert!(!page2.truncated);
        assert!(!page2.events.is_empty());
    }

    #[test]
    fn ping_rate_limiter_bounds_per_sni_and_global_handshakes() {
        let mut limiter = PingRateLimiter::new(3, 2);
        assert!(limiter.try_acquire("cdn.example.invalid"));
        assert!(limiter.try_acquire("cdn.example.invalid"));
        // 3-й одновременный handshake на тот же SNI отклоняется
        assert!(!limiter.try_acquire("CDN.EXAMPLE.INVALID"));
        // Другой SNI в пределах общего лимита (3) проходит
        assert!(limiter.try_acquire("other.example.invalid"));
        // 4-й глобальный отклоняется
        assert!(!limiter.try_acquire("third.example.invalid"));

        limiter.release("cdn.example.invalid");
        assert!(limiter.try_acquire("cdn.example.invalid"));
        assert_eq!(PingRateLimiter::backoff_ms(0), 500);
        assert_eq!(PingRateLimiter::backoff_ms(3), 4000);
    }

    #[test]
    fn tunnel_probe_rejects_silent_16kib_tcp_stall() {
        let stalled = TunnelProbeResult {
            reachable: true,
            transferred_bytes: 16 * 1024,
            latency_ms: 85,
            detail: "HTTP 200 header ok, stalled at 16 KiB".to_string(),
        };
        assert!(!stalled.passes_stall_check());

        let healthy = TunnelProbeResult {
            reachable: true,
            transferred_bytes: 64 * 1024,
            latency_ms: 120,
            detail: "64 KiB payload verified".to_string(),
        };
        assert!(healthy.passes_stall_check());
    }

    #[test]
    fn journal_supports_queries_over_200_and_caps_at_1000() {
        let mut journal = EventJournal::default();
        for i in 0..1200 {
            journal.push_scrubbed(
                DiagnosticEvent {
                    id: 0,
                    timestamp: 1000 + i,
                    level: LogLevel::Info,
                    source: "core".to_string(),
                    message: format!("event-{i}"),
                    code: None,
                    engine: None,
                    node_id: None,
                    group_id: None,
                    domain: None,
                    route_action: None,
                    session_id: None,
                },
                &[],
            );
        }
        assert_eq!(journal.len(), 1200);

        let page_500 = journal.query(&JournalQuery {
            limit: Some(500),
            ..JournalQuery::default()
        });
        assert_eq!(page_500.events.len(), 500);
        assert_eq!(page_500.total_matched, 1200);
        assert!(page_500.truncated);
        assert_eq!(page_500.next_cursor, Some(500));

        let page_1000 = journal.query(&JournalQuery {
            limit: Some(1500),
            ..JournalQuery::default()
        });
        assert_eq!(page_1000.events.len(), MAX_QUERY_LIMIT);
        assert_eq!(page_1000.total_matched, 1200);
        assert!(page_1000.truncated);
        assert_eq!(page_1000.next_cursor, Some(1000));
    }
}
