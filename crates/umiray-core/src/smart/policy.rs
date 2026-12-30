//! Политика глубины проверки, допусков, классификации и бюджетов (`umiray-core::smart::policy`).
//!
//! Определяет:
//! - вычисление фактической глубины (`Basic` vs `Enhanced`) по настройке и активной сети (D-019);
//! - границы разрешений (фоновые проверки, автосмена, ручной режим, наблюдатель прогресса);
//! - классификацию наблюдений (`Ready`, `Slow`, `Stalled`, `Incomplete`, `Invalid`, согласовано с S-010);
//! - лимиты трафика, таймауты, паузы и экспоненциальный backoff.

use crate::smart::types::{
    CheckDepthSetting, EffectiveCheckDepth, NetworkKind, NetworkState, ProbeObservation,
    ProbeOutcome, ProbeTarget, ServiceKind, SmartSettings,
};

/// Базовые пороги передачи (экспериментальные из S-010 / `docs/architecture/modules/smart.md`).
pub const TRANSFER_64K_BYTES: usize = 65_536;
pub const TRANSFER_256K_BYTES: usize = 262_144;

/// Порог штатного завершения контрольной передачи (`Ready`).
pub const READY_TRANSFER_64K_MS: u32 = 12_000;
pub const READY_TRANSFER_256K_MS: u32 = 18_000;
/// Предельный бюджет с однократным продлением для медленного канала (`Slow`).
pub const MAX_SLOW_TRANSFER_MS: u32 = 22_000;
pub const MAX_SLOW_256K_MS: u32 = 30_000;
/// Пауза без новых байтов при неполном теле, доказывающая остановку передачи (`Stalled`).
pub const STALL_IDLE_MS: u32 = 5_000;

/// Короткий пинг используется только для очерёдности.
pub const PING_TIMEOUT_MS: u32 = 4_200;
pub const SERVICE_TIMEOUT_MS: u32 = 12_000;

/// Пауза стабилизации после автоматической смены выхода (2 минуты).
pub const FAILOVER_COOLDOWN_MS: u64 = 120_000;
/// Базовая и максимальная пауза при массовом отказе (экспоненциальный backoff).
pub const BACKOFF_BASE_MS: u64 = 30_000;
pub const BACKOFF_MAX_MS: u64 = 300_000;

/// Срок актуальности наблюдений в окне истории (10 минут в пределах одного поколения сети).
pub const OBSERVATION_TTL_MS: u64 = 600_000;

/// Часовые бюджеты служебного трафика Smart (байты в скользящем окне 1 час).
pub const HOUR_BUDGET_BASIC_CELLULAR: u64 = 1_536 * 1024; // 1.5 МиБ/ч
pub const HOUR_BUDGET_ENHANCED_CELLULAR: u64 = 3_072 * 1024; // 3.0 МиБ/ч
pub const HOUR_BUDGET_BASIC_UNMETERED: u64 = 4_096 * 1024; // 4.0 МиБ/ч
pub const HOUR_BUDGET_ENHANCED_UNMETERED: u64 = 8_192 * 1024; // 8.0 МиБ/ч

/// Порог исходящих байт в интервале, указывающий на наличие активного запроса пользователя.
pub const ACTIVE_TX_PROGRESS_THRESHOLD_BYTES: u64 = 512;
/// Число последовательных интервалов с активным TX и нулевым RX до проверки подозреваемого зависания.
pub const STALL_WATCH_CONSECUTIVE_TICKS: u8 = 2;

/// Узел допускается в автоматические проверки только на разрешённом транспорте.
pub fn smart_node_allowed(
    node: &super::NodeDescriptor,
    policy: super::LteNodePolicy,
    network: NetworkKind,
) -> bool {
    use super::LteNodePolicy::*;
    node.compatible
        && (!node.is_lte
            || match policy {
                Off => true,
                CellularOnly => network == NetworkKind::Cellular,
                AlwaysExclude => false,
            })
}

/// Параметры текущей политики выполнения проб.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DepthPolicy {
    pub effective_depth: EffectiveCheckDepth,
    /// Максимум кандидатов для очереди на старте/ручном обновлении.
    pub max_startup_candidates: usize,
    /// Короткие HTTPS-пробы следующей группы могут идти вместе с одной передачей.
    pub ping_batch_size: usize,
    /// Пополнять очередь по одному ответу, не ожидая всю серию.
    pub stream_pings: bool,
    /// Максимум резервных кандидатов при фоновом восстановлении.
    pub max_background_reserves: usize,
    /// Разрешены ли дополнительные сервисные пробы.
    pub allow_service_probes: bool,
    /// Разрешена ли увеличенная контрольная загрузка 256 КиБ для финалиста.
    pub allow_256k_finalist: bool,
    /// Разрешён ли фоновый наблюдатель прогресса по счётчикам.
    pub allow_progress_watcher: bool,
    /// Часовой бюджет трафика служебных проб (байт).
    pub hourly_byte_budget: u64,
    pub emergency_reserve_bytes: u64,
    /// Максимум одновременных объёмных загрузок (на мобильной сети строго 1).
    pub max_concurrent_transfers: usize,
}

/// Вычисляет фактическую глубину проверки по настройке и типу активной сети (D-019).
///
/// - `Auto`: `Enhanced` ТОЛЬКО на `Cellular`; на `Wifi`, `Ethernet`, `Unknown`, `None` — `Basic`.
/// - `Always`: `Enhanced` для всех сетей с подключением (`Basic` при `None`, т.к. пробы не запускаются).
/// - `Off`: `Basic` для всех сетей.
pub fn effective_depth(setting: CheckDepthSetting, network: NetworkKind) -> EffectiveCheckDepth {
    match setting {
        CheckDepthSetting::Off => EffectiveCheckDepth::Basic,
        CheckDepthSetting::Auto => match network {
            NetworkKind::Cellular => EffectiveCheckDepth::Enhanced,
            NetworkKind::Wifi
            | NetworkKind::Ethernet
            | NetworkKind::Unknown
            | NetworkKind::None => EffectiveCheckDepth::Basic,
        },
        CheckDepthSetting::Always => match network {
            NetworkKind::None => EffectiveCheckDepth::Basic,
            NetworkKind::Cellular
            | NetworkKind::Wifi
            | NetworkKind::Ethernet
            | NetworkKind::Unknown => EffectiveCheckDepth::Enhanced,
        },
    }
}

/// Есть ли активная физическая сеть, через которую можно запускать пробы.
pub fn is_network_ready(network: &NetworkState) -> bool {
    network.kind != NetworkKind::None
}

/// Разрешены ли фоновые проверки (таймер / восстановление).
///
/// Гарантия D-019 / T-027: если пользователь выключил `auto_check_enabled`,
/// режим `CheckDepthSetting::Always` НИКОГДА не возобновляет фоновые проверки.
pub fn allows_background_checks(
    settings: &SmartSettings,
    network: &NetworkState,
    connected: bool,
    manual_mode: bool,
) -> bool {
    connected && !manual_mode && settings.auto_check_enabled && is_network_ready(network)
}

/// Разрешён ли наблюдатель прогресса по счётчикам трафика.
///
/// Работает ТОЛЬКО при `Enhanced` + включённых фоновых проверках + активном туннеле + не ручном режиме.
/// В базовом режиме ВСЕГДА `false`.
pub fn allows_progress_watcher(
    settings: &SmartSettings,
    network: &NetworkState,
    connected: bool,
    manual_mode: bool,
) -> bool {
    allows_background_checks(settings, network, connected, manual_mode)
        && effective_depth(settings.check_depth, network.kind) == EffectiveCheckDepth::Enhanced
}

/// Разрешено ли автоматическое переключение сервера в фоне.
pub fn allows_auto_switch(settings: &SmartSettings, manual_mode: bool) -> bool {
    !manual_mode && settings.auto_switch_enabled
}

/// Длинная проба разрешена только в Smart на проверенном безлимитном Wi-Fi.
pub(super) fn allows_winner_speed(network: &NetworkState, connected: bool, manual_mode: bool) -> bool {
    connected
        && !manual_mode
        && network.kind == NetworkKind::Wifi
        && network.validated
        && !network.metered
}

/// Вычисляет активную политику проб для текущей пары `(settings, network)`.
pub fn compute_policy(
    settings: &SmartSettings,
    network: &NetworkState,
    connected: bool,
    manual_mode: bool,
) -> DepthPolicy {
    let depth = effective_depth(settings.check_depth, network.kind);
    let is_metered_or_cell = network.metered || network.kind == NetworkKind::Cellular;
    let home_network =
        !is_metered_or_cell && matches!(network.kind, NetworkKind::Wifi | NetworkKind::Ethernet);
    let hourly_byte_budget = match (depth, is_metered_or_cell) {
        (EffectiveCheckDepth::Basic, true) => HOUR_BUDGET_BASIC_CELLULAR,
        (EffectiveCheckDepth::Enhanced, true) => HOUR_BUDGET_ENHANCED_CELLULAR,
        (EffectiveCheckDepth::Basic, false) => HOUR_BUDGET_BASIC_UNMETERED,
        (EffectiveCheckDepth::Enhanced, false) => HOUR_BUDGET_ENHANCED_UNMETERED,
    };
    let progress_watch = allows_progress_watcher(settings, network, connected, manual_mode);
    match depth {
        EffectiveCheckDepth::Basic => DepthPolicy {
            effective_depth: depth,
            max_startup_candidates: if is_metered_or_cell { 6 } else { 28 },
            ping_batch_size: if home_network {
                6
            } else if is_metered_or_cell {
                2
            } else {
                3
            },
            stream_pings: home_network,
            max_background_reserves: if is_metered_or_cell { 3 } else { 5 },
            allow_service_probes: !settings.services().enabled_services().is_empty(),
            allow_256k_finalist: false,
            allow_progress_watcher: false,
            hourly_byte_budget,
            emergency_reserve_bytes: 256 * 1024,
            max_concurrent_transfers: 1,
        },
        EffectiveCheckDepth::Enhanced => DepthPolicy {
            effective_depth: depth,
            max_startup_candidates: if is_metered_or_cell { 8 } else { 28 },
            ping_batch_size: 2,
            stream_pings: false,
            max_background_reserves: if is_metered_or_cell { 4 } else { 6 },
            allow_service_probes: !settings.services().enabled_services().is_empty(),
            allow_256k_finalist: true,
            allow_progress_watcher: progress_watch,
            hourly_byte_budget,
            emergency_reserve_bytes: 512 * 1024,
            max_concurrent_transfers: 1,
        },
    }
}

/// Классифицирует результат пробы по единым правилам (согласовано с S-010 `smart.rs`).
///
/// Гарантии:
/// - ошибки TLS, HTTP и маршрута дают `Invalid`, исчерпание дедлайна и короткое тело дают `Incomplete`;
/// - частичное тело с паузой `max_idle_ms >= 5000` -> `Stalled` (отличается от медленного прогресса!);
/// - неполное тело без длинной паузы или выход за предельный бюджет -> `Incomplete`;
/// - завершённая передача 64/256 КиБ дольше штатного порога, но в пределах продления -> `Slow`;
/// - короткий `Ping` никогда не классифицируется как достаточный для допуска передачи.
pub fn classify_observation(obs: &ProbeObservation) -> ProbeOutcome {
    if !obs.verified
        && obs.failure_reason.as_deref() == Some("budget_exceeded")
        && obs.bytes_read == 0
        && obs.http_status.is_none()
        && match obs.failure_stage.as_deref() {
            Some("select_outbound" | "local_proxy_connect") => true,
            // Старый исполнитель указывал нулевой размер для ожидания селектора.
            None | Some("unknown") => obs.target_bytes == 0,
            _ => false,
        }
    {
        return ProbeOutcome::LocalFailure;
    }
    if obs.elapsed_ms == 0
        || obs.max_idle_ms > obs.elapsed_ms
        || obs.target_bytes != obs.target.expected_bytes()
    {
        return ProbeOutcome::Invalid;
    }

    if !obs.verified {
        let short_body = obs.target.is_heavy_transfer()
            && matches!(obs.http_status, Some(200 | 206))
            && obs.bytes_read < obs.target.expected_bytes()
            && obs.failure_reason.as_deref().is_some_and(|reason| {
                reason.starts_with("eof_short_")
                    || reason.starts_with("body_length_")
                    || reason == "chunked_incomplete"
            });
        return if obs.failure_reason.as_deref() == Some("budget_exceeded") || short_body {
            ProbeOutcome::Incomplete
        } else {
            ProbeOutcome::Invalid
        };
    }

    if obs.target == ProbeTarget::Ping {
        return if obs.bytes_read != 0 || obs.failure_reason.is_some() {
            ProbeOutcome::Invalid
        } else if obs.elapsed_ms > PING_TIMEOUT_MS {
            ProbeOutcome::Incomplete
        } else {
            ProbeOutcome::Ready
        };
    }

    let expected = obs.target.expected_bytes();
    if expected == 0 {
        let status_ok = matches!(obs.http_status, Some(200..=299))
            || (obs.target
                == (ProbeTarget::Service {
                    service: ServiceKind::OpenAi,
                })
                && obs.http_status == Some(401))
            || (obs.target
                == (ProbeTarget::Service {
                    service: ServiceKind::Instagram,
                })
                && obs.http_status == Some(400));
        return if !status_ok || obs.bytes_read != 0 || obs.failure_reason.is_some() {
            ProbeOutcome::Invalid
        } else if obs.elapsed_ms > SERVICE_TIMEOUT_MS {
            ProbeOutcome::Incomplete
        } else {
            ProbeOutcome::Ready
        };
    }

    if !matches!(obs.http_status, Some(200 | 206)) || obs.bytes_read > expected {
        return ProbeOutcome::Invalid;
    }
    let (ready_ms, limit_ms) = if matches!(
        obs.target,
        ProbeTarget::Transfer256K | ProbeTarget::WinnerSpeed
    ) {
        (READY_TRANSFER_256K_MS, MAX_SLOW_256K_MS)
    } else {
        (READY_TRANSFER_64K_MS, MAX_SLOW_TRANSFER_MS)
    };

    if obs.bytes_read < expected && obs.max_idle_ms >= STALL_IDLE_MS {
        ProbeOutcome::Stalled
    } else if obs.bytes_read != expected || obs.elapsed_ms > limit_ms {
        ProbeOutcome::Incomplete
    } else if obs.failure_reason.is_some() {
        ProbeOutcome::Invalid
    } else if obs.elapsed_ms > ready_ms {
        ProbeOutcome::Slow
    } else {
        ProbeOutcome::Ready
    }
}

/// Вычисляет длительность экспоненциального backoff по числу последовательных неудачных циклов.
pub fn compute_backoff_ms(mass_failure_streak: u8) -> u64 {
    if mass_failure_streak == 0 {
        return 0;
    }
    let shift = (mass_failure_streak.saturating_sub(1)).min(4) as u32;
    BACKOFF_BASE_MS
        .saturating_mul(1u64 << shift)
        .min(BACKOFF_MAX_MS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn depth_matrix_covers_all_settings_and_networks() {
        // Auto: enhanced ONLY on cellular
        assert_eq!(
            effective_depth(CheckDepthSetting::Auto, NetworkKind::Cellular),
            EffectiveCheckDepth::Enhanced
        );
        for net in [
            NetworkKind::Wifi,
            NetworkKind::Ethernet,
            NetworkKind::Unknown,
            NetworkKind::None,
        ] {
            assert_eq!(
                effective_depth(CheckDepthSetting::Auto, net),
                EffectiveCheckDepth::Basic,
                "Auto on {net:?} must be Basic"
            );
        }

        // Always: enhanced on all connected networks, Basic when offline
        for net in [
            NetworkKind::Cellular,
            NetworkKind::Wifi,
            NetworkKind::Ethernet,
            NetworkKind::Unknown,
        ] {
            assert_eq!(
                effective_depth(CheckDepthSetting::Always, net),
                EffectiveCheckDepth::Enhanced
            );
        }
        assert_eq!(
            effective_depth(CheckDepthSetting::Always, NetworkKind::None),
            EffectiveCheckDepth::Basic
        );

        // Off: Basic everywhere
        for net in [
            NetworkKind::Cellular,
            NetworkKind::Wifi,
            NetworkKind::Ethernet,
            NetworkKind::Unknown,
            NetworkKind::None,
        ] {
            assert_eq!(
                effective_depth(CheckDepthSetting::Off, net),
                EffectiveCheckDepth::Basic
            );
        }
    }

    #[test]
    fn always_depth_never_resumes_disabled_background_checks_or_manual_mode() {
        let cell = NetworkState {
            kind: NetworkKind::Cellular,
            generation: 1,
            key: "cell:ccmni1:aaa".to_string(),
            validated: true,
            metered: true,
        };
        let settings = SmartSettings {
            check_depth: CheckDepthSetting::Always,
            auto_check_enabled: false,
            ..SmartSettings::default()
        };
        assert!(!allows_background_checks(&settings, &cell, true, false));
        assert!(!allows_progress_watcher(&settings, &cell, true, false));

        // Even with auto_check_enabled=true, manual_mode disables background checks and watcher
        let enabled = SmartSettings {
            check_depth: CheckDepthSetting::Always,
            auto_check_enabled: true,
            ..SmartSettings::default()
        };
        assert!(!allows_background_checks(&enabled, &cell, true, true));
        assert!(!allows_progress_watcher(&enabled, &cell, true, true));
        assert!(allows_progress_watcher(&enabled, &cell, true, false));

        // Basic depth (Auto on Wi-Fi) never enables progress watcher
        let wifi = NetworkState {
            kind: NetworkKind::Wifi,
            generation: 2,
            key: "wifi:wlan0:bbb".to_string(),
            validated: true,
            metered: false,
        };
        let auto_settings = SmartSettings {
            check_depth: CheckDepthSetting::Auto,
            auto_check_enabled: true,
            ..SmartSettings::default()
        };
        assert!(allows_background_checks(&auto_settings, &wifi, true, false));
        assert!(!allows_progress_watcher(&auto_settings, &wifi, true, false));
    }

    #[test]
    fn classification_distinguishes_stalled_incomplete_slow_ready_and_invalid() {
        let base = ProbeObservation {
            session_gen: 1,
            network_gen: 1,
            run_id: 1,
            node_id: "n1".to_string(),
            node_revision: 1,
            attempt: 1,
            target: ProbeTarget::Transfer64K,
            verified: true,
            http_status: Some(200),
            bytes_read: 65_536,
            target_bytes: 65_536,
            tls_ms: Some(150),
            first_byte_ms: Some(300),
            repeat_first_byte_ms: None,
            bytes_16k_ms: Some(500),
            bytes_32k_ms: Some(700),
            body_window_bytes: None,
            body_window_us: None,
            elapsed_ms: 1_000,
            max_idle_ms: 100,
            failure_stage: None,
            failure_reason: None,
        };
        assert_eq!(classify_observation(&base), ProbeOutcome::Ready);
        assert_eq!(
            classify_observation(&ProbeObservation {
                target_bytes: 1,
                bytes_read: 1,
                ..base.clone()
            }),
            ProbeOutcome::Invalid
        );
        assert_eq!(
            classify_observation(&ProbeObservation {
                http_status: Some(302),
                ..base.clone()
            }),
            ProbeOutcome::Invalid
        );
        assert_eq!(
            classify_observation(&ProbeObservation {
                verified: false,
                bytes_read: 32_768,
                elapsed_ms: MAX_SLOW_TRANSFER_MS,
                max_idle_ms: STALL_IDLE_MS,
                failure_reason: Some("budget_exceeded".into()),
                ..base.clone()
            }),
            ProbeOutcome::Incomplete
        );
        assert_eq!(
            classify_observation(&ProbeObservation {
                elapsed_ms: 14_562,
                ..base.clone()
            }),
            ProbeOutcome::Slow
        );
        assert_eq!(
            classify_observation(&ProbeObservation {
                bytes_read: 45_000,
                elapsed_ms: 22_000,
                max_idle_ms: 500,
                ..base.clone()
            }),
            ProbeOutcome::Incomplete
        );
        assert_eq!(
            classify_observation(&ProbeObservation {
                elapsed_ms: 22_001,
                ..base.clone()
            }),
            ProbeOutcome::Incomplete
        );
        for partial in [0, 16_384, 40_960] {
            assert_eq!(
                classify_observation(&ProbeObservation {
                    bytes_read: partial,
                    elapsed_ms: 6_000,
                    max_idle_ms: 5_000,
                    ..base.clone()
                }),
                ProbeOutcome::Stalled
            );
        }
        assert_eq!(
            classify_observation(&ProbeObservation {
                verified: false,
                ..base
            }),
            ProbeOutcome::Invalid
        );
    }

    #[test]
    fn instagram_graph_me_accepts_verified_400_and_rejects_error_statuses() {
        let base = ProbeObservation {
            session_gen: 1,
            network_gen: 1,
            run_id: 1,
            node_id: "n1".into(),
            node_revision: 1,
            attempt: 1,
            target: ProbeTarget::Service {
                service: ServiceKind::Instagram,
            },
            verified: true,
            http_status: Some(400),
            bytes_read: 0,
            target_bytes: 0,
            tls_ms: Some(100),
            first_byte_ms: Some(250),
            repeat_first_byte_ms: None,
            bytes_16k_ms: None,
            bytes_32k_ms: None,
            body_window_bytes: None,
            body_window_us: None,
            elapsed_ms: 550,
            max_idle_ms: 0,
            failure_stage: None,
            failure_reason: None,
        };
        assert_eq!(classify_observation(&base), ProbeOutcome::Ready);
        for bad in [302, 403, 429, 451] {
            assert_eq!(
                classify_observation(&ProbeObservation {
                    http_status: Some(bad),
                    ..base.clone()
                }),
                ProbeOutcome::Invalid,
                "status {bad} must be invalid"
            );
        }
    }
}
