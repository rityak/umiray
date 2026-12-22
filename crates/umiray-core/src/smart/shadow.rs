//! Теневое сравнение старой эвристики (MobileAppV2 / UmiraySmartEngine до T-027) и нового модуля Smart
//! на одинаковых наблюдениях без повторной отправки проб и без переключения (T-027 п. 1 и 3).

use crate::smart::history::ObservationHistory;
use crate::smart::selection::{evaluate_node, rank_evaluations};
use crate::smart::types::{
    EffectiveCheckDepth, NodeDescriptor, ProbeObservation, ProbeOutcome, ProbeTarget, ServiceKind,
};
use serde::{Deserialize, Serialize};

/// Наблюдение одного кандидата в старом формате (ping + сервисы + "скорость"),
/// полученное из тех же самых замеров, что подаются в новый Smart.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegacyCandidateSnapshot {
    pub node_id: String,
    pub is_ru: bool,
    pub ping_ms: Option<u32>,
    pub services_passed: u8,
    pub services_total: u8,
    /// Старое округление скорости: при EOF >= 32 КиБ минимум 0.5 Мбит/с.
    pub legacy_speed_mbps: Option<f32>,
}

/// Результат сравнения выбора старого и нового алгоритма на одних и тех же наблюдениях.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowComparisonReport {
    pub legacy_startup_pick: Option<String>,
    pub legacy_background_pick: Option<String>,
    pub smart_pick: Option<String>,
    pub smart_admitted_count: usize,
    pub diverged_startup: bool,
    pub diverged_background: bool,
    pub legacy_false_admission: bool,
}

/// Воспроизводит прежний выбор `MobileAppV2.tsx` (строки 959–978 до T-027):
/// сохраняет узел при любом пинге или сервисе даже без завершённой передачи;
/// сортирует: не-RU -> servicesPassed -> legacy_speed_mbps (>1.5) -> ping.
pub fn legacy_startup_pick(candidates: &[LegacyCandidateSnapshot]) -> Option<String> {
    let mut alive: Vec<&LegacyCandidateSnapshot> = candidates
        .iter()
        .filter(|c| c.legacy_speed_mbps.is_some() || c.services_passed > 0 || c.ping_ms.is_some())
        .collect();
    if alive.is_empty() {
        return None;
    }
    alive.sort_by(|a, b| {
        let a_ru = u8::from(a.is_ru);
        let b_ru = u8::from(b.is_ru);
        a_ru.cmp(&b_ru)
            .then_with(|| b.services_passed.cmp(&a.services_passed))
            .then_with(|| {
                let asp = a.legacy_speed_mbps.unwrap_or(0.0);
                let bsp = b.legacy_speed_mbps.unwrap_or(0.0);
                if (bsp - asp).abs() > 1.5 {
                    bsp.total_cmp(&asp)
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .then_with(|| {
                a.ping_ms
                    .unwrap_or(99_999)
                    .cmp(&b.ping_ms.unwrap_or(99_999))
            })
            .then_with(|| a.node_id.cmp(&b.node_id))
    });
    Some(alive[0].node_id.clone())
}

/// Воспроизводит прежний фоновый выбор `UmiraySmartEngine.kt` (строки 880–910 до T-027):
/// требует `ping_ms.is_some()` и все сервисы `passed == total`, выбирает по
/// `passed * 10000 + (2000 - min(ping, 1900))` БЕЗ проверки контрольной загрузки при отборе.
pub fn legacy_background_pick(
    candidates: &[LegacyCandidateSnapshot],
    active_node_id: Option<&str>,
) -> Option<String> {
    let mut best: Option<(i64, String)> = None;
    for c in candidates {
        if active_node_id == Some(c.node_id.as_str()) {
            continue;
        }
        let Some(ping) = c.ping_ms else { continue };
        if c.services_total > 0 && c.services_passed < c.services_total {
            continue;
        }
        let score = (c.services_passed as i64) * 10_000 + (2_000 - (ping.min(1_900) as i64));
        if best.as_ref().is_none_or(|(bs, _)| score > *bs) {
            best = Some((score, c.node_id.clone()));
        }
    }
    best.map(|(_, id)| id)
}

/// Сравнивает решения старого и нового алгоритмов на общем наборе наблюдений БЕЗ смены выхода.
pub fn compare_shadow(
    nodes: &[NodeDescriptor],
    observations: &[ProbeObservation],
    legacy_snapshots: &[LegacyCandidateSnapshot],
    active_node_id: Option<&str>,
    network_gen: u64,
    depth: EffectiveCheckDepth,
    enabled_services: &[ServiceKind],
    now_ms: u64,
) -> ShadowComparisonReport {
    let mut history = ObservationHistory::new();
    for obs in observations {
        if obs.network_gen == network_gen {
            history.record(obs.clone(), now_ms);
        }
    }

    let mut evals: Vec<_> = nodes
        .iter()
        .filter(|n| n.compatible)
        .map(|n| evaluate_node(n, &history, network_gen, now_ms, enabled_services))
        .collect();
    rank_evaluations(&mut evals, depth);

    let admitted: Vec<_> = evals
        .iter()
        .filter(|e| e.is_admitted_for_startup(depth))
        .collect();
    let smart_pick = admitted.first().map(|e| e.node_id.clone());

    let leg_start = legacy_startup_pick(legacy_snapshots);
    let leg_bg = legacy_background_pick(legacy_snapshots, active_node_id);

    // Считаем ложным допуском случай, когда старый алгоритм выбрал узел,
    // у которого в реальных наблюдениях передача не завершена (Stalled / Incomplete / Invalid / нет 64К).
    let legacy_false_admission = leg_start.as_deref().is_some_and(|pick| {
        let has_valid_transfer = history
            .latest(
                network_gen,
                pick,
                nodes
                    .iter()
                    .find(|n| n.id == pick)
                    .map(|n| n.revision)
                    .unwrap_or(0),
                ProbeTarget::Transfer64K,
                now_ms,
            )
            .is_some_and(|e| matches!(e.outcome, ProbeOutcome::Ready | ProbeOutcome::Slow));
        !has_valid_transfer
    });

    ShadowComparisonReport {
        diverged_startup: leg_start != smart_pick,
        diverged_background: leg_bg != smart_pick,
        legacy_startup_pick: leg_start,
        legacy_background_pick: leg_bg,
        smart_pick,
        smart_admitted_count: admitted.len(),
        legacy_false_admission,
    }
}
