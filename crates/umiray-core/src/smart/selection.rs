//! Очерёдность кандидатов, условия допуска, ранжирование и выбор резерва (`umiray-core::smart::selection`).
//!
//! Единые правила для запуска из UI, повторного подбора и фонового восстановления:
//! - один пинг или частичный ответ НИКОГДА не дают допуска;
//! - для автоматической смены в фоне требуется >= 2 свежих `Ready` из последних 3 попыток,
//!   и последняя попытка должна быть `Ready`; оценка времени — медиана из 3 или худшая из 2 (`good[1]`);
//! - сервисные требования (в усиленном режиме) проверяются ДО ранжирования;
//! - при холодном запуске / ручном обновлении допускаются узлы с завершённой передачей (`Ready`,
//!   либо `Slow` только как медленный резерв, если нет `Ready`);
//! - география (не-RU приоритет) НИКОГДА не ставится выше подтверждённой работоспособности передачи.

use crate::smart::history::{ObservationHistory, StoredObservation};
use crate::smart::types::{
    EffectiveCheckDepth, NodeDescriptor, ProbeOutcome, ProbeTarget, ServiceKind, SmartNodeView,
};
use std::collections::BTreeSet;

/// Результат оценки узла по свежей истории.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeEvaluation {
    pub node_id: String,
    pub is_ru: bool,
    pub ping_ms: Option<u32>,
    pub speed_kbps: Option<u32>,
    pub transfer_64k_ready_count: u8,
    pub transfer_64k_slow_count: u8,
    pub transfer_64k_sample_count: u8,
    pub latest_64k_outcome: Option<ProbeOutcome>,
    /// Время полной передачи для сравнения: при 2+ Ready — `good[1]` (хуже из 2 или медиана из 3),
    /// при 1 Ready — `good[0]`, при Slow — лучшее Slow.
    pub transfer_64k_score_ms: Option<u32>,
    pub transfer_256k_outcome: Option<ProbeOutcome>,
    pub transfer_256k_ms: Option<u32>,
    pub services_passed: u8,
    pub services_total: u8,
    pub services_checked: u8,
    pub tg_ok: Option<bool>,
    pub yt_ok: Option<bool>,
    pub ig_ok: Option<bool>,
    pub openai_ok: Option<bool>,
    pub cf_ok: Option<bool>,
    pub cf_download_ok: bool,
}

impl NodeEvaluation {
    /// Допуск для автосмены в фоне (D-019 / S-010): >= 2 свежих `Ready` из 3, последний `Ready`,
    /// и в усиленном режиме не провалены обязательные проверенные сервисы и 256 КиБ.
    pub fn is_confirmed_for_failover(&self, depth: EffectiveCheckDepth) -> bool {
        if self.transfer_64k_ready_count < 2 || self.latest_64k_outcome != Some(ProbeOutcome::Ready)
        {
            return false;
        }
        if depth == EffectiveCheckDepth::Enhanced {
            if self.services_total > 0
                && self.services_checked > 0
                && self.services_passed < self.services_checked
            {
                return false;
            }
            if matches!(
                self.transfer_256k_outcome,
                Some(ProbeOutcome::Stalled | ProbeOutcome::Incomplete | ProbeOutcome::Invalid)
            ) {
                return false;
            }
        }
        true
    }

    /// Кандидат с 1 успешной передачей 64 КиБ, ожидающий 2-го независимого подтверждения.
    pub fn needs_confirmation(&self) -> bool {
        self.transfer_64k_ready_count == 1 && self.latest_64k_outcome == Some(ProbeOutcome::Ready)
    }

    /// Допуск для первичного выбора / ручного обновления:
    /// требуется завершённая контрольная передача (`Ready` или `Slow`),
    /// никогда не допускаются узлы только по пингу или с неполным/зависшим телом.
    pub fn is_admitted_for_startup(&self, depth: EffectiveCheckDepth) -> bool {
        let has_completed_64k = matches!(
            self.latest_64k_outcome,
            Some(ProbeOutcome::Ready | ProbeOutcome::Slow)
        );
        if !has_completed_64k {
            return false;
        }
        if depth == EffectiveCheckDepth::Enhanced
            && matches!(
                self.transfer_256k_outcome,
                Some(ProbeOutcome::Stalled | ProbeOutcome::Incomplete | ProbeOutcome::Invalid)
            )
        {
            return false;
        }
        true
    }

    pub fn to_view(&self, depth: EffectiveCheckDepth) -> SmartNodeView {
        SmartNodeView {
            repeat_first_byte_ms: None,
            node_id: self.node_id.clone(),
            ping_ms: self.ping_ms,
            transfer_64k_ms: self.transfer_64k_score_ms,
            transfer_256k_ms: self.transfer_256k_ms,
            speed_kbps: self.speed_kbps,
            winner_speed_kbps: None,
            last_outcome: self.latest_64k_outcome,
            ready_count: self.transfer_64k_ready_count,
            sample_count: self.transfer_64k_sample_count,
            services_passed: self.services_passed,
            services_total: self.services_total,
            tg_ok: self.tg_ok,
            yt_ok: self.yt_ok,
            ig_ok: self.ig_ok,
            openai_ok: self.openai_ok,
            cf_ok: self.cf_ok,
            cf_download_ok: self.cf_download_ok,
            admitted: self.is_admitted_for_startup(depth),
            finalist: false,
        }
    }
}

/// Строит очередь кандидатов на проверку.
///
/// Гарантии (`docs/architecture/modules/smart.md`):
/// - совместимые узлы; география влияет на порядок, все совместимые резервы остаются доступны;
/// - если задан `active_node_id` и `include_active == true`, начинаем с него + резервы;
/// - короткий пинг задаёт только очерёдность; при `keep_high_ping` узлы с высоким пингом не отбрасываются;
/// - всегда оставляется место для узла с неизвестным результатом пинга (чтобы отказ одного сайта не выкинул рабочий узел).
pub fn build_candidate_queue(
    nodes: &[NodeDescriptor],
    history: &ObservationHistory,
    network_gen: u64,
    now_ms: u64,
    active_node_id: Option<&str>,
    include_active: bool,
    keep_high_ping: bool,
    limit: usize,
    lte_policy: super::LteNodePolicy,
    network: super::NetworkKind,
) -> Vec<NodeDescriptor> {
    let mut seen = BTreeSet::new();
    let mut candidates: Vec<_> = nodes
        .iter()
        .filter(|n| super::smart_node_allowed(n, lte_policy, network) && seen.insert(&n.id))
        .filter(|n| include_active || active_node_id != Some(n.id.as_str()))
        .map(|n| {
            let recent_failure = history
                .latest(
                    network_gen,
                    &n.id,
                    n.revision,
                    ProbeTarget::Transfer64K,
                    now_ms,
                )
                .filter(|entry| !matches!(entry.outcome, ProbeOutcome::Ready | ProbeOutcome::Slow))
                .map(|entry| entry.observed_at_ms);
            let ping = history
                .latest(network_gen, &n.id, n.revision, ProbeTarget::Ping, now_ms)
                .filter(|entry| entry.outcome == ProbeOutcome::Ready)
                .map(|entry| entry.obs.elapsed_ms);
            (n, recent_failure, ping)
        })
        .collect();
    candidates.sort_by_key(|(node, failure, ping)| {
        (
            active_node_id != Some(node.id.as_str()),
            failure.is_some(),
            *failure,
            node.is_ru,
            !keep_high_ping && ping.is_some_and(|ms| ms > 1200),
            ping.unwrap_or(u32::MAX),
        )
    });
    let unknown = candidates
        .iter()
        .position(|(_, failure, ping)| failure.is_none() && ping.is_none());
    let active_first = candidates
        .first()
        .is_some_and(|(node, ..)| active_node_id == Some(node.id.as_str()));
    let unknown_position = if active_first && limit > 2 { 2 } else { 1 };
    if let Some(index) = unknown.filter(|&index| limit >= 2 && index > unknown_position) {
        let unknown = candidates.remove(index);
        candidates.insert(unknown_position, unknown);
    }

    candidates
        .into_iter()
        .take(limit)
        .map(|(node, ..)| node.clone())
        .collect()
}

/// Оценка короткого участка тела для интерфейса. В ранжировании по-прежнему
/// учитываем всю контрольную передачу, включая установление соединения.
pub(super) fn body_speed_kbps(entry: &StoredObservation) -> Option<u32> {
    let obs = &entry.obs;
    let bytes = obs.body_window_bytes?;
    let us = obs.body_window_us?;
    // Почти мгновенное чтение из буфера не даёт содержательной оценки канала.
    if !matches!(entry.outcome, ProbeOutcome::Ready | ProbeOutcome::Slow)
        || obs.bytes_read != obs.target.expected_bytes()
        || !(32_768..obs.bytes_read).contains(&bytes)
        || (obs.target == ProbeTarget::WinnerSpeed && bytes < obs.bytes_read - 16_384)
        || us < 1_000
        || us > (u64::from(obs.elapsed_ms) + 1) * 1_000
    {
        return None;
    }
    Some(((bytes as u64 * 8_000 + us / 2) / us) as u32)
}

/// Вычисляет агрегированную оценку узла из истории для текущего поколения сети.
pub fn evaluate_node(
    desc: &NodeDescriptor,
    history: &ObservationHistory,
    network_gen: u64,
    now_ms: u64,
    enabled_services: &[ServiceKind],
) -> NodeEvaluation {
    let ping_ms = history
        .latest(
            network_gen,
            &desc.id,
            desc.revision,
            ProbeTarget::Ping,
            now_ms,
        )
        .filter(|e| e.outcome == ProbeOutcome::Ready)
        .map(|e| e.obs.elapsed_ms);

    let recent_64k = history.recent(
        network_gen,
        &desc.id,
        desc.revision,
        ProbeTarget::Transfer64K,
        now_ms,
    );
    let latest_64k_outcome = recent_64k.first().map(|e| e.outcome);
    let ping_ms = ping_ms.or_else(|| {
        let run_id = recent_64k.first()?.obs.run_id;
        recent_64k
            .iter()
            .rev()
            .filter(|entry| entry.obs.run_id == run_id)
            .filter(|entry| matches!(entry.outcome, ProbeOutcome::Ready | ProbeOutcome::Slow))
            .find_map(|entry| entry.obs.first_byte_ms.filter(|ms| *ms > 0))
    });
    let mut ready_times: Vec<u32> = recent_64k
        .iter()
        .filter(|e| e.outcome == ProbeOutcome::Ready)
        .map(|e| e.obs.elapsed_ms)
        .collect();
    ready_times.sort_unstable();

    let mut slow_times: Vec<u32> = recent_64k
        .iter()
        .filter(|e| e.outcome == ProbeOutcome::Slow)
        .map(|e| e.obs.elapsed_ms)
        .collect();
    slow_times.sort_unstable();

    // По S-010: при 2 успехах — худший из 2 (`ready_times[1]`), при 3 — медиана (`ready_times[1]`).
    let transfer_64k_score_ms = if ready_times.len() >= 2 {
        Some(ready_times[1])
    } else if ready_times.len() == 1 {
        Some(ready_times[0])
    } else {
        slow_times.first().copied()
    };

    let latest_256k = history.latest(
        network_gen,
        &desc.id,
        desc.revision,
        ProbeTarget::Transfer256K,
        now_ms,
    );

    let speed_kbps = recent_64k.first().and_then(|&last| {
        let newest = latest_256k
            .filter(|e| e.obs.attempt > last.obs.attempt)
            .unwrap_or(last);
        body_speed_kbps(newest)
    });

    let mut services_passed = 0u8;
    let mut services_checked = 0u8;
    let mut tg_ok = None;
    let mut yt_ok = None;
    let mut ig_ok = None;
    let mut openai_ok = None;
    let mut cf_ok = None;

    let cf_download_ok = enabled_services.contains(&ServiceKind::Cloudflare)
        && history.has_cloudflare_download(network_gen, desc, now_ms);
    let mut services_total = 0;
    for &svc in enabled_services {
        if svc == ServiceKind::Cloudflare && cf_download_ok {
            continue;
        }
        let counts_for_ranking =
            svc != ServiceKind::Youtube || super::types::experiment_pair_variant().is_none();
        services_total += u8::from(counts_for_ranking);
        let res = history.latest(
            network_gen,
            &desc.id,
            desc.revision,
            ProbeTarget::Service { service: svc },
            now_ms,
        );
        let ok_opt = res.and_then(|e| {
            if matches!(e.outcome, ProbeOutcome::Ready | ProbeOutcome::Slow) {
                Some(true)
            } else if e.obs.http_status == Some(451)
                && e.obs.failure_reason.as_deref() == Some("http_451")
            {
                Some(false)
            } else {
                None
            }
        });
        if let Some(ok) = ok_opt.filter(|_| counts_for_ranking) {
            services_checked = services_checked.saturating_add(1);
            if ok {
                services_passed = services_passed.saturating_add(1);
            }
        }
        match svc {
            ServiceKind::Telegram => tg_ok = ok_opt,
            ServiceKind::Youtube => yt_ok = ok_opt,
            ServiceKind::Instagram => ig_ok = ok_opt,
            ServiceKind::OpenAi => openai_ok = ok_opt,
            ServiceKind::Cloudflare => cf_ok = ok_opt,
        }
    }

    NodeEvaluation {
        node_id: desc.id.clone(),
        is_ru: desc.is_ru,
        ping_ms,
        speed_kbps,
        transfer_64k_ready_count: ready_times.len() as u8,
        transfer_64k_slow_count: slow_times.len() as u8,
        transfer_64k_sample_count: recent_64k.len() as u8,
        latest_64k_outcome,
        transfer_64k_score_ms,
        transfer_256k_outcome: latest_256k.map(|e| e.outcome),
        transfer_256k_ms: latest_256k
            .filter(|e| matches!(e.outcome, ProbeOutcome::Ready | ProbeOutcome::Slow))
            .map(|e| e.obs.elapsed_ms),
        services_passed,
        services_total,
        services_checked,
        tg_ok,
        yt_ok,
        ig_ok,
        openai_ok,
        cf_ok,
        cf_download_ok,
    }
}

/// Единый ключ ранжирования (меньше — лучше):
/// 1. Допуск по завершённой передаче (`Ready` > `Slow` > не допущен);
/// 2. В усиленном режиме: отсутствие провала 256 КиБ и доля пройденных сервисов;
/// 3. Подтверждённость (>= 2 Ready > 1 Ready);
/// 4. Предпочтение не-RU среди равноценных по допуску узлов;
/// 5. Время передачи 64 КиБ (медиана / худший из 2), 256 КиБ и пинг.
pub fn rank_evaluations(evals: &mut [NodeEvaluation], depth: EffectiveCheckDepth) {
    evals.sort_by(|a, b| sort_key(a, depth).cmp(&sort_key(b, depth)));
}

fn sort_key(
    e: &NodeEvaluation,
    depth: EffectiveCheckDepth,
) -> (u8, u8, u8, u8, u8, u32, u32, u32, String) {
    let admitted = e.is_admitted_for_startup(depth);
    let tier = if !admitted {
        3u8
    } else if e.latest_64k_outcome == Some(ProbeOutcome::Ready) {
        0u8
    } else {
        1u8 // Slow fallback
    };

    let svc_penalty = if depth == EffectiveCheckDepth::Enhanced && e.services_total > 0 {
        e.services_checked.saturating_sub(e.services_passed)
    } else {
        0u8
    };

    let bulk_penalty = if depth == EffectiveCheckDepth::Enhanced {
        match e.transfer_256k_outcome {
            Some(ProbeOutcome::Ready) => 0u8,
            Some(ProbeOutcome::Slow) => 1u8,
            None => 2u8,
            Some(_) => 3u8,
        }
    } else {
        0u8
    };

    let confirm_tier =
        if e.transfer_64k_ready_count >= 2 && e.latest_64k_outcome == Some(ProbeOutcome::Ready) {
            0u8
        } else if e.transfer_64k_ready_count == 1 {
            1u8
        } else {
            2u8
        };

    let t64 = e.transfer_64k_score_ms.unwrap_or(u32::MAX);
    let t256 = e.transfer_256k_ms.unwrap_or(u32::MAX);
    let ru_tiebreak = if e.is_ru { 1u8 } else { 0u8 };
    let ping = e.ping_ms.unwrap_or(u32::MAX);

    (
        tier,
        svc_penalty,
        bulk_penalty,
        confirm_tier,
        ru_tiebreak,
        t64,
        t256,
        ping,
        e.node_id.clone(),
    )
}

/// Решение о смене резервного выхода при отказе текущего (согласовано с `S-010::decide`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailoverPick {
    Switch(String),
    Confirm(String),
    Backoff,
}

/// Выбирает лучший подтверждённый резерв (не равный `active_node_id`) или кандидата на 2-ю проверку.
pub fn pick_failover_candidate(
    evals: &[NodeEvaluation],
    active_node_id: Option<&str>,
    depth: EffectiveCheckDepth,
) -> FailoverPick {
    let mut confirmed: Vec<NodeEvaluation> = evals
        .iter()
        .filter(|e| active_node_id != Some(e.node_id.as_str()))
        .filter(|e| e.is_confirmed_for_failover(depth))
        .cloned()
        .collect();
    if !confirmed.is_empty() {
        rank_evaluations(&mut confirmed, depth);
        return FailoverPick::Switch(confirmed[0].node_id.clone());
    }

    let mut pending: Vec<NodeEvaluation> = evals
        .iter()
        .filter(|e| active_node_id != Some(e.node_id.as_str()))
        .filter(|e| e.needs_confirmation())
        .cloned()
        .collect();
    if !pending.is_empty() {
        rank_evaluations(&mut pending, depth);
        return FailoverPick::Confirm(pending[0].node_id.clone());
    }

    FailoverPick::Backoff
}
