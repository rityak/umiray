//! Скользящая история наблюдений и учёт бюджета трафика (`umiray-core::smart::history`).
//!
//! Гарантии (`docs/architecture/modules/smart.md`):
//! - ключ наблюдения включает поколение сети, ревизию узла, ID узла и цель пробы;
//! - скользящее окно строго ограничено тремя свежими попытками на цель;
//! - дублирующие и пришедшие не по порядку события дедуплицируются по номеру попытки `attempt`;
//! - результаты разных сервисов и контрольных передач никогда не смешиваются;
//! - смена поколения сети мгновенно делает прошлые наблюдения неактуальными.

use crate::smart::policy::{classify_observation, OBSERVATION_TTL_MS};
use crate::smart::types::{
    NetworkKind, NodeDescriptor, ProbeObservation, ProbeOutcome, ProbeTarget,
};
use std::collections::{BTreeMap, VecDeque};

const WINDOW_SIZE: usize = 3;
const ONE_HOUR_MS: u64 = 3_600_000;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct HistoryKey {
    network_gen: u64,
    node_id: String,
    node_revision: u64,
    target: ProbeTarget,
}

#[derive(Debug, Clone)]
pub struct StoredObservation {
    pub observed_at_ms: u64,
    pub outcome: ProbeOutcome,
    pub obs: ProbeObservation,
    cloudflare_download: bool,
}

/// Один последний результат на узел. Переживает смену VPN-сессии в процессе.
#[derive(Debug, Clone)]
struct Reputation {
    revision: u64,
    network: NetworkKind,
    at_ms: u64,
    ready: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ObservationHistory {
    entries: BTreeMap<HistoryKey, BTreeMap<u64, StoredObservation>>,
    reputation: BTreeMap<String, Reputation>,
    byte_ledger: VecDeque<(u64, u64)>,
    winner_ledger: VecDeque<(u64, u64)>,
}

impl ObservationHistory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Записывает наблюдение и учитывает фактически переданные байты в часовом бюджете.
    pub fn record(&mut self, obs: ProbeObservation, now_ms: u64) -> ProbeOutcome {
        self.store(obs, now_ms, true, true)
    }

    /// Проверка запуска уже вошла в бюджет до публикации VPN.
    pub(super) fn record_prepaid(&mut self, obs: ProbeObservation, now_ms: u64) {
        self.store(obs, now_ms, false, true);
    }

    /// Результат допуска пары может представлять тело Telegram.
    pub(super) fn record_pair_admission(
        &mut self,
        obs: ProbeObservation,
        now_ms: u64,
    ) -> ProbeOutcome {
        self.store(obs, now_ms, false, false)
    }

    fn store(
        &mut self,
        obs: ProbeObservation,
        now_ms: u64,
        charge: bool,
        use_download: bool,
    ) -> ProbeOutcome {
        let outcome = classify_observation(&obs);
        if outcome == ProbeOutcome::LocalFailure {
            return outcome;
        }
        let key = HistoryKey {
            network_gen: obs.network_gen,
            node_id: obs.node_id.clone(),
            node_revision: obs.node_revision,
            target: obs.target,
        };
        let trials = self.entries.entry(key).or_default();
        if let Some(previous) = trials.get(&obs.attempt) {
            return previous.outcome;
        }
        let target = obs.target;
        let bytes = obs.bytes_read as u64;
        trials.insert(
            obs.attempt,
            StoredObservation {
                observed_at_ms: now_ms,
                outcome,
                cloudflare_download: use_download,
                obs,
            },
        );
        // Оставляем только 3 последних номера попытки.
        while trials.len() > WINDOW_SIZE {
            if let Some(&oldest_attempt) = trials.keys().next() {
                trials.remove(&oldest_attempt);
            } else {
                break;
            }
        }
        if charge {
            self.record_probe_bytes(target, bytes, now_ms);
        }
        outcome
    }

    pub(super) fn record_reputation(
        &mut self,
        node_id: &str,
        revision: u64,
        network: NetworkKind,
        outcome: ProbeOutcome,
        now_ms: u64,
    ) {
        if outcome != ProbeOutcome::LocalFailure {
            self.reputation.insert(
                node_id.to_owned(),
                Reputation {
                    revision,
                    network,
                    at_ms: now_ms,
                    ready: outcome == ProbeOutcome::Ready,
                },
            );
        }
    }

    pub(super) fn reputation(
        &self,
        node: &NodeDescriptor,
        network: NetworkKind,
        now_ms: u64,
    ) -> Option<bool> {
        self.reputation
            .get(&node.id)
            .filter(|entry| entry.revision == node.revision && entry.network == network)
            .filter(|entry| now_ms.saturating_sub(entry.at_ms) <= OBSERVATION_TTL_MS)
            .map(|entry| entry.ready)
    }

    pub(super) fn retain_nodes(&mut self, nodes: &[NodeDescriptor]) {
        self.reputation.retain(|id, entry| {
            nodes
                .iter()
                .any(|node| node.compatible && node.id == *id && node.revision == entry.revision)
        });
        self.entries.retain(|key, _| {
            nodes.iter().any(|node| {
                node.compatible && node.id == key.node_id && node.revision == key.node_revision
            })
        });
    }

    pub(super) fn clear_samples(&mut self) {
        self.entries.clear();
    }

    /// Удаляет наблюдения старых поколений сети (например, при переходе Wi-Fi ↔ LTE).
    pub fn purge_before_network_gen(&mut self, current_network_gen: u64) {
        self.entries
            .retain(|k, _| k.network_gen == current_network_gen);
    }

    /// Возвращает до 3 свежих попыток (от самой новой к более ранней) для ключа.
    pub fn recent(
        &self,
        network_gen: u64,
        node_id: &str,
        node_revision: u64,
        target: ProbeTarget,
        now_ms: u64,
    ) -> Vec<&StoredObservation> {
        let key = HistoryKey {
            network_gen,
            node_id: node_id.to_string(),
            node_revision,
            target,
        };
        let Some(trials) = self.entries.get(&key) else {
            return Vec::new();
        };
        trials
            .values()
            .rev()
            .filter(|entry| now_ms.saturating_sub(entry.observed_at_ms) <= OBSERVATION_TTL_MS)
            .take(WINDOW_SIZE)
            .collect()
    }

    /// Последнее свежее наблюдение для узла и цели.
    pub fn latest(
        &self,
        network_gen: u64,
        node_id: &str,
        node_revision: u64,
        target: ProbeTarget,
        now_ms: u64,
    ) -> Option<&StoredObservation> {
        self.recent(network_gen, node_id, node_revision, target, now_ms)
            .into_iter()
            .next()
    }

    pub(super) fn has_cloudflare_download(
        &self,
        network_gen: u64,
        node: &NodeDescriptor,
        now_ms: u64,
    ) -> bool {
        [
            ProbeTarget::Transfer64K,
            ProbeTarget::Transfer256K,
            ProbeTarget::ExperimentCloudflare192K,
            ProbeTarget::VerifyActiveRoute,
            ProbeTarget::WinnerSpeed,
        ]
        .into_iter()
        .filter_map(|target| {
            self.recent(network_gen, &node.id, node.revision, target, now_ms)
                .into_iter()
                .find(|entry| entry.cloudflare_download)
        })
        .max_by_key(|entry| entry.obs.attempt)
        .is_some_and(|entry| {
            entry.obs.http_status == Some(200)
                && matches!(entry.outcome, ProbeOutcome::Ready | ProbeOutcome::Slow)
        })
    }

    /// Сколько байт служебных проб потрачено за последний скользящий час.
    pub fn bytes_spent_last_hour(&mut self, now_ms: u64) -> u64 {
        self.prune_byte_ledger(now_ms);
        self.byte_ledger
            .iter()
            .fold(0u64, |total, (_, bytes)| total.saturating_add(*bytes))
    }

    /// Проверяет, поместится ли проба указанного размера в часовой бюджет.
    pub fn can_spend_bytes(&mut self, bytes: u64, budget: u64, now_ms: u64) -> bool {
        self.bytes_spent_last_hour(now_ms).saturating_add(bytes) <= budget
    }

    pub(super) fn record_probe_bytes(&mut self, target: ProbeTarget, bytes: u64, now_ms: u64) {
        if target == ProbeTarget::WinnerSpeed {
            self.winner_ledger.push_back((now_ms, bytes));
            self.prune_byte_ledger(now_ms);
        } else {
            self.record_spent_bytes(bytes, now_ms);
        }
    }

    pub(super) fn winner_bytes_last_hour(&mut self, now_ms: u64) -> u64 {
        self.prune_byte_ledger(now_ms);
        self.winner_ledger
            .iter()
            .fold(0u64, |sum, (_, bytes)| sum.saturating_add(*bytes))
    }

    /// Учитывает произвольные служебные байты (например, проба, отклонённая как устаревшая).
    pub fn record_spent_bytes(&mut self, bytes: u64, now_ms: u64) {
        if bytes > 0 {
            self.byte_ledger.push_back((now_ms, bytes));
            self.prune_byte_ledger(now_ms);
        }
    }

    fn prune_byte_ledger(&mut self, now_ms: u64) {
        for ledger in [&mut self.byte_ledger, &mut self.winner_ledger] {
            while ledger
                .front()
                .is_some_and(|(ts, _)| now_ms.saturating_sub(*ts) > ONE_HOUR_MS)
            {
                ledger.pop_front();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smart::types::ServiceKind;

    #[test]
    fn cloudflare_download_expires_and_is_bound_to_node_revision_network_and_session() {
        let mut history = ObservationHistory::new();
        let node = NodeDescriptor {
            id: "a".into(),
            revision: 1,
            is_lte: false,
            compatible: true,
            is_ru: false,
        };
        let mut transfer = sample(1, "a", 1, ProbeTarget::Transfer64K, 700);
        history.record_prepaid(transfer.clone(), 100);
        assert!(history.has_cloudflare_download(1, &node, 100 + OBSERVATION_TTL_MS));
        assert!(!history.has_cloudflare_download(1, &node, 101 + OBSERVATION_TTL_MS));
        assert!(!history.has_cloudflare_download(2, &node, 100));
        assert!(!history.has_cloudflare_download(
            1,
            &NodeDescriptor {
                revision: 2,
                ..node.clone()
            },
            100,
        ));
        assert!(!history.has_cloudflare_download(
            1,
            &NodeDescriptor {
                id: "b".into(),
                ..node.clone()
            },
            100,
        ));
        transfer.attempt += 1;
        transfer.target = ProbeTarget::Transfer256K;
        transfer.target_bytes = transfer.target.expected_bytes();
        history.record(transfer, 101);
        assert!(!history.has_cloudflare_download(1, &node, 101));

        history.record(sample(1, "a", 3, ProbeTarget::Transfer64K, 700), 102);
        assert!(history.has_cloudflare_download(1, &node, 102));
        history.clear_samples();
        assert!(!history.has_cloudflare_download(1, &node, 102));
    }

    fn sample(
        net: u64,
        node: &str,
        attempt: u64,
        target: ProbeTarget,
        elapsed: u32,
    ) -> ProbeObservation {
        ProbeObservation {
            session_gen: 1,
            network_gen: net,
            run_id: 1,
            node_id: node.to_string(),
            node_revision: 1,
            attempt,
            target,
            verified: true,
            http_status: Some(200),
            bytes_read: target.expected_bytes(),
            target_bytes: target.expected_bytes(),
            tls_ms: Some(100),
            first_byte_ms: Some(200),
            repeat_first_byte_ms: None,
            bytes_16k_ms: Some(400),
            bytes_32k_ms: Some(600),
            body_window_bytes: None,
            body_window_us: None,
            elapsed_ms: elapsed,
            max_idle_ms: 50,
            failure_stage: None,
            failure_reason: None,
        }
    }

    #[test]
    fn deduplicates_replayed_attempts_and_caps_window_to_three() {
        let mut h = ObservationHistory::new();
        h.record(sample(1, "n1", 1, ProbeTarget::Transfer64K, 900), 1_000);
        // Replay attempt 1
        h.record(sample(1, "n1", 1, ProbeTarget::Transfer64K, 900), 1_500);
        assert_eq!(
            h.recent(1, "n1", 1, ProbeTarget::Transfer64K, 2_000).len(),
            1
        );

        // Out-of-order attempts 4, 2, 3 -> window keeps 2, 3, 4 (newest first)
        h.record(sample(1, "n1", 4, ProbeTarget::Transfer64K, 700), 2_000);
        h.record(sample(1, "n1", 2, ProbeTarget::Transfer64K, 1_100), 2_100);
        h.record(sample(1, "n1", 3, ProbeTarget::Transfer64K, 800), 2_200);
        let rec = h.recent(1, "n1", 1, ProbeTarget::Transfer64K, 3_000);
        assert_eq!(rec.len(), 3);
        assert_eq!(rec[0].obs.attempt, 4);
        assert_eq!(rec[1].obs.attempt, 3);
        assert_eq!(rec[2].obs.attempt, 2);
    }

    #[test]
    fn isolates_services_and_purges_old_network_generation() {
        let mut h = ObservationHistory::new();
        h.record(sample(1, "n1", 1, ProbeTarget::Transfer64K, 800), 1_000);
        h.record(
            sample(
                1,
                "n1",
                1,
                ProbeTarget::Service {
                    service: ServiceKind::Telegram,
                },
                1_200,
            ),
            1_100,
        );
        assert_eq!(
            h.recent(1, "n1", 1, ProbeTarget::Transfer64K, 2_000).len(),
            1
        );
        assert_eq!(
            h.recent(
                1,
                "n1",
                1,
                ProbeTarget::Service {
                    service: ServiceKind::Telegram
                },
                2_000
            )
            .len(),
            1
        );

        h.purge_before_network_gen(2);
        assert!(h
            .recent(1, "n1", 1, ProbeTarget::Transfer64K, 2_000)
            .is_empty());
        assert!(h
            .recent(2, "n1", 1, ProbeTarget::Transfer64K, 2_000)
            .is_empty());
    }
}
