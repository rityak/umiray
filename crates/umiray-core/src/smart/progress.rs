//! Экспериментальная оценка частичной деградации по суммарным счётчикам UID.
use super::types::TrafficCounters;

const ACTIVE_RX: u64 = 64 * 1024;
const BASELINE_AGE_MS: u64 = 60_000;
const REQUEST_TX: u64 = 512;

#[derive(Debug, Clone, Default)]
pub(super) struct PartialProgress {
    previous: Option<(u64, TrafficCounters)>,
    active_rx: Option<u64>,
    baseline: Option<(u64, u64)>,
    weak: [Option<(u64, bool)>; 4],
    reported: bool,
}

impl PartialProgress {
    pub(super) fn observe(&mut self, current: TrafficCounters, now_ms: u64) -> bool {
        let Some(sample) = current.progress.filter(|_| !current.device_idle) else {
            *self = Self::default();
            return false;
        };
        let previous = self.previous.replace((now_ms, current));
        let Some((
            delivered_at,
            previous @ TrafficCounters {
                progress: Some(before),
                ..
            },
        )) = previous
        else {
            return false;
        };
        let elapsed = sample.elapsed_ms.saturating_sub(before.elapsed_ms);
        if !(4_000..=7_000).contains(&elapsed)
            || !(4_000..=7_000).contains(&now_ms.saturating_sub(delivered_at))
            || before.probe_epoch != sample.probe_epoch
            || current.rx_bytes < previous.rx_bytes
            || current.tx_bytes < previous.tx_bytes
        {
            *self = Self {
                previous: Some((now_ms, current)),
                ..Self::default()
            };
            return false;
        }
        let rx = current.rx_bytes - previous.rx_bytes;
        let tx = current.tx_bytes - previous.tx_bytes;
        let rx_per_window = (rx.saturating_mul(5_000) / elapsed).max(u64::from(rx > 0));

        if rx_per_window >= ACTIVE_RX {
            if let Some(active_rx) = self.active_rx {
                self.baseline = Some((sample.elapsed_ms, active_rx.min(rx_per_window)));
            }
            self.active_rx = Some(rx_per_window);
        } else {
            self.active_rx = None;
        }

        if let Some((at, rate)) = self.baseline {
            if sample.elapsed_ms - at <= BASELINE_AGE_MS && rx_per_window <= rate / 8 {
                self.weak.rotate_left(1);
                self.weak[3] = Some((rx_per_window, tx >= REQUEST_TX));
                let requests = self
                    .weak
                    .iter()
                    .flatten()
                    .filter(|(_, request)| *request)
                    .count();
                if !self.reported
                    && self.weak[0].is_some()
                    && requests >= 3
                    // Без пауз нужна более сильная просадка во всех четырёх окнах.
                    && (self.weak.iter().flatten().any(|(rx, _)| *rx == 0)
                        || self.weak.iter().flatten().all(|(rx, _)| *rx <= rate / 32))
                    && self.weak.iter().flatten().any(|(rx, _)| *rx > 0)
                {
                    self.reported = true;
                    return true;
                }
                return false;
            }
        }
        self.weak = [None; 4];
        self.reported = false;
        false
    }
}


/// Пауза относится только к серии подозрений, опровергнутых проверкой того же выхода.
#[derive(Debug, Clone, Default)]
pub(super) struct HealthyRoute {
    next_check: u64,
    next_bulk: u64,
    confirmations: u8,
}

impl HealthyRoute {
    pub fn confirmed(&mut self, now: u64, bulk: bool) {
        let delay = match self.confirmations {
            0 => 60_000,
            1 => 120_000,
            _ => 300_000,
        };
        self.confirmations = self.confirmations.saturating_add(1);
        self.next_check = now.saturating_add(delay);
        if bulk {
            self.next_bulk = now.saturating_add(super::policy::OBSERVATION_TTL_MS);
        }
    }

    pub fn waiting(&self, now: u64) -> bool {
        now < self.next_check
    }

    pub fn bulk_is_fresh(&self, now: u64) -> bool {
        now < self.next_bulk
    }
}
