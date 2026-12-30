//! Теневой наблюдатель TUN-потоков. Состояние меняется по событиям, без таймеров и команд.

use super::{FlowTelemetrySample, PassiveObserverPhase, PassiveObserverView, ProbeOutcome};

const CONFIRM_AFTER_MS: u64 = 4_000;
const RECENT_PROGRESS_MS: u64 = 1_000;
const FAILED_DIAL_BURST: u32 = 3;
const CORRELATION_WINDOW_MS: u64 = 30_000;
const COOLDOWN_MS: u64 = 60_000;

#[derive(Debug, Clone, Copy, Default)]
enum State {
    #[default]
    Healthy,
    Suspect {
        payload_stalled_since_ms: Option<u64>,
        last_burst_ms: Option<u64>,
    },
    Detected {
        at_ms: u64,
        confirming: bool,
    },
}

#[derive(Debug, Clone, Default)]
pub(super) struct PassiveObserver {
    state: State,
    last_seen_ms: u64,
    last_progress_seq: Option<u64>,
    pending_correlation: Option<u64>,
    diagnostics: PassiveObserverView,
}

impl PassiveObserver {
    /// Новый контекст наблюдения. Итоговые счётчики остаются доступны для диагностики.
    pub(super) fn reset(&mut self) {
        self.state = State::Healthy;
        self.last_progress_seq = None;
        self.pending_correlation = None;
    }

    pub(super) fn view(&self, now_ms: u64) -> PassiveObserverView {
        let now_ms = now_ms.max(self.last_seen_ms);
        let phase = match self.state {
            State::Healthy => PassiveObserverPhase::Healthy,
            State::Suspect { .. } => PassiveObserverPhase::Suspect,
            State::Detected { at_ms, .. } if now_ms.saturating_sub(at_ms) >= COOLDOWN_MS => {
                PassiveObserverPhase::Healthy
            }
            State::Detected {
                at_ms,
                confirming: true,
                ..
            } if now_ms.saturating_sub(at_ms) <= CORRELATION_WINDOW_MS => {
                PassiveObserverPhase::Confirming
            }
            State::Detected { .. } => PassiveObserverPhase::Cooldown,
        };
        PassiveObserverView {
            phase,
            ..self.diagnostics.clone()
        }
    }

    pub(super) fn observe(
        &mut self,
        sample: FlowTelemetrySample,
        now_ms: u64,
        allow_detection: bool,
    ) {
        if now_ms < self.last_seen_ms {
            return;
        }
        self.advance_clock(now_ms);

        let progress_resumed = self
            .last_progress_seq
            .is_some_and(|previous| sample.payload_progress_seq > previous);
        self.last_progress_seq = self
            .last_progress_seq
            .max(Some(sample.payload_progress_seq));

        let stalled_payload = sample.active_user_flows > 0
            && sample.flows_without_progress > 0
            && sample
                .ms_since_last_progress
                .is_none_or(|age| age >= RECENT_PROGRESS_MS);
        let dial_burst = sample.failed_dials >= FAILED_DIAL_BURST;
        let demand_disappeared = sample.active_user_flows == 0
            && sample.flows_without_progress == 0
            && sample.failed_dials == 0;

        if let State::Detected {
            at_ms, confirming, ..
        } = &mut self.state
        {
            if now_ms.saturating_sub(*at_ms) < COOLDOWN_MS {
                *confirming = false;
                if allow_detection
                    && progress_resumed
                    && !demand_disappeared
                    && !stalled_payload
                    && !dial_burst
                {
                    self.resolve_detection(false);
                }
                return;
            }
            self.state = State::Healthy;
        }

        if !allow_detection || progress_resumed || (!stalled_payload && !dial_burst) {
            self.state = State::Healthy;
            return;
        }

        let (previous_stall_ms, previous_burst_ms) = match self.state {
            State::Suspect {
                payload_stalled_since_ms,
                last_burst_ms,
            } => (payload_stalled_since_ms, last_burst_ms),
            _ => (None, None),
        };
        let payload_stalled_since_ms =
            stalled_payload.then_some(previous_stall_ms.unwrap_or(now_ms));
        let sustained_stall =
            payload_stalled_since_ms.is_some_and(|since_ms| now_ms - since_ms >= CONFIRM_AFTER_MS);
        let repeated_burst = dial_burst
            && previous_burst_ms
                .is_some_and(|at_ms| (1..=CONFIRM_AFTER_MS).contains(&(now_ms - at_ms)));
        if sustained_stall || repeated_burst {
            let reason = if sustained_stall {
                "no_payload_progress"
            } else {
                "repeated_failed_dials"
            };
            self.diagnostics.shadow_detections =
                self.diagnostics.shadow_detections.saturating_add(1);
            self.diagnostics.last_detection_reason = Some(reason.into());
            self.state = State::Detected {
                at_ms: now_ms,
                confirming: true,
            };
            self.pending_correlation = Some(now_ms);
        } else {
            self.state = State::Suspect {
                payload_stalled_since_ms,
                last_burst_ms: dial_burst.then_some(now_ms),
            };
        }
    }

    /// Сопоставляет первое пригодное наблюдение по тому же рабочему выходу.
    pub(super) fn correlate_health(
        &mut self,
        outcome: ProbeOutcome,
        probe_issued_at_ms: u64,
        now_ms: u64,
    ) {
        self.advance_clock(now_ms.max(probe_issued_at_ms));
        if !self.pending_correlation.is_some_and(|detected_at_ms| {
            probe_issued_at_ms >= detected_at_ms
                && probe_issued_at_ms.saturating_sub(detected_at_ms) <= CORRELATION_WINDOW_MS
        }) {
            return;
        }
        match outcome {
            ProbeOutcome::Stalled => self.resolve_detection(true),
            ProbeOutcome::Ready => self.resolve_detection(false),
            ProbeOutcome::Slow
            | ProbeOutcome::Incomplete
            | ProbeOutcome::Invalid
            | ProbeOutcome::LocalFailure => {}
        }
    }

    pub(super) fn advance_clock(&mut self, now_ms: u64) {
        self.last_seen_ms = self.last_seen_ms.max(now_ms);
        if self.pending_correlation.is_some_and(|detected_at_ms| {
            self.last_seen_ms.saturating_sub(detected_at_ms) > CORRELATION_WINDOW_MS
        }) {
            self.pending_correlation = None;
        }
    }

    fn resolve_detection(&mut self, confirmed: bool) {
        let Some(at_ms) = self.pending_correlation.take() else {
            return;
        };
        let counter = if confirmed {
            &mut self.diagnostics.shadow_confirmed_stalls
        } else {
            &mut self.diagnostics.shadow_false_alarms
        };
        *counter = counter.saturating_add(1);
        self.state = State::Detected {
            at_ms,
            confirming: false,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IDLE: FlowTelemetrySample = FlowTelemetrySample {
        active_user_flows: 0,
        failed_dials: 0,
        flows_without_progress: 0,
        ms_since_last_progress: None,
        payload_progress_seq: 0,
    };
    const STALLED: FlowTelemetrySample = FlowTelemetrySample {
        active_user_flows: 1,
        flows_without_progress: 1,
        ..IDLE
    };
    const BURST: FlowTelemetrySample = FlowTelemetrySample {
        failed_dials: FAILED_DIAL_BURST,
        ..IDLE
    };

    #[test]
    fn idle_samples_never_raise_a_suspicion() {
        let mut observer = PassiveObserver::default();
        for now_ms in [0, CONFIRM_AFTER_MS, COOLDOWN_MS, u64::MAX] {
            observer.observe(IDLE, now_ms, true);
            assert_eq!(observer.view(now_ms), PassiveObserverView::default());
        }
    }

    #[test]
    fn persistent_stall_confirms_and_cools_down_without_a_timer() {
        let mut observer = PassiveObserver::default();
        observer.observe(STALLED, 100, true);
        assert_eq!(observer.view(100).phase, PassiveObserverPhase::Suspect);
        // Само течение времени не подтверждает зависание.
        assert_eq!(observer.view(4_099).phase, PassiveObserverPhase::Suspect);
        observer.observe(STALLED, 4_099, true);
        assert_eq!(observer.view(4_099).phase, PassiveObserverPhase::Suspect);
        observer.observe(STALLED, 4_100, true);
        let detection = observer.view(4_100);
        assert_eq!(detection.phase, PassiveObserverPhase::Confirming);
        assert!(detection.shadow_mode);
        assert_eq!(detection.shadow_detections, 1);
        assert_eq!(
            detection.last_detection_reason.as_deref(),
            Some("no_payload_progress")
        );

        observer.observe(STALLED, 4_101, true);
        assert_eq!(observer.view(4_101).phase, PassiveObserverPhase::Cooldown);
        observer.observe(STALLED, 64_099, true);
        assert_eq!(observer.view(64_099).shadow_detections, 1);
        assert_eq!(observer.view(64_100).phase, PassiveObserverPhase::Healthy);
        observer.observe(STALLED, 64_100, true);
        assert_eq!(observer.view(64_100).phase, PassiveObserverPhase::Suspect);
    }

    #[test]
    fn fresh_payload_resets_suspicion_and_only_resolves_a_detection_once() {
        let mut observer = PassiveObserver::default();
        for (now_ms, age, seq, phase) in [
            (100, 2_000, 1, PassiveObserverPhase::Suspect),
            (4_100, 0, 2, PassiveObserverPhase::Healthy),
            (6_100, 2_000, 2, PassiveObserverPhase::Suspect),
            (10_100, 6_000, 2, PassiveObserverPhase::Confirming),
            (10_101, 0, 3, PassiveObserverPhase::Cooldown),
        ] {
            observer.observe(
                FlowTelemetrySample {
                    ms_since_last_progress: Some(age),
                    payload_progress_seq: seq,
                    ..STALLED
                },
                now_ms,
                true,
            );
            assert_eq!(observer.view(now_ms).phase, phase);
        }
        let view = observer.view(10_101);
        assert_eq!(view.shadow_detections, 1);
        assert_eq!(view.shadow_false_alarms, 1);
        observer.correlate_health(ProbeOutcome::Stalled, 4_100, 10_102);
        assert_eq!(observer.view(10_102), view);
    }

    #[test]
    fn first_payload_progress_between_samples_resets_suspicion() {
        let mut observer = PassiveObserver::default();
        observer.observe(STALLED, 100, true);
        observer.observe(
            FlowTelemetrySample {
                ms_since_last_progress: Some(2_000),
                payload_progress_seq: 1,
                ..STALLED
            },
            4_100,
            true,
        );
        assert_eq!(observer.view(4_100), PassiveObserverView::default());
    }

    #[test]
    fn delivery_jitter_does_not_fake_payload_progress() {
        let mut observer = PassiveObserver::default();
        for (now_ms, age, phase) in [
            (1_000, 1_000, PassiveObserverPhase::Suspect),
            (5_001, 5_000, PassiveObserverPhase::Confirming),
            (9_002, 9_000, PassiveObserverPhase::Cooldown),
        ] {
            observer.observe(
                FlowTelemetrySample {
                    ms_since_last_progress: Some(age),
                    payload_progress_seq: 1,
                    ..STALLED
                },
                now_ms,
                true,
            );
            assert_eq!(observer.view(now_ms).phase, phase);
        }
        let view = observer.view(9_002);
        assert_eq!(view.shadow_detections, 1);
        assert_eq!(view.shadow_false_alarms, 0);
    }

    #[test]
    fn socket_close_keeps_correlation_open_for_an_active_probe() {
        let mut observer = PassiveObserver::default();
        observer.observe(STALLED, 100, true);
        observer.observe(STALLED, 4_100, true);
        observer.observe(STALLED, 4_101, true);
        observer.observe(IDLE, 4_102, true);
        let view = observer.view(4_102);
        assert_eq!(view.phase, PassiveObserverPhase::Cooldown);
        assert_eq!(view.shadow_false_alarms, 0);
        observer.correlate_health(ProbeOutcome::Stalled, 4_101, 9_101);
        assert_eq!(observer.view(9_101).shadow_confirmed_stalls, 1);
    }

    #[test]
    fn dial_bursts_need_two_distinct_recent_windows() {
        let mut observer = PassiveObserver::default();
        observer.observe(BURST, 100, true);
        observer.observe(BURST, 100, true);
        assert_eq!(observer.view(100).phase, PassiveObserverPhase::Suspect);
        observer.observe(IDLE, 200, true);
        assert_eq!(observer.view(200), PassiveObserverView::default());
        observer.observe(BURST, 400, true);
        observer.observe(BURST, 400 + CONFIRM_AFTER_MS + 1, true);
        assert_eq!(observer.view(4_401).phase, PassiveObserverPhase::Suspect);
        observer.observe(BURST, 4_399, true);
        assert_eq!(observer.view(4_401).phase, PassiveObserverPhase::Suspect);
        observer.observe(BURST, 4_402, true);
        let detection = observer.view(4_402);
        assert_eq!(detection.phase, PassiveObserverPhase::Confirming);
        assert_eq!(
            detection.last_detection_reason.as_deref(),
            Some("repeated_failed_dials")
        );
    }

    #[test]
    fn only_first_valid_health_result_inside_the_window_is_counted() {
        for (outcome, confirmed, false_alarms) in
            [(ProbeOutcome::Stalled, 1, 0), (ProbeOutcome::Ready, 0, 1)]
        {
            let mut observer = PassiveObserver::default();
            observer.observe(STALLED, 100, true);
            observer.observe(STALLED, 4_100, true);
            observer.correlate_health(ProbeOutcome::Ready, 4_099, 4_100);
            for ambiguous in [
                ProbeOutcome::LocalFailure,
                ProbeOutcome::Invalid,
                ProbeOutcome::Incomplete,
                ProbeOutcome::Slow,
            ] {
                observer.correlate_health(ambiguous, 4_100, 4_101);
            }
            assert_eq!(observer.view(4_101).phase, PassiveObserverPhase::Confirming);

            observer.correlate_health(outcome, 4_100, 34_100);
            let resolved = observer.view(34_100);
            assert_eq!(resolved.phase, PassiveObserverPhase::Cooldown);
            assert_eq!(resolved.shadow_confirmed_stalls, confirmed);
            assert_eq!(resolved.shadow_false_alarms, false_alarms);
            observer.correlate_health(ProbeOutcome::Ready, 4_100, 34_100);
            assert_eq!(observer.view(34_100), resolved);
        }
    }

    #[test]
    fn expiration_from_either_event_stream_is_permanent() {
        for expire_via_probe in [false, true] {
            let mut observer = PassiveObserver::default();
            observer.observe(STALLED, 100, true);
            observer.observe(STALLED, 4_100, true);
            if expire_via_probe {
                observer.correlate_health(ProbeOutcome::Invalid, 4_100, 34_101);
            } else {
                observer.observe(STALLED, 34_101, false);
            }
            assert!(observer.pending_correlation.is_none());
            observer.observe(
                FlowTelemetrySample {
                    payload_progress_seq: 1,
                    ..STALLED
                },
                34_100,
                true,
            );
            observer.correlate_health(ProbeOutcome::Stalled, 4_100, 34_100);
            let view = observer.view(34_100);
            assert_eq!(view.phase, PassiveObserverPhase::Cooldown);
            assert_eq!(view.shadow_confirmed_stalls, 0);
            assert_eq!(view.shadow_false_alarms, 0);
            assert_eq!(observer.last_progress_seq, Some(0));
        }
    }
}
