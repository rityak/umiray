//! Самостоятельный модуль умного подбора серверов Umiray (`umiray-core::smart`, D-019, T-027).
//!
//! Подсистемы:
//! - [`policy`] — глубина проверки (`Auto`/`Always`/`Off`), классификация проб, права и бюджеты;
//! - [`history`] — скользящее окно из 3 свежих попыток на цель и учёт трафика;
//! - [`selection`] — очерёдность, допуск по полной передаче, сервисы и ранжирование;
//! - [`session`] — конечный автомат `SmartEngine`, подтверждение, откат и наблюдатель зависаний;
//! - `passive_observer` — теневое обнаружение зависаний по событиям TUN-потоков;
//! - [`shadow`] — теневое сравнение со старым выбором без переключения.

pub mod history;
pub mod lte_filter;
mod passive_observer;
pub mod policy;
mod progress;
pub mod selection;
pub mod session;
pub mod shadow;
pub mod types;

pub use lte_filter::{
    classify_lte_nodes, LteClassification, LteClassificationSource, LteNodeFilter, LteNodePolicy,
};
pub use policy::{
    allows_auto_switch, allows_background_checks, allows_progress_watcher, classify_observation,
    compute_policy, effective_depth, smart_node_allowed, DepthPolicy,
};
pub use session::SmartEngine;
pub use shadow::{compare_shadow, LegacyCandidateSnapshot, ShadowComparisonReport};
pub use types::{
    CheckDepthSetting, EffectiveCheckDepth, FlowTelemetrySample, NetworkKind, NetworkState,
    NodeDescriptor, PassiveObserverPhase, PassiveObserverView, ProbeObservation, ProbeOutcome,
    ProbeTarget, SelectionTrigger, ServiceCheckConfig, ServiceKind, SmartCommand,
    SmartDecisionSummary, SmartEvent, SmartNodeView, SmartSettings, SmartStateView,
    TrafficCounters, TrafficProgressSample,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn wifi_net(gen: u64) -> NetworkState {
        NetworkState {
            kind: NetworkKind::Wifi,
            generation: gen,
            key: format!("wifi:wlan0:g{gen}"),
            validated: true,
            metered: false,
        }
    }

    fn cell_net(gen: u64) -> NetworkState {
        NetworkState {
            kind: NetworkKind::Cellular,
            generation: gen,
            key: format!("cell:ccmni1:g{gen}"),
            validated: true,
            metered: true,
        }
    }

    fn eth_net(gen: u64) -> NetworkState {
        NetworkState {
            kind: NetworkKind::Ethernet,
            generation: gen,
            key: format!("eth:eth0:g{gen}"),
            validated: true,
            metered: false,
        }
    }

    fn node(id: &str) -> NodeDescriptor {
        NodeDescriptor {
            id: id.to_string(),
            revision: 1,
            is_ru: false,
            is_lte: false,
            compatible: true,
        }
    }

    fn obs_64k(
        session_gen: u64,
        net_gen: u64,
        run_id: u64,
        node_id: &str,
        attempt: u64,
        elapsed_ms: u32,
        bytes: usize,
        idle_ms: u32,
        verified: bool,
    ) -> ProbeObservation {
        ProbeObservation {
            session_gen,
            network_gen: net_gen,
            run_id,
            node_id: node_id.to_string(),
            node_revision: 1,
            attempt,
            target: ProbeTarget::Transfer64K,
            verified,
            http_status: if verified { Some(200) } else { Some(502) },
            bytes_read: bytes,
            target_bytes: 65_536,
            tls_ms: Some(120),
            first_byte_ms: Some(250),
            repeat_first_byte_ms: None,
            bytes_16k_ms: if bytes >= 16_384 { Some(400) } else { None },
            bytes_32k_ms: if bytes >= 32_768 { Some(600) } else { None },
            body_window_bytes: None,
            body_window_us: None,
            elapsed_ms,
            max_idle_ms: idle_ms,
            failure_stage: None,
            failure_reason: if verified && bytes == 65_536 {
                None
            } else {
                Some("failed".to_string())
            },
        }
    }

    #[test]
    fn settings_json_without_check_depth_defaults_to_auto_and_preserves_existing_fields() {
        let legacy_json = r#"{
            "auto_check_enabled": false,
            "interval_min": 15,
            "auto_switch_enabled": false,
            "keep_high_ping": false,
            "check_telegram": true,
            "check_youtube": false,
            "check_instagram": true,
            "check_openai": true,
            "check_cloudflare": false,
            "sub_auto_update_enabled": true,
            "sub_auto_update_hours": 12
        }"#;
        let parsed: SmartSettings = serde_json::from_str(legacy_json).expect("deserialize legacy");
        assert_eq!(parsed.check_depth, CheckDepthSetting::Auto);
        assert!(!parsed.auto_check_enabled);
        assert_eq!(parsed.interval_min, 15);
        assert!(!parsed.auto_switch_enabled);
        assert!(!parsed.keep_high_ping);
        assert!(parsed.check_telegram);
        assert!(!parsed.check_youtube);
        assert!(parsed.check_instagram);
        assert!(parsed.check_openai);
        assert_eq!(parsed.sub_auto_update_hours, 12);
    }

    #[test]
    fn network_transitions_update_depth_without_switching_and_standby_cell_stays_basic_on_wifi() {
        let mut engine = SmartEngine::new(SmartSettings::default());
        engine.handle_event(
            SmartEvent::SyncNodes {
                nodes: vec![node("n1"), node("n2")],
                active_node_id: Some("n1".to_string()),
                profile_revision: 5,
            },
            100,
        );
        engine.handle_event(
            SmartEvent::VpnConnected {
                session_gen: 1,
                active_node_id: Some("n1".to_string()),
                profile_revision: 5,
            },
            200,
        );

        // Active Wi-Fi (even if device has standby cellular): Basic, no progress watcher!
        let c1 = engine.handle_event(
            SmartEvent::NetworkChanged {
                network: wifi_net(1),
            },
            300,
        );
        assert_eq!(engine.effective_depth(), EffectiveCheckDepth::Basic);
        assert!(!c1
            .iter()
            .any(|c| matches!(c, SmartCommand::ApplyOutbound { .. })));
        assert!(!engine.state_view(300).progress_watch_enabled);

        // Switch to Cellular: Auto -> Enhanced + progress watcher enabled, NO switch!
        let c2 = engine.handle_event(
            SmartEvent::NetworkChanged {
                network: cell_net(2),
            },
            400,
        );
        assert_eq!(engine.effective_depth(), EffectiveCheckDepth::Enhanced);
        assert!(c2
            .iter()
            .any(|c| matches!(c, SmartCommand::UpdateProgressWatch { enabled: true })));
        assert!(!c2
            .iter()
            .any(|c| matches!(c, SmartCommand::ApplyOutbound { .. })));

        // Switch to Ethernet: Auto -> Basic + progress watcher disabled
        let c3 = engine.handle_event(
            SmartEvent::NetworkChanged {
                network: eth_net(3),
            },
            500,
        );
        assert_eq!(engine.effective_depth(), EffectiveCheckDepth::Basic);
        assert!(c3
            .iter()
            .any(|c| matches!(c, SmartCommand::UpdateProgressWatch { enabled: false })));

        // Loss of network: no probes allowed
        let c4 = engine.handle_event(
            SmartEvent::NetworkChanged {
                network: NetworkState::default(),
            },
            600,
        );
        assert!(!c4
            .iter()
            .any(|c| matches!(c, SmartCommand::RunProbe { .. })));
        let c5 = engine.handle_event(
            SmartEvent::StartSelection {
                trigger: SelectionTrigger::Startup,
            },
            700,
        );
        assert!(!c5
            .iter()
            .any(|c| matches!(c, SmartCommand::RunProbe { .. })));
        assert_eq!(
            engine.state_view(700).last_decision,
            SmartDecisionSummary::WaitForNetwork
        );
    }

    #[test]
    fn identical_events_produce_identical_decisions_and_manual_mode_never_switches() {
        let run_trace = |manual_mode: bool| {
            let mut e = SmartEngine::new(SmartSettings {
                check_depth: CheckDepthSetting::Off,
                ..SmartSettings::default()
            });
            e.handle_event(
                SmartEvent::SyncNodes {
                    nodes: vec![node("n1"), node("n2")],
                    active_node_id: Some("n1".to_string()),
                    profile_revision: 1,
                },
                100,
            );
            e.handle_event(
                SmartEvent::NetworkChanged {
                    network: wifi_net(1),
                },
                200,
            );
            e.handle_event(
                SmartEvent::VpnConnected {
                    session_gen: 1,
                    active_node_id: Some("n1".to_string()),
                    profile_revision: 1,
                },
                300,
            );
            e.handle_event(SmartEvent::ManualModeChanged { manual_mode }, 350);
            let cmds = e.handle_event(
                SmartEvent::StartSelection {
                    trigger: SelectionTrigger::BackgroundTick,
                },
                400,
            );
            (cmds, e.state_view(400))
        };

        let (c_a, s_a) = run_trace(false);
        let (c_b, s_b) = run_trace(false);
        assert_eq!(c_a, c_b);
        assert_eq!(s_a, s_b);

        let (c_man, s_man) = run_trace(true);
        assert!(c_man.is_empty());
        assert_eq!(s_man.active_node_id.as_deref(), Some("n1"));
    }

    #[test]
    fn basic_mode_has_no_progress_watcher_and_rejects_ping_only_or_stalled_partial_body() {
        let mut e = SmartEngine::new(SmartSettings {
            check_depth: CheckDepthSetting::Off,
            check_telegram: false,
            check_youtube: false,
            ..SmartSettings::default()
        });
        e.handle_event(
            SmartEvent::SyncNodes {
                nodes: vec![node("stalled"), node("healthy")],
                active_node_id: None,
                profile_revision: 2,
            },
            100,
        );
        e.handle_event(
            SmartEvent::NetworkChanged {
                network: cell_net(1),
            },
            200,
        );
        e.handle_event(
            SmartEvent::VpnConnected {
                session_gen: 1,
                active_node_id: None,
                profile_revision: 2,
            },
            300,
        );
        assert!(!e.state_view(300).progress_watch_enabled);

        // Traffic stall samples in Basic mode must NEVER trigger probes
        let _ = e.handle_event(
            SmartEvent::TrafficSample {
                counters: TrafficCounters {
                    rx_bytes: 0,
                    tx_bytes: 0,
                    active_connections: 2,
                    interactive: true,
                    device_idle: false,
                    progress: None,
                },
            },
            400,
        );
        let stall_cmds = e.handle_event(
            SmartEvent::TrafficSample {
                counters: TrafficCounters {
                    rx_bytes: 0,
                    tx_bytes: 4096,
                    active_connections: 2,
                    interactive: true,
                    device_idle: false,
                    progress: None,
                },
            },
            500,
        );
        assert!(stall_cmds.is_empty());

        // Start selection -> ping ordering -> transfer 64K
        let pings = e.handle_event(
            SmartEvent::StartSelection {
                trigger: SelectionTrigger::Startup,
            },
            1_000,
        );
        assert_eq!(pings.len(), 2);
        let mut next_cmds = Vec::new();
        for cmd in pings {
            if let SmartCommand::RunProbe {
                session_gen,
                network_gen,
                run_id,
                node_id,
                attempt,
                ..
            } = cmd
            {
                // Stalled node has FAST ping (20 ms), healthy node has slow ping (250 ms)
                let ping_ms = if node_id == "stalled" { 20 } else { 250 };
                let r = e.handle_event(
                    SmartEvent::ProbeResult {
                        observation: ProbeObservation {
                            session_gen,
                            network_gen,
                            run_id,
                            node_id,
                            node_revision: 1,
                            attempt,
                            target: ProbeTarget::Ping,
                            verified: true,
                            http_status: Some(204),
                            bytes_read: 0,
                            target_bytes: 0,
                            tls_ms: None,
                            first_byte_ms: Some(ping_ms),
                            repeat_first_byte_ms: None,
                            bytes_16k_ms: None,
                            bytes_32k_ms: None,
                            body_window_bytes: None,
                            body_window_us: None,
                            elapsed_ms: ping_ms,
                            max_idle_ms: 0,
                            failure_stage: None,
                            failure_reason: None,
                        },
                    },
                    1_200,
                );
                next_cmds.extend(r);
            }
        }
        // First transfer probe goes to "stalled" because it had faster ping
        let Some(SmartCommand::RunProbe {
            run_id,
            node_id,
            attempt,
            target,
            ..
        }) = next_cmds.first().cloned()
        else {
            panic!("expected transfer probe, got {next_cmds:?}");
        };
        assert_eq!(node_id, "stalled");
        assert_eq!(target, ProbeTarget::Transfer64K);

        // "stalled" stalls at 16 KiB (idle 5000ms) -> rejected! Next probe goes to "healthy".
        let after_stall = e.handle_event(
            SmartEvent::ProbeResult {
                observation: obs_64k(1, 1, run_id, "stalled", attempt, 6_000, 16_384, 5_000, true),
            },
            7_200,
        );
        let Some(SmartCommand::RunProbe {
            node_id: next_node,
            attempt: next_attempt,
            ..
        }) = after_stall.first().cloned()
        else {
            panic!("expected healthy probe, got {after_stall:?}");
        };
        assert_eq!(next_node, "healthy");

        let after_healthy = e.handle_event(
            SmartEvent::ProbeResult {
                observation: obs_64k(
                    1,
                    1,
                    run_id,
                    "healthy",
                    next_attempt,
                    1_100,
                    65_536,
                    50,
                    true,
                ),
            },
            8_300,
        );
        let [SmartCommand::RunProbe {
            node_id,
            attempt,
            target: ProbeTarget::Transfer64K,
            ..
        }] = after_healthy.as_slice()
        else {
            panic!("expected confirmation, got {after_healthy:?}");
        };
        assert_eq!(node_id, "healthy");
        let confirmed = e.handle_event(
            SmartEvent::ProbeResult {
                observation: obs_64k(1, 1, run_id, "healthy", *attempt, 1_100, 65_536, 50, true),
            },
            9_400,
        );
        assert!(matches!(confirmed.as_slice(),
            [SmartCommand::ApplyOutbound { node_id, .. }] if node_id == "healthy"));
    }

    #[test]
    fn enhanced_mode_ignores_idle_silence_and_verifies_stalled_active_transfer() {
        let mut e = SmartEngine::new(SmartSettings {
            check_depth: CheckDepthSetting::Auto,
            auto_check_enabled: true,
            auto_switch_enabled: true,
            ..SmartSettings::default()
        });
        e.handle_event(
            SmartEvent::SyncNodes {
                nodes: vec![node("n1"), node("n2")],
                active_node_id: Some("n1".to_string()),
                profile_revision: 10,
            },
            100,
        );
        e.handle_event(
            SmartEvent::NetworkChanged {
                network: cell_net(1),
            },
            200,
        );
        let conn_cmds = e.handle_event(
            SmartEvent::VpnConnected {
                session_gen: 1,
                active_node_id: Some("n1".to_string()),
                profile_revision: 10,
            },
            300,
        );
        assert!(conn_cmds
            .iter()
            .any(|c| matches!(c, SmartCommand::UpdateProgressWatch { enabled: true })));

        // Idle phone silence (tx=0, rx=0, active_connections=0) -> NEVER triggers probe!
        for t in 1..=5 {
            let cmds = e.handle_event(
                SmartEvent::TrafficSample {
                    counters: TrafficCounters {
                        rx_bytes: 10_000,
                        tx_bytes: 2_000,
                        active_connections: 0,
                        interactive: false,
                        device_idle: true,
                        progress: None,
                    },
                },
                1_000 * t,
            );
            assert!(cmds.is_empty(), "idle silence must not trigger probes");
        }

        // Active outgoing request (tx increases, rx=0) across 2 intervals -> checks current node BEFORE switching!
        let _ = e.handle_event(
            SmartEvent::TrafficSample {
                counters: TrafficCounters {
                    rx_bytes: 10_000,
                    tx_bytes: 3_000,
                    active_connections: 2,
                    interactive: true,
                    device_idle: false,
                    progress: None,
                },
            },
            10_000,
        );
        let c_stall = e.handle_event(
            SmartEvent::TrafficSample {
                counters: TrafficCounters {
                    rx_bytes: 10_000,
                    tx_bytes: 5_000,
                    active_connections: 2,
                    interactive: true,
                    device_idle: false,
                    progress: None,
                },
            },
            15_000,
        );
        assert!(
            c_stall.iter().any(|c| matches!(
                c,
                SmartCommand::RunProbe {
                    node_id,
                    target: ProbeTarget::Transfer64K,
                    ..
                } if node_id == "n1"
            )),
            "stall watch must probe active node n1 first, got {c_stall:?}"
        );
        assert!(!c_stall
            .iter()
            .any(|c| matches!(c, SmartCommand::ApplyOutbound { .. })));
    }

    #[test]
    fn passive_watch_repeats_without_pending_probes_and_preserves_selection() {
        let settings = SmartSettings {
            check_depth: CheckDepthSetting::Always,
            ..SmartSettings::default()
        };
        let mut passive = SmartEngine::new(settings.clone());
        passive.observe_stalls_only = true;
        let mut standard = SmartEngine::new(settings);
        for (now, event) in [
            (
                100,
                SmartEvent::SyncNodes {
                    nodes: vec![node("n1"), node("n2")],
                    active_node_id: Some("n1".into()),
                    profile_revision: 10,
                },
            ),
            (
                200,
                SmartEvent::NetworkChanged {
                    network: cell_net(1),
                },
            ),
            (
                300,
                SmartEvent::VpnConnected {
                    session_gen: 1,
                    active_node_id: Some("n1".into()),
                    profile_revision: 10,
                },
            ),
            (
                400,
                SmartEvent::StartSelection {
                    trigger: SelectionTrigger::Startup,
                },
            ),
            (
                500,
                SmartEvent::ManualNodeSelected {
                    node_id: "n2".into(),
                    profile_revision: 11,
                },
            ),
        ] {
            assert_eq!(
                passive.handle_event(event.clone(), now),
                standard.handle_event(event, now)
            );
        }
        let (mut now, mut rx, mut tx) = (500, 0, 0);
        let mut sample = |delta_rx| {
            now += 5_000;
            rx += delta_rx;
            tx += 900;
            (
                SmartEvent::TrafficSample {
                    counters: TrafficCounters {
                        rx_bytes: rx,
                        tx_bytes: tx,
                        interactive: true,
                        device_idle: false,
                        active_connections: 2,
                        progress: Some(TrafficProgressSample {
                            elapsed_ms: now,
                            probe_epoch: 0,
                            session_gen: 1,
                            network_gen: 1,
                        }),
                    },
                },
                now,
            )
        };

        for _ in 0..4 {
            let mut observed = 0;
            for delta_rx in [80_000, 80_000, 80_000, 0, 0, 2048, 0, 1024, 0, 0, 0] {
                let (event, at) = sample(delta_rx);
                for cmd in passive.handle_event(event, at) {
                    assert_eq!(cmd, SmartCommand::PartialDegradationObserved);
                    observed += 1;
                }
                assert!(passive.handle_event(SmartEvent::Tick, at + 1).is_empty());
                assert_eq!(passive.state_view(at), standard.state_view(at));
                assert!(passive.state_view(at).progress_watch_enabled);
            }
            assert_eq!(observed, 1);
        }

        for event in [
            SmartEvent::NetworkChanged {
                network: wifi_net(2),
            },
            SmartEvent::StartSelection {
                trigger: SelectionTrigger::ManualRefresh,
            },
            SmartEvent::NetworkChanged {
                network: cell_net(3),
            },
            SmartEvent::StartSelection {
                trigger: SelectionTrigger::InitialVerifyFailed,
            },
        ] {
            now += 100;
            assert_eq!(
                passive.handle_event(event.clone(), now),
                standard.handle_event(event, now)
            );
            assert_eq!(passive.state_view(now), standard.state_view(now));
        }
    }

    #[test]
    fn post_switch_verify_failure_and_revision_conflict_trigger_rollback() {
        let mut e = SmartEngine::new(SmartSettings {
            check_depth: CheckDepthSetting::Off,
            ..SmartSettings::default()
        });
        e.handle_event(
            SmartEvent::SyncNodes {
                nodes: vec![node("n1"), node("n2")],
                active_node_id: Some("n1".to_string()),
                profile_revision: 7,
            },
            100,
        );
        e.handle_event(
            SmartEvent::NetworkChanged {
                network: wifi_net(1),
            },
            200,
        );
        e.handle_event(
            SmartEvent::VpnConnected {
                session_gen: 1,
                active_node_id: Some("n1".to_string()),
                profile_revision: 7,
            },
            300,
        );

        // Background check: n1 fails twice, n2 passes twice -> switches to n2 -> persist conflicts -> rollback to n1!
        let c1 = e.handle_event(
            SmartEvent::StartSelection {
                trigger: SelectionTrigger::BackgroundTick,
            },
            1_000,
        );
        let SmartCommand::RunProbe {
            run_id: r1,
            attempt: a1,
            ..
        } = c1[0]
        else {
            panic!();
        };
        // 1st failure of n1 -> Keep
        let _ = e.handle_event(
            SmartEvent::ProbeResult {
                observation: obs_64k(1, 1, r1, "n1", a1, 6_000, 16_384, 5_000, true),
            },
            2_000,
        );
        assert_eq!(e.state_view(2_000).consecutive_active_failures, 1);

        // 2nd background tick: n1 fails again -> probes reserve n2
        let c2 = e.handle_event(
            SmartEvent::StartSelection {
                trigger: SelectionTrigger::BackgroundTick,
            },
            10_000,
        );
        let SmartCommand::RunProbe {
            run_id: r2,
            attempt: a2,
            ..
        } = c2[0]
        else {
            panic!();
        };
        let c_res1 = e.handle_event(
            SmartEvent::ProbeResult {
                observation: obs_64k(1, 1, r2, "n1", a2, 6_000, 0, 5_000, true),
            },
            11_000,
        );
        let SmartCommand::RunProbe {
            node_id: res_id,
            attempt: a3,
            ..
        } = c_res1[0].clone()
        else {
            panic!("expected reserve probe, got {c_res1:?}");
        };
        assert_eq!(res_id, "n2");

        // n2 1st success -> must confirm with 2nd probe!
        let c_conf = e.handle_event(
            SmartEvent::ProbeResult {
                observation: obs_64k(1, 1, r2, "n2", a3, 900, 65_536, 40, true),
            },
            12_000,
        );
        let SmartCommand::RunProbe {
            node_id: conf_id,
            attempt: a4,
            ..
        } = c_conf[0].clone()
        else {
            panic!("expected 2nd confirmation probe, got {c_conf:?}");
        };
        assert_eq!(conf_id, "n2");

        // n2 2nd success -> ApplyOutbound
        let c_apply = e.handle_event(
            SmartEvent::ProbeResult {
                observation: obs_64k(1, 1, r2, "n2", a4, 950, 65_536, 40, true),
            },
            13_000,
        );
        assert!(c_apply
            .iter()
            .any(|c| matches!(c, SmartCommand::ApplyOutbound { node_id, .. } if node_id == "n2")));

        // Apply succeeds -> VerifyActiveRoute
        let c_ver = e.handle_event(
            SmartEvent::SwitchApplied {
                run_id: r2,
                node_id: "n2".to_string(),
                success: true,
                error: None,
            },
            13_500,
        );
        let SmartCommand::VerifyActiveRoute { attempt: a5, .. } = c_ver[0] else {
            panic!("expected VerifyActiveRoute");
        };

        // Verify succeeds -> PersistSelectedNode(expected_revision=7)
        let c_pers = e.handle_event(
            SmartEvent::PostSwitchVerifyResult {
                run_id: r2,
                node_id: "n2".to_string(),
                observation: ProbeObservation {
                    target: ProbeTarget::VerifyActiveRoute,
                    ..obs_64k(1, 1, r2, "n2", a5, 850, 65_536, 40, true)
                },
            },
            14_500,
        );
        assert!(c_pers.iter().any(|c| matches!(
            c,
            SmartCommand::PersistSelectedNode {
                node_id,
                expected_revision: 7,
                ..
            } if node_id == "n2"
        )));

        // Revision conflict -> RollbackOutbound to n1!
        let c_rb = e.handle_event(
            SmartEvent::PersistResult {
                run_id: r2,
                node_id: "n2".to_string(),
                new_revision: None,
                success: false,
                revision_conflict: true,
                error: Some("конфликт ревизий".to_string()),
            },
            15_000,
        );
        assert!(c_rb.iter().any(
            |c| matches!(c, SmartCommand::RollbackOutbound { to_node_id, .. } if to_node_id == "n1")
        ));

        let _ = e.handle_event(
            SmartEvent::RollbackResult {
                run_id: r2,
                restored_node_id: Some("n1".to_string()),
                success: true,
                error: None,
            },
            15_500,
        );
        assert_eq!(e.state_view(15_500).active_node_id.as_deref(), Some("n1"));
        assert!(matches!(
            e.state_view(15_500).last_decision,
            SmartDecisionSummary::RolledBack { .. }
        ));
    }

    #[test]
    fn depth_change_mid_probe_cancels_and_drops_stale_results() {
        let mut e = SmartEngine::new(SmartSettings {
            check_depth: CheckDepthSetting::Always,
            ..SmartSettings::default()
        });
        e.handle_event(
            SmartEvent::SyncNodes {
                nodes: vec![node("n1"), node("n2")],
                active_node_id: Some("n1".to_string()),
                profile_revision: 1,
            },
            100,
        );
        e.handle_event(
            SmartEvent::NetworkChanged {
                network: wifi_net(1),
            },
            200,
        );
        e.handle_event(
            SmartEvent::VpnConnected {
                session_gen: 1,
                active_node_id: Some("n1".to_string()),
                profile_revision: 1,
            },
            300,
        );

        let start = e.handle_event(
            SmartEvent::StartSelection {
                trigger: SelectionTrigger::Startup,
            },
            400,
        );
        let SmartCommand::RunProbe {
            run_id, attempt, ..
        } = start[0]
        else {
            panic!();
        };

        // User switches check_depth from Always -> Off mid-probe!
        let change = e.handle_event(
            SmartEvent::UpdateSettings {
                settings: SmartSettings {
                    check_depth: CheckDepthSetting::Off,
                    ..SmartSettings::default()
                },
            },
            500,
        );
        assert!(change.iter().any(
            |c| matches!(c, SmartCommand::CancelInflightProbes { run_id: r, .. } if *r == run_id)
        ));
        assert!(change
            .iter()
            .any(|c| matches!(c, SmartCommand::UpdateProgressWatch { enabled: false })));

        // Stale result from cancelled run_id is silently dropped!
        let stale = e.handle_event(
            SmartEvent::ProbeResult {
                observation: obs_64k(1, 1, run_id, "n2", attempt, 500, 65_536, 0, true),
            },
            600,
        );
        assert!(stale.is_empty());
        assert_eq!(e.state_view(600).active_node_id.as_deref(), Some("n1"));
    }

    #[test]
    fn shadow_comparison_catches_legacy_false_admission_on_stalled_fast_ping_node() {
        let nodes = vec![node("fast_stall"), node("steady_ok")];
        let obs = vec![
            obs_64k(1, 1, 1, "fast_stall", 1, 6_000, 16_384, 5_000, true),
            obs_64k(1, 1, 1, "steady_ok", 1, 1_100, 65_536, 40, true),
        ];
        let legacy = vec![
            LegacyCandidateSnapshot {
                node_id: "fast_stall".to_string(),
                is_ru: false,
                ping_ms: Some(45),
                services_passed: 2,
                services_total: 2,
                legacy_speed_mbps: None,
            },
            LegacyCandidateSnapshot {
                node_id: "steady_ok".to_string(),
                is_ru: false,
                ping_ms: Some(180),
                services_passed: 2,
                services_total: 2,
                legacy_speed_mbps: None,
            },
        ];
        let report = compare_shadow(
            &nodes,
            &obs,
            &legacy,
            None,
            1,
            EffectiveCheckDepth::Basic,
            &[],
            10_000,
        );
        // Legacy chose fast_stall purely on ping+services despite 16 KiB stall!
        assert_eq!(report.legacy_startup_pick.as_deref(), Some("fast_stall"));
        assert_eq!(report.legacy_background_pick.as_deref(), Some("fast_stall"));
        assert!(report.legacy_false_admission);
        // Smart rejected fast_stall and chose steady_ok!
        assert_eq!(report.smart_pick.as_deref(), Some("steady_ok"));
        assert_eq!(report.smart_admitted_count, 1);
    }

    #[test]
    fn auto_switch_disabled_only_notifies_recommendation_without_switching() {
        let mut e = SmartEngine::new(SmartSettings {
            check_depth: CheckDepthSetting::Off,
            auto_check_enabled: true,
            auto_switch_enabled: false,
            ..SmartSettings::default()
        });
        e.handle_event(
            SmartEvent::SyncNodes {
                nodes: vec![node("n1"), node("n2")],
                active_node_id: Some("n1".to_string()),
                profile_revision: 1,
            },
            100,
        );
        e.handle_event(
            SmartEvent::NetworkChanged {
                network: wifi_net(1),
            },
            200,
        );
        e.handle_event(
            SmartEvent::VpnConnected {
                session_gen: 1,
                active_node_id: Some("n1".to_string()),
                profile_revision: 1,
            },
            300,
        );

        // Two failures of n1, two successes of n2 -> NotifyRecommendation, NOT ApplyOutbound!
        let c1 = e.handle_event(
            SmartEvent::StartSelection {
                trigger: SelectionTrigger::BackgroundTick,
            },
            1_000,
        );
        let SmartCommand::RunProbe {
            run_id: r1,
            attempt: a1,
            ..
        } = c1[0]
        else {
            panic!();
        };
        let _ = e.handle_event(
            SmartEvent::ProbeResult {
                observation: obs_64k(1, 1, r1, "n1", a1, 6_000, 0, 5_000, true),
            },
            2_000,
        );

        let c2 = e.handle_event(
            SmartEvent::StartSelection {
                trigger: SelectionTrigger::BackgroundTick,
            },
            5_000,
        );
        let SmartCommand::RunProbe {
            run_id: r2,
            attempt: a2,
            ..
        } = c2[0]
        else {
            panic!();
        };
        let c_n2 = e.handle_event(
            SmartEvent::ProbeResult {
                observation: obs_64k(1, 1, r2, "n1", a2, 6_000, 0, 5_000, true),
            },
            6_000,
        );
        let SmartCommand::RunProbe { attempt: a3, .. } = c_n2[0] else {
            panic!();
        };
        let c_conf = e.handle_event(
            SmartEvent::ProbeResult {
                observation: obs_64k(1, 1, r2, "n2", a3, 800, 65_536, 30, true),
            },
            7_000,
        );
        let SmartCommand::RunProbe { attempt: a4, .. } = c_conf[0] else {
            panic!();
        };
        let c_final = e.handle_event(
            SmartEvent::ProbeResult {
                observation: obs_64k(1, 1, r2, "n2", a4, 850, 65_536, 30, true),
            },
            8_000,
        );
        assert!(c_final.iter().any(
            |c| matches!(c, SmartCommand::NotifyRecommendation { node_id, .. } if node_id == "n2")
        ));
        assert!(!c_final
            .iter()
            .any(|c| matches!(c, SmartCommand::ApplyOutbound { .. })));
        assert_eq!(e.state_view(8_000).active_node_id.as_deref(), Some("n1"));
    }

    #[test]
    fn enhanced_256k_rejects_late_96k_stall_candidate() {
        let mut e = SmartEngine::new(SmartSettings {
            check_depth: CheckDepthSetting::Auto,
            check_telegram: false,
            check_youtube: false,
            ..SmartSettings::default()
        });
        e.handle_event(
            SmartEvent::SyncNodes {
                nodes: vec![node("late_stall"), node("clean_256")],
                active_node_id: None,
                profile_revision: 1,
            },
            100,
        );
        e.handle_event(
            SmartEvent::NetworkChanged {
                network: cell_net(1),
            },
            200,
        );
        e.handle_event(
            SmartEvent::VpnConnected {
                session_gen: 1,
                active_node_id: None,
                profile_revision: 1,
            },
            300,
        );
        // Pre-populate ping so Startup goes straight to Transfer64K
        let start = e.handle_event(
            SmartEvent::StartSelection {
                trigger: SelectionTrigger::Startup,
            },
            400,
        );
        let mut next = Vec::new();
        for cmd in start {
            if let SmartCommand::RunProbe {
                run_id,
                node_id,
                attempt,
                ..
            } = cmd
            {
                let ms = if node_id == "late_stall" { 50 } else { 100 };
                next.extend(e.handle_event(
                    SmartEvent::ProbeResult {
                        observation: ProbeObservation {
                            session_gen: 1,
                            network_gen: 1,
                            run_id,
                            node_id,
                            node_revision: 1,
                            attempt,
                            target: ProbeTarget::Ping,
                            verified: true,
                            http_status: Some(204),
                            bytes_read: 0,
                            target_bytes: 0,
                            tls_ms: None,
                            first_byte_ms: Some(ms),
                            repeat_first_byte_ms: None,
                            bytes_16k_ms: None,
                            bytes_32k_ms: None,
                            body_window_bytes: None,
                            body_window_us: None,
                            elapsed_ms: ms,
                            max_idle_ms: 0,
                            failure_stage: None,
                            failure_reason: None,
                        },
                    },
                    500,
                ));
            }
        }
        // Обе пробы 64 КиБ должны подтвердить допуск каждого резерва.
        let mut now_ms = 500;
        for (expected, elapsed_ms) in [
            ("late_stall", 700),
            ("late_stall", 700),
            ("clean_256", 900),
            ("clean_256", 900),
        ] {
            let [SmartCommand::RunProbe {
                run_id,
                node_id,
                attempt,
                target: ProbeTarget::Transfer64K,
                ..
            }] = next.as_slice()
            else {
                panic!("expected Transfer64K probe, got {next:?}");
            };
            assert_eq!(node_id, expected);
            now_ms += u64::from(elapsed_ms);
            next = e.handle_event(
                SmartEvent::ProbeResult {
                    observation: obs_64k(
                        1, 1, *run_id, node_id, *attempt, elapsed_ms, 65_536, 30, true,
                    ),
                },
                now_ms,
            );
        }
        let [SmartCommand::RunProbe {
            run_id,
            node_id: bulk_id,
            attempt: a3,
            target: ProbeTarget::Transfer256K,
            ..
        }] = next.as_slice()
        else {
            panic!("expected Transfer256K probe, got {next:?}");
        };
        assert_eq!(bulk_id, "late_stall");

        // late_stall stalls at 96 KiB -> rejected! Smart switches to clean_256 instead!
        let after_bulk = e.handle_event(
            SmartEvent::ProbeResult {
                observation: ProbeObservation {
                    target: ProbeTarget::Transfer256K,
                    bytes_read: 98_304,
                    target_bytes: 262_144,
                    elapsed_ms: 8_000,
                    max_idle_ms: 5_000,
                    ..obs_64k(1, 1, *run_id, "late_stall", *a3, 8_000, 98_304, 5_000, true)
                },
            },
            now_ms + 8_000,
        );
        assert!(
            after_bulk.iter().any(|c| matches!(c, SmartCommand::ApplyOutbound { node_id, .. } if node_id == "clean_256")),
            "expected switch to clean_256 after 96K stall on late_stall, got {after_bulk:?}"
        );
    }
}
