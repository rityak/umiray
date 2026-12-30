//! Регрессионные тесты модуля `umiray-core::smart` по T-027 и данным S-010.

use std::collections::{BTreeMap, VecDeque};
use std::io::ErrorKind;
use std::path::PathBuf;
use umiray_core::smart::history::ObservationHistory;
use umiray_core::smart::policy::{classify_observation, STALL_IDLE_MS};
use umiray_core::smart::selection::{
    evaluate_node, pick_failover_candidate, rank_evaluations, FailoverPick,
};
use umiray_core::smart::{
    compare_shadow, CheckDepthSetting, EffectiveCheckDepth, FlowTelemetrySample,
    LegacyCandidateSnapshot, NetworkKind, NetworkState, NodeDescriptor, PassiveObserverPhase,
    PassiveObserverView, ProbeObservation, ProbeOutcome, ProbeTarget, SelectionTrigger,
    SmartCommand, SmartDecisionSummary, SmartEngine, SmartEvent, SmartSettings, SmartStateView,
};

fn s010_lte_csv() -> Option<String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let csv_path = manifest_dir.join("../../../tools/spikes/s010/lte.csv");
    match std::fs::read_to_string(&csv_path) {
        Ok(csv) => Some(csv),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            eprintln!(
                "S-010 LTE CSV отсутствует, пропуск прогона {}",
                csv_path.display()
            );
            None
        }
        Err(error) => panic!("{}: {error}", csv_path.display()),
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

fn net(kind: NetworkKind, gen: u64) -> NetworkState {
    NetworkState {
        kind,
        generation: gen,
        key: format!("{kind:?}:g{gen}"),
        validated: kind != NetworkKind::None,
        metered: kind == NetworkKind::Cellular,
    }
}

fn obs_64k(
    run_id: u64,
    node_id: &str,
    attempt: u64,
    elapsed_ms: u32,
    bytes: usize,
    idle_ms: u32,
    verified: bool,
) -> ProbeObservation {
    ProbeObservation {
        session_gen: 1,
        network_gen: 1,
        run_id,
        node_id: node_id.to_string(),
        node_revision: 1,
        attempt,
        target: ProbeTarget::Transfer64K,
        verified,
        http_status: if verified { Some(200) } else { None },
        bytes_read: bytes,
        target_bytes: 65_536,
        tls_ms: Some(120),
        first_byte_ms: Some(250),
        repeat_first_byte_ms: None,
        bytes_16k_ms: if bytes >= 16_384 { Some(450) } else { None },
        bytes_32k_ms: if bytes >= 32_768 { Some(650) } else { None },
        body_window_bytes: None,
        body_window_us: None,
        elapsed_ms,
        max_idle_ms: idle_ms,
        failure_stage: None,
        failure_reason: None,
    }
}

#[test]
fn replays_s010_lte_dataset_with_matching_leader_and_shadow_comparison() {
    let Some(csv) = s010_lte_csv() else {
        // При автономной сборке `client/` без родительского каталога docs/tools тест пропускает чтение CSV.
        return;
    };

    let mut nodes: Vec<NodeDescriptor> = (1..=14).map(|i| node(&format!("slot_{i}"))).collect();
    let mut history = ObservationHistory::new();
    let mut observations = Vec::new();
    let mut head_by_slot: std::collections::BTreeMap<u32, Vec<u32>> =
        std::collections::BTreeMap::new();

    for line in csv.lines().skip(1) {
        let f: Vec<_> = line.split(',').collect();
        if f.len() < 14 || f[0] != "screen" {
            continue;
        }
        let round: u64 = f[1].parse().unwrap();
        let slot: u32 = f[2].parse().unwrap();
        if let Ok(head_ms) = f[3].parse::<u32>() {
            head_by_slot.entry(slot).or_default().push(head_ms);
        }
        let verified = f[4] == "200" && f[13].is_empty();
        let bytes: usize = f[10].parse().unwrap_or(0);
        let elapsed: u32 = f[11].parse().unwrap_or(0);
        let obs = obs_64k(
            1,
            &format!("slot_{slot}"),
            round,
            elapsed,
            bytes,
            0,
            verified,
        );
        history.record(obs.clone(), 10_000 + round * 1_000);
        observations.push(obs);
    }

    assert_eq!(observations.len(), 42);

    let mut evals: Vec<_> = nodes
        .iter()
        .map(|n| evaluate_node(n, &history, 1, 20_000, &[]))
        .collect();
    rank_evaluations(&mut evals, EffectiveCheckDepth::Basic);

    let ready_nodes: Vec<&str> = evals
        .iter()
        .filter(|e| e.is_confirmed_for_failover(EffectiveCheckDepth::Basic))
        .map(|e| e.node_id.as_str())
        .collect();
    assert_eq!(ready_nodes.len(), 8);
    // Совпадает с S-010 `smart.rs`: лидер по медиане 3 серий Cloudflare — слот №13!
    assert_eq!(evals[0].node_id, "slot_13");
    assert_eq!(
        pick_failover_candidate(&evals, Some("slot_4"), EffectiveCheckDepth::Basic),
        FailoverPick::Switch("slot_13".to_string())
    );

    // Теневое сравнение со старым выбором (по HEAD/ping):
    // Старый алгоритм по HEAD выбирал slot_6, новый Smart по медиане 64 КиБ — slot_13!
    let legacy: Vec<LegacyCandidateSnapshot> = (1..=14)
        .map(|slot| {
            let ping = head_by_slot.get(&slot).and_then(|v| {
                let mut s = v.clone();
                s.sort_unstable();
                s.get(s.len() / 2).copied()
            });
            LegacyCandidateSnapshot {
                node_id: format!("slot_{slot}"),
                is_ru: false,
                ping_ms: ping,
                services_passed: if ping.is_some() { 2 } else { 0 },
                services_total: 2,
                legacy_speed_mbps: None,
            }
        })
        .collect();
    let shadow = compare_shadow(
        &nodes,
        &observations,
        &legacy,
        Some("slot_4"),
        1,
        EffectiveCheckDepth::Basic,
        &[],
        20_000,
    );
    assert_eq!(shadow.smart_pick.as_deref(), Some("slot_13"));
    assert_eq!(shadow.legacy_startup_pick.as_deref(), Some("slot_6"));
    assert!(shadow.diverged_startup);
    assert!(!shadow.legacy_false_admission);
    nodes.clear();
}

#[test]
fn all_nodes_failing_enters_exponential_backoff_without_flapping() {
    let mut e = SmartEngine::new(SmartSettings {
        check_depth: CheckDepthSetting::Off,
        ..SmartSettings::default()
    });
    e.handle_event(
        SmartEvent::SyncNodes {
            nodes: vec![node("n1"), node("n2"), node("n3")],
            active_node_id: Some("n1".to_string()),
            profile_revision: 1,
        },
        100,
    );
    e.handle_event(
        SmartEvent::NetworkChanged {
            network: net(NetworkKind::Wifi, 1),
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

    // 1st tick: n1 fails -> consecutive=1 -> Keep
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
            observation: obs_64k(r1, "n1", a1, 6_000, 0, 5_000, false),
        },
        2_000,
    );

    // 2nd tick: n1 fails (2nd), n2 fails, n3 fails -> Backoff 30s, active stays n1, NO switch!
    let c2 = e.handle_event(
        SmartEvent::StartSelection {
            trigger: SelectionTrigger::BackgroundTick,
        },
        5_000,
    );
    let mut cmds = c2;
    let mut t = 6_000;
    let mut switched = false;
    while !cmds.is_empty() {
        let mut next = Vec::new();
        for c in cmds {
            match c {
                SmartCommand::RunProbe {
                    run_id,
                    node_id,
                    attempt,
                    ..
                } => {
                    t += 500;
                    next.extend(e.handle_event(
                        SmartEvent::ProbeResult {
                            observation: obs_64k(
                                run_id, &node_id, attempt, 6_000, 16_384, 5_000, true,
                            ),
                        },
                        t,
                    ));
                }
                SmartCommand::ApplyOutbound { .. } => switched = true,
                _ => {}
            }
        }
        cmds = next;
    }
    assert!(!switched, "must not flap when all nodes fail");
    let view = e.state_view(t);
    assert_eq!(view.active_node_id.as_deref(), Some("n1"));
    assert!(view.backoff_active);
    assert!(matches!(
        view.last_decision,
        SmartDecisionSummary::Backoff {
            retry_after_ms: 30_000,
            ..
        }
    ));

    // During backoff window, BackgroundTick does NOT start new probes
    let during = e.handle_event(
        SmartEvent::StartSelection {
            trigger: SelectionTrigger::BackgroundTick,
        },
        t + 10_000,
    );
    assert!(during.is_empty());
}

#[test]
fn manual_selection_mid_probe_cancels_and_is_never_overwritten() {
    let mut e = SmartEngine::new(SmartSettings::default());
    e.handle_event(
        SmartEvent::SyncNodes {
            nodes: vec![node("n1"), node("n2"), node("n3")],
            active_node_id: Some("n1".to_string()),
            profile_revision: 1,
        },
        100,
    );
    e.handle_event(
        SmartEvent::NetworkChanged {
            network: net(NetworkKind::Wifi, 1),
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
            trigger: SelectionTrigger::ManualRefresh,
        },
        500,
    );
    assert!(!start.is_empty());

    // User manually picks n3 while probes are inflight
    let man = e.handle_event(
        SmartEvent::ManualNodeSelected {
            node_id: "n3".to_string(),
            profile_revision: 2,
        },
        700,
    );
    assert!(man
        .iter()
        .any(|c| matches!(c, SmartCommand::CancelInflightProbes { .. })));
    assert_eq!(e.state_view(700).active_node_id.as_deref(), Some("n3"));

    // Late probe results from cancelled run are ignored
    if let SmartCommand::RunProbe {
        run_id,
        node_id,
        attempt,
        ..
    } = &start[0]
    {
        let late = e.handle_event(
            SmartEvent::ProbeResult {
                observation: obs_64k(*run_id, node_id, *attempt, 400, 65_536, 10, true),
            },
            900,
        );
        assert!(late.is_empty());
    }
    assert_eq!(e.state_view(900).active_node_id.as_deref(), Some("n3"));
}

#[test]
fn rollback_failure_emits_explicit_failure_report() {
    let mut e = SmartEngine::new(SmartSettings {
        check_depth: CheckDepthSetting::Off,
        check_telegram: false,
        check_youtube: false,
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
            network: net(NetworkKind::Wifi, 1),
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

    // Pre-fill ping & trigger startup where n2 beats n1 significantly
    let c0 = e.handle_event(
        SmartEvent::StartSelection {
            trigger: SelectionTrigger::ManualRefresh,
        },
        400,
    );
    let mut next = Vec::new();
    for c in c0 {
        if let SmartCommand::RunProbe {
            run_id,
            node_id,
            attempt,
            ..
        } = c
        {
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
                        first_byte_ms: Some(50),
                        repeat_first_byte_ms: None,
                        bytes_16k_ms: None,
                        bytes_32k_ms: None,
                        body_window_bytes: None,
                        body_window_us: None,
                        elapsed_ms: 50,
                        max_idle_ms: 0,
                        failure_stage: None,
                        failure_reason: None,
                    },
                },
                500,
            ));
        }
    }
    let SmartCommand::RunProbe {
        run_id,
        node_id: first,
        attempt: a1,
        ..
    } = next[0].clone()
    else {
        panic!();
    };
    let c_second = e.handle_event(
        SmartEvent::ProbeResult {
            observation: obs_64k(
                run_id,
                &first,
                a1,
                if first == "n1" { 5_000 } else { 400 },
                65_536,
                10,
                true,
            ),
        },
        1_000,
    );
    let SmartCommand::RunProbe {
        node_id: second,
        attempt: a2,
        ..
    } = c_second[0].clone()
    else {
        panic!();
    };
    let c_confirm = e.handle_event(
        SmartEvent::ProbeResult {
            observation: obs_64k(
                run_id,
                &second,
                a2,
                if second == "n1" { 5_000 } else { 400 },
                65_536,
                10,
                true,
            ),
        },
        1_500,
    );
    let [SmartCommand::RunProbe {
        attempt, node_id, ..
    }] = c_confirm.as_slice()
    else {
        panic!("expected confirmation, got {c_confirm:?}");
    };
    assert_eq!(node_id, "n2");
    let c_apply = e.handle_event(
        SmartEvent::ProbeResult {
            observation: obs_64k(run_id, node_id, *attempt, 400, 65_536, 10, true),
        },
        1_900,
    );
    assert!(c_apply
        .iter()
        .any(|c| matches!(c, SmartCommand::ApplyOutbound { node_id, .. } if node_id == "n2")));

    // Apply fails -> RollbackOutbound -> RollbackResult(success=false) -> ReportFailure!
    let c_rb = e.handle_event(
        SmartEvent::SwitchApplied {
            run_id,
            node_id: "n2".to_string(),
            success: false,
            error: Some("clash api down".to_string()),
        },
        2_000,
    );
    assert!(c_rb.iter().any(
        |c| matches!(c, SmartCommand::RollbackOutbound { to_node_id, .. } if to_node_id == "n1")
    ));

    let c_fail = e.handle_event(
        SmartEvent::RollbackResult {
            run_id,
            restored_node_id: None,
            success: false,
            error: Some("clash api still down".to_string()),
        },
        2_500,
    );
    assert!(c_fail.iter().any(
        |c| matches!(c, SmartCommand::ReportFailure { code, .. } if code == "rollback_failed")
    ));
    assert_eq!(
        e.state_view(2_500).last_decision,
        SmartDecisionSummary::Failed {
            code: "rollback_failed".to_string(),
            message: "не удалось откатить сервер к n1: clash api still down".to_string()
        }
    );
}

fn connected_engine(
    settings: SmartSettings,
    nodes: Vec<NodeDescriptor>,
    kind: NetworkKind,
) -> SmartEngine {
    let mut engine = SmartEngine::new(settings);
    let active_node_id = Some(nodes[0].id.clone());
    engine.handle_event(
        SmartEvent::SyncNodes {
            nodes,
            active_node_id: active_node_id.clone(),
            profile_revision: 10,
        },
        100,
    );
    engine.handle_event(
        SmartEvent::NetworkChanged {
            network: net(kind, 1),
        },
        200,
    );
    engine.handle_event(
        SmartEvent::VpnConnected {
            session_gen: 1,
            active_node_id,
            profile_revision: 10,
        },
        300,
    );
    engine
}

fn reply(command: &SmartCommand, passed: bool) -> ProbeObservation {
    let (session_gen, network_gen, run_id, node_id, node_revision, attempt, target) = match command
    {
        SmartCommand::RunProbe {
            session_gen,
            network_gen,
            run_id,
            node_id,
            node_revision,
            attempt,
            target,
            ..
        } => (
            *session_gen,
            *network_gen,
            *run_id,
            node_id,
            *node_revision,
            *attempt,
            *target,
        ),
        SmartCommand::VerifyActiveRoute {
            session_gen,
            network_gen,
            run_id,
            node_id,
            node_revision,
            attempt,
            ..
        } => (
            *session_gen,
            *network_gen,
            *run_id,
            node_id,
            *node_revision,
            *attempt,
            ProbeTarget::VerifyActiveRoute,
        ),
        _ => panic!("expected a probe, got {command:?}"),
    };
    ProbeObservation {
        session_gen,
        network_gen,
        run_id,
        node_id: node_id.clone(),
        node_revision,
        attempt,
        target,
        verified: passed,
        http_status: passed.then_some(if target == ProbeTarget::Ping {
            204
        } else {
            200
        }),
        bytes_read: if passed { target.expected_bytes() } else { 0 },
        target_bytes: target.expected_bytes(),
        tls_ms: None,
        first_byte_ms: None,
        repeat_first_byte_ms: None,
        bytes_16k_ms: None,
        bytes_32k_ms: None,
        body_window_bytes: None,
        body_window_us: None,
        elapsed_ms: 500,
        max_idle_ms: 0,
        failure_stage: None,
        failure_reason: None,
    }
}

fn probe_reply(
    engine: &mut SmartEngine,
    observation: ProbeObservation,
    now_ms: u64,
) -> Vec<SmartCommand> {
    engine.handle_event(SmartEvent::ProbeResult { observation }, now_ms)
}

fn begin_recovery(engine: &mut SmartEngine) -> SmartCommand {
    let first = engine.handle_event(
        SmartEvent::StartSelection {
            trigger: SelectionTrigger::InitialVerifyFailed,
        },
        400,
    );
    let confirmation = probe_reply(engine, reply(&first[0], true), 1_000);
    assert!(matches!(
        confirmation.as_slice(),
        [SmartCommand::RunProbe {
            target: ProbeTarget::Transfer64K,
            ..
        }]
    ));
    let apply = probe_reply(engine, reply(&confirmation[0], true), 1_600);
    let [apply @ SmartCommand::ApplyOutbound { .. }] = apply.as_slice() else {
        panic!("expected ApplyOutbound, got {apply:?}");
    };
    apply.clone()
}

fn enter_verify(engine: &mut SmartEngine) -> SmartCommand {
    let SmartCommand::ApplyOutbound {
        run_id, node_id, ..
    } = begin_recovery(engine)
    else {
        unreachable!()
    };
    let verify = engine.handle_event(
        SmartEvent::SwitchApplied {
            run_id,
            node_id,
            success: true,
            error: None,
        },
        1_700,
    );
    verify[0].clone()
}

#[test]
fn startup_recovery_obeys_manual_mode_and_autoswitch_rights() {
    for settings in [
        SmartSettings {
            check_depth: CheckDepthSetting::Off,
            ..SmartSettings::default()
        },
        SmartSettings {
            check_depth: CheckDepthSetting::Off,
            auto_switch_enabled: false,
            ..SmartSettings::default()
        },
    ] {
        let manual_mode = settings.auto_switch_enabled;
        for trigger in [
            SelectionTrigger::InitialVerifyFailed,
            SelectionTrigger::Startup,
            SelectionTrigger::ManualRefresh,
            SelectionTrigger::BackgroundTick,
            SelectionTrigger::StallSuspected,
        ] {
            let mut engine = connected_engine(
                settings.clone(),
                vec![node("a"), node("b")],
                NetworkKind::Wifi,
            );
            engine.handle_event(SmartEvent::ManualModeChanged { manual_mode }, 350);
            let mut commands =
                VecDeque::from(engine.handle_event(SmartEvent::StartSelection { trigger }, 1_000));
            let mut now_ms = 1_000;
            while let Some(command) = commands.pop_front() {
                assert!(!matches!(
                    command,
                    SmartCommand::ApplyOutbound { .. } | SmartCommand::PersistSelectedNode { .. }
                ));
                if matches!(command, SmartCommand::RunProbe { .. }) {
                    let mut sample = reply(&command, true);
                    if sample.node_id == "a" && sample.target == ProbeTarget::Transfer64K {
                        sample.verified = false;
                        sample.bytes_read = 0;
                    }
                    now_ms += 600;
                    commands.extend(probe_reply(&mut engine, sample, now_ms));
                }
            }
            if trigger == SelectionTrigger::InitialVerifyFailed {
                assert!(matches!(
                    engine.state_view(now_ms).last_decision,
                    SmartDecisionSummary::Failed { .. }
                ));
            }
        }
    }
}

#[test]
fn profile_revision_and_manual_choice_revoke_apply_verify_and_persist() {
    let settings = SmartSettings {
        check_depth: CheckDepthSetting::Off,
        ..SmartSettings::default()
    };
    for phase in ["applying", "verifying", "persisting"] {
        let mut engine = connected_engine(
            settings.clone(),
            vec![node("a"), node("b"), node("c")],
            NetworkKind::Wifi,
        );
        let SmartCommand::ApplyOutbound { run_id, .. } = begin_recovery(&mut engine) else {
            unreachable!()
        };
        assert!(engine.can_apply(run_id, "b", 1_700));
        assert!(!engine.can_apply(run_id, "b", 30_000));
        let mut late_verify = None;
        if phase != "applying" {
            let verify = engine.handle_event(
                SmartEvent::SwitchApplied {
                    run_id,
                    node_id: "b".into(),
                    success: true,
                    error: None,
                },
                1_700,
            );
            let observation = reply(&verify[0], true);
            let event = SmartEvent::PostSwitchVerifyResult {
                run_id,
                node_id: "b".into(),
                observation,
            };
            if phase == "persisting" {
                assert!(matches!(
                    engine.handle_event(event.clone(), 2_300).as_slice(),
                    [SmartCommand::PersistSelectedNode {
                        expected_revision: 10,
                        ..
                    }]
                ));
                assert!(engine.can_persist(run_id, "b", 10, 2_400));
                assert!(!engine.can_persist(run_id, "b", 10, 30_000));
            }
            late_verify = Some(event);
        }

        let cancelled = engine.handle_event(
            SmartEvent::ManualNodeSelected {
                node_id: "c".into(),
                profile_revision: 11,
            },
            2_400,
        );
        assert!(matches!(cancelled.as_slice(), [
            SmartCommand::CancelInflightProbes { .. },
            SmartCommand::RollbackOutbound { to_node_id, expected_revision: 11, session_gen: 1, .. }
        ] if to_node_id == "c"));
        assert!(!engine.can_apply(run_id, "b", 1_700));
        assert!(!engine.can_persist(run_id, "b", 10, 2_400));
        assert!(engine.can_rollback(run_id, 1));
        if let Some(event) = late_verify {
            assert!(engine.handle_event(event, 2_500).is_empty());
        }
        assert!(engine
            .handle_event(
                SmartEvent::PersistResult {
                    run_id,
                    node_id: "b".into(),
                    new_revision: Some(12),
                    success: true,
                    revision_conflict: false,
                    error: None,
                },
                2_600
            )
            .is_empty());
        assert_eq!(
            engine.state_view(2_600).active_node_id.as_deref(),
            Some("c")
        );
    }
}

#[test]
fn verify_reply_requires_the_full_probe_key_and_uses_the_captured_revision() {
    let mut b = node("b");
    b.revision = u64::MAX;
    let mut engine = connected_engine(
        SmartSettings {
            check_depth: CheckDepthSetting::Off,
            ..SmartSettings::default()
        },
        vec![node("a"), b.clone()],
        NetworkKind::Wifi,
    );
    let verify = enter_verify(&mut engine);
    let observation = reply(&verify, true);
    let serialized = serde_json::to_value(&verify).unwrap();
    assert_eq!(
        serialized["node_revision"].as_str(),
        Some("18446744073709551615")
    );
    for revision in [1u64 << 53, 1u64 << 63, u64::MAX] {
        let mut value = serde_json::to_value(&observation).unwrap();
        value["node_revision"] = serde_json::json!(revision.to_string());
        assert_eq!(
            serde_json::from_value::<ProbeObservation>(value.clone())
                .unwrap()
                .node_revision,
            revision
        );
        value["node_revision"] = serde_json::json!(revision);
        assert_eq!(
            serde_json::from_value::<ProbeObservation>(value)
                .unwrap()
                .node_revision,
            revision
        );
    }
    let run_id = observation.run_id;
    for forged in [
        ProbeObservation {
            attempt: 999,
            ..observation.clone()
        },
        ProbeObservation {
            target: ProbeTarget::Ping,
            ..observation.clone()
        },
        ProbeObservation {
            session_gen: 2,
            ..observation.clone()
        },
        ProbeObservation {
            network_gen: 2,
            ..observation.clone()
        },
        ProbeObservation {
            node_revision: 1,
            ..observation.clone()
        },
        ProbeObservation {
            node_id: "a".into(),
            ..observation.clone()
        },
        ProbeObservation {
            run_id: run_id + 1,
            ..observation.clone()
        },
    ] {
        assert!(engine
            .handle_event(
                SmartEvent::PostSwitchVerifyResult {
                    run_id,
                    node_id: "b".into(),
                    observation: forged,
                },
                1_800
            )
            .is_empty());
    }
    let before = engine.state_view(1_800);
    assert_eq!(before.bytes_spent_hour, 2 * 65_536);
    assert_eq!(before.phase, "verifying_switch");

    b.revision -= 1;
    let commands = engine.handle_event(
        SmartEvent::SyncNodes {
            nodes: vec![node("a"), b],
            active_node_id: Some("a".into()),
            profile_revision: 11,
        },
        1_900,
    );
    assert!(commands.iter().any(|c| matches!(
        c,
        SmartCommand::RollbackOutbound {
            expected_revision: 11,
            ..
        }
    )));
    assert!(engine
        .handle_event(
            SmartEvent::PostSwitchVerifyResult {
                run_id,
                node_id: "b".into(),
                observation,
            },
            2_000
        )
        .is_empty());
    assert_eq!(
        engine
            .state_view(2_000)
            .ranked_nodes
            .iter()
            .find(|node| node.node_id == "b")
            .unwrap()
            .sample_count,
        0
    );
}

#[test]
fn connected_new_session_and_disconnect_invalidate_old_commands() {
    for event in [
        SmartEvent::VpnConnected {
            session_gen: 2,
            active_node_id: Some("c".into()),
            profile_revision: 11,
        },
        SmartEvent::VpnDisconnected,
    ] {
        let mut engine = connected_engine(
            SmartSettings {
                check_depth: CheckDepthSetting::Off,
                ..SmartSettings::default()
            },
            vec![node("a"), node("b"), node("c")],
            NetworkKind::Wifi,
        );
        let observation = reply(&enter_verify(&mut engine), true);
        let run_id = observation.run_id;
        let cancelled = engine.handle_event(event, 1_800);
        assert!(cancelled
            .iter()
            .any(|c| matches!(c, SmartCommand::CancelInflightProbes { .. })));
        assert!(!engine.can_rollback(run_id, 1));
        assert!(engine
            .handle_event(
                SmartEvent::PostSwitchVerifyResult {
                    run_id,
                    node_id: "b".into(),
                    observation,
                },
                2_000
            )
            .is_empty());
    }
}

#[test]
fn recovery_needs_enough_budget_for_a_full_candidate_probe() {
    let mut engine = connected_engine(
        SmartSettings {
            check_depth: CheckDepthSetting::Off,
            ..SmartSettings::default()
        },
        vec![node("a"), node("b")],
        NetworkKind::Cellular,
    );
    let budget = engine.state_view(300).bytes_budget_hour;
    engine.handle_event(
        SmartEvent::AccountTransfer {
            bytes: budget - 65_535,
        },
        350,
    );
    let commands = engine.handle_event(
        SmartEvent::StartSelection {
            trigger: SelectionTrigger::InitialVerifyFailed,
        },
        400,
    );
    assert!(commands.iter().all(|command| !matches!(
        command,
        SmartCommand::RunProbe { .. } | SmartCommand::ApplyOutbound { .. }
    )));
    let view = engine.state_view(400);
    assert_eq!(view.bytes_spent_hour, budget - 65_535);
    assert!(
        matches!(view.last_decision, SmartDecisionSummary::Backoff { reason, .. }
        if reason.contains("часовой бюджет"))
    );
}

#[test]
fn rotating_startup_finds_the_only_working_ru_reserve_with_a_failed_ping_target() {
    let mut nodes: Vec<_> = (1..=14).map(|id| node(&format!("slot_{id}"))).collect();
    nodes[12].is_ru = true;
    let mut engine = connected_engine(
        SmartSettings {
            check_depth: CheckDepthSetting::Off,
            ..SmartSettings::default()
        },
        nodes.clone(),
        NetworkKind::Cellular,
    );
    let mut reached = false;
    for cycle in 0..3 {
        let mut now_ms = 1_000 + cycle * 610_000;
        if cycle == 1 {
            nodes[1..].reverse();
            engine.handle_event(
                SmartEvent::SyncNodes {
                    nodes: nodes.clone(),
                    active_node_id: Some("slot_1".into()),
                    profile_revision: 11,
                },
                now_ms,
            );
        }
        let mut commands: VecDeque<_> = engine
            .handle_event(
                SmartEvent::StartSelection {
                    trigger: SelectionTrigger::Startup,
                },
                now_ms,
            )
            .into();
        while let Some(command) = commands.pop_front() {
            match &command {
                SmartCommand::RunProbe {
                    node_id, target, ..
                } => {
                    let good = node_id == "slot_13" && *target == ProbeTarget::Transfer64K;
                    now_ms += 600;
                    commands.extend(probe_reply(&mut engine, reply(&command, good), now_ms));
                }
                SmartCommand::ApplyOutbound { node_id, .. } => {
                    assert_eq!(node_id, "slot_13");
                    reached = true;
                }
                _ => {}
            }
        }
        if reached {
            break;
        }
    }
    assert!(reached);
}

#[test]
fn replays_s010_lte_startup_from_cold_history() {
    let Some(csv) = s010_lte_csv() else {
        return;
    };
    let mut nodes: Vec<_> = (1..=14).map(|id| node(&format!("slot_{id}"))).collect();
    nodes.swap(0, 3);
    let metrics: BTreeMap<_, _> = csv
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<_> = line.split(',').collect();
            (fields[0] == "screen").then(|| {
                (
                    (
                        format!("slot_{}", fields[2]),
                        fields[1].parse::<u64>().unwrap(),
                    ),
                    fields,
                )
            })
        })
        .collect();
    assert_eq!(metrics.len(), 42);
    let mut engine = connected_engine(
        SmartSettings {
            check_depth: CheckDepthSetting::Off,
            // В записи есть только задержки и контрольные передачи.
            check_telegram: false,
            check_youtube: false,
            ..SmartSettings::default()
        },
        nodes,
        NetworkKind::Cellular,
    );
    let mut commands: VecDeque<_> = engine
        .handle_event(
            SmartEvent::StartSelection {
                trigger: SelectionTrigger::Startup,
            },
            1_000,
        )
        .into();
    let mut transfer_counts = BTreeMap::new();
    let mut now_ms = 1_000;
    while let Some(command) = commands.pop_front() {
        let mut observation = reply(&command, true);
        if observation.target == ProbeTarget::Ping {
            let fields = &metrics[&(observation.node_id.clone(), 1)];
            observation.verified = fields[3].parse::<u32>().is_ok();
            observation.elapsed_ms = fields[3].parse().unwrap_or(4_200);
        } else {
            let round = transfer_counts
                .entry(observation.node_id.clone())
                .or_insert(0);
            *round += 1;
            let fields = &metrics[&(observation.node_id.clone(), *round)];
            observation.verified = fields[4] == "200" && fields[13].is_empty();
            observation.http_status = fields[4].parse().ok();
            observation.bytes_read = fields[10].parse().unwrap();
            observation.elapsed_ms = fields[11].parse().unwrap();
            observation.max_idle_ms = fields[12].parse().unwrap_or(0);
        }
        now_ms += u64::from(observation.elapsed_ms);
        commands.extend(probe_reply(&mut engine, observation, now_ms));
    }
    // После четырёх подтверждённых резервов запуск не ждёт неответивший №2.
    assert_eq!(
        transfer_counts,
        BTreeMap::from([
            ("slot_1".to_string(), 2),
            ("slot_3".to_string(), 2),
            ("slot_4".to_string(), 1),
            ("slot_5".to_string(), 2),
            ("slot_6".to_string(), 2),
        ])
    );
    let view = engine.state_view(now_ms);
    assert_eq!(view.bytes_spent_hour, 9 * 65_536);
    assert!(
        matches!(view.last_decision, SmartDecisionSummary::Keep { node_id, .. } if node_id == "slot_4")
    );
}

#[test]
fn single_transmitted_get_can_trigger_extended_probe_but_a_single_late_stall_cannot_switch() {
    use umiray_core::smart::TrafficCounters;

    let mut engine = connected_engine(
        SmartSettings {
            check_depth: CheckDepthSetting::Always,
            check_telegram: false,
            check_youtube: false,
            ..SmartSettings::default()
        },
        vec![node("a"), node("b")],
        NetworkKind::Wifi,
    );
    let mut sample = |tx_bytes, now_ms| {
        engine.handle_event(
            SmartEvent::TrafficSample {
                counters: TrafficCounters {
                    tx_bytes,
                    active_connections: 1,
                    ..TrafficCounters {
                        interactive: true,
                        ..TrafficCounters::default()
                    }
                },
            },
            now_ms,
        )
    };
    assert!(sample(0, 500).is_empty());
    assert!(sample(0, 700).is_empty());
    assert!(sample(0, 900).is_empty());
    assert!(sample(128, 1_100).is_empty());
    let initial = sample(128, 1_300);
    let primary64 = initial
        .iter()
        .find(|c| matches!(c, SmartCommand::RunProbe { .. }))
        .unwrap();
    let extended = probe_reply(&mut engine, reply(primary64, true), 1_900);
    let mut now_ms = 1_900;
    let mut large = extended;
    for _ in 0..2 {
        let [probe @ SmartCommand::RunProbe {
            target: ProbeTarget::Transfer256K,
            node_id,
            ..
        }] = large.as_slice()
        else {
            panic!("expected 256 KiB for the active node, got {large:?}");
        };
        assert_eq!(node_id, "a");
        now_ms += 8_000;
        large = probe_reply(
            &mut engine,
            ProbeObservation {
                bytes_read: 96 * 1024,
                elapsed_ms: 8_000,
                max_idle_ms: 5_000,
                ..reply(probe, true)
            },
            now_ms,
        );
    }
    assert!(matches!(large.as_slice(),
        [SmartCommand::RunProbe { target: ProbeTarget::Transfer64K, node_id, .. }] if node_id == "b"));
}

#[test]
fn failed_service_on_first_reserve_does_not_skip_the_next_reserve() {
    use umiray_core::smart::ServiceKind;

    let mut engine = connected_engine(
        SmartSettings {
            check_depth: CheckDepthSetting::Always,
            check_telegram: false,
            check_youtube: true,
            ..SmartSettings::default()
        },
        vec![node("a"), node("b"), node("c")],
        NetworkKind::Wifi,
    );
    let start = SmartEvent::StartSelection {
        trigger: SelectionTrigger::BackgroundTick,
    };
    let first = engine.handle_event(start.clone(), 400);
    let schedule = probe_reply(&mut engine, reply(&first[0], false), 1_000);
    let [SmartCommand::ScheduleRetry {
        retry_id, delay_ms, ..
    }] = schedule.as_slice()
    else {
        panic!("expected confirmation timer: {schedule:?}");
    };
    let mut now_ms = 1_000 + delay_ms;
    let mut commands = VecDeque::from(engine.handle_event(
        SmartEvent::RetryDue {
            retry_id: *retry_id,
        },
        now_ms,
    ));
    let mut transferred = Vec::new();
    let mut chosen = None;
    while let Some(command) = commands.pop_front() {
        match &command {
            SmartCommand::RunProbe {
                node_id, target, ..
            } => {
                transferred.push((node_id.clone(), *target));
                let pass = match (node_id.as_str(), target) {
                    ("a", _)
                    | (
                        "b",
                        ProbeTarget::Service {
                            service: ServiceKind::Youtube,
                        },
                    ) => false,
                    _ => true,
                };
                now_ms += 600;
                let mut sample = reply(&command, pass);
                if !pass && matches!(target, ProbeTarget::Service { .. }) {
                    sample.http_status = Some(451);
                    sample.failure_reason = Some("http_451".into());
                }
                commands.extend(probe_reply(&mut engine, sample, now_ms));
            }
            SmartCommand::ApplyOutbound { node_id, .. } => chosen = Some(node_id.clone()),
            other => panic!("unexpected command {other:?}"),
        }
        assert!(transferred.len() <= 12, "selection should terminate");
    }
    assert!(transferred.contains(&(
        "b".into(),
        ProbeTarget::Service {
            service: ServiceKind::Youtube
        }
    )));
    assert!(transferred.contains(&(
        "c".into(),
        ProbeTarget::Service {
            service: ServiceKind::Youtube
        }
    )));
    assert_eq!(chosen.as_deref(), Some("c"));
}

#[test]
fn settings_and_network_changes_require_a_verified_rollback() {
    let settings = SmartSettings {
        check_depth: CheckDepthSetting::Off,
        ..SmartSettings::default()
    };
    for event in [
        SmartEvent::UpdateSettings {
            settings: SmartSettings {
                check_depth: CheckDepthSetting::Always,
                ..settings.clone()
            },
        },
        SmartEvent::UpdateSettings {
            settings: SmartSettings {
                auto_switch_enabled: false,
                ..settings.clone()
            },
        },
        SmartEvent::NetworkChanged {
            network: net(NetworkKind::None, 2),
        },
        SmartEvent::CancelSelection {
            reason: "отмена".into(),
        },
    ] {
        let mut engine = connected_engine(
            settings.clone(),
            vec![node("a"), node("b")],
            NetworkKind::Wifi,
        );
        let observation = reply(&enter_verify(&mut engine), true);
        let run_id = observation.run_id;
        let cancel = engine.handle_event(event, 1_800);
        assert!(cancel
            .iter()
            .any(|c| matches!(c, SmartCommand::CancelInflightProbes { .. })));
        assert!(cancel.iter().any(
            |c| matches!(c, SmartCommand::RollbackOutbound { to_node_id, .. } if to_node_id == "a")
        ));
        assert!(engine
            .handle_event(
                SmartEvent::PostSwitchVerifyResult {
                    run_id,
                    node_id: "b".into(),
                    observation,
                },
                2_000
            )
            .is_empty());

        let retarget = engine.handle_event(
            SmartEvent::ManualNodeSelected {
                node_id: "c".into(),
                profile_revision: 11,
            },
            2_100,
        );
        let [SmartCommand::RollbackOutbound {
            run_id: fresh,
            to_node_id,
            ..
        }] = retarget.as_slice()
        else {
            panic!("expected retargeted rollback, got {retarget:?}");
        };
        assert_eq!(to_node_id, "c");
        assert!(!engine.can_rollback(run_id, 1));
        assert!(engine.can_rollback(*fresh, 1));
        assert!(engine
            .handle_event(
                SmartEvent::RollbackResult {
                    run_id,
                    restored_node_id: Some("a".into()),
                    success: true,
                    error: None,
                },
                2_200
            )
            .is_empty());
        engine.handle_event(
            SmartEvent::RollbackResult {
                run_id: *fresh,
                restored_node_id: Some("c".into()),
                success: true,
                error: None,
            },
            2_400,
        );
        assert!(
            matches!(engine.state_view(2_400).last_decision, SmartDecisionSummary::RolledBack { to, .. } if to == "c")
        );
    }
}

#[test]
fn unmatched_ping_does_not_enter_history_and_deadline_releases_the_batch() {
    let mut engine = connected_engine(
        SmartSettings {
            check_depth: CheckDepthSetting::Off,
            ..SmartSettings::default()
        },
        vec![node("a"), node("b")],
        NetworkKind::Wifi,
    );
    let pings = engine.handle_event(
        SmartEvent::StartSelection {
            trigger: SelectionTrigger::ManualRefresh,
        },
        1_000,
    );
    assert_eq!(pings.len(), 2);
    let first = reply(&pings[0], false);
    assert!(probe_reply(&mut engine, first.clone(), 1_500).is_empty());
    assert!(probe_reply(&mut engine, first, 1_500).is_empty());
    assert_eq!(engine.state_view(1_500).phase, "ping_ordering");
    let next = engine.handle_event(SmartEvent::Tick, 16_000);
    assert!(matches!(
        next.as_slice(),
        [SmartCommand::RunProbe {
            target: ProbeTarget::Transfer64K,
            ..
        }]
    ));
    assert!(probe_reply(&mut engine, reply(&pings[1], true), 16_100).is_empty());
    assert_eq!(engine.state_view(16_100).phase, "probing_transfer");
}

#[test]
fn short_download_excludes_setup_and_never_reuses_an_invalid_sample() {
    let mut history = ObservationHistory::new();
    let mut sample = obs_64k(1, "a", 1, 750, 65536, 0, true);
    for (bytes, us, verified, expected) in [
        (None, None, true, None),
        (Some(57344), Some(3500), true, Some(131_072)),
        (Some(57344), Some(500_000), true, Some(918)),
        (Some(57344), Some(500), true, None),
        (Some(57344), Some(800_000), true, None),
        (Some(4096), Some(3500), true, None),
        (Some(57344), Some(3500), true, Some(131_072)),
        (Some(57344), Some(3500), false, None),
    ] {
        sample.attempt += 1;
        sample.verified = verified;
        sample.body_window_bytes = bytes;
        sample.body_window_us = us;
        history.record(sample.clone(), 1000);
        let view =
            evaluate_node(&node("a"), &history, 1, 1000, &[]).to_view(EffectiveCheckDepth::Basic);
        assert_eq!(view.speed_kbps, expected);
        assert_eq!(view.transfer_64k_ms, Some(750));
    }
}

#[test]
fn survey_overlaps_bounded_pings_with_one_transfer_and_shows_progress() {
    for (kind, width, count, depth) in [
        (NetworkKind::Wifi, 6, 24, EffectiveCheckDepth::Basic),
        (NetworkKind::Ethernet, 6, 24, EffectiveCheckDepth::Basic),
        (NetworkKind::Cellular, 2, 8, EffectiveCheckDepth::Enhanced),
    ] {
        for transfer_first in [false, true] {
            let nodes = (0..24).map(|id| node(&format!("n{id}"))).collect();
            let mut engine = connected_engine(
                SmartSettings {
                    auto_switch_enabled: false,
                    ..Default::default()
                },
                nodes,
                kind,
            );
            let mut now = 1000;
            let mut queue = engine.handle_event(
                SmartEvent::StartSelection {
                    trigger: SelectionTrigger::ManualRefresh,
                },
                now,
            );
            assert_eq!(queue.len(), width);
            let mut overlap = false;
            let mut order = Vec::new();
            let mut pings = 0;
            let mut bulk = 0;
            let mut services = BTreeMap::new();
            let mut winner = 0;
            while !queue.is_empty() {
                let is_ping = |c: &SmartCommand| {
                    matches!(
                        c,
                        SmartCommand::RunProbe {
                            target: ProbeTarget::Ping,
                            ..
                        }
                    )
                };
                let short = queue.iter().filter(|c| is_ping(c)).count();
                assert!(short <= width);
                assert!(queue.len() - short <= 1);
                overlap |= short > 0 && queue.len() > short;
                queue.sort_by_key(|cmd| is_ping(cmd) == transfer_first);
                let cmd = queue.remove(0);
                if matches!(cmd, SmartCommand::NotifyRecommendation { .. }) {
                    continue;
                }
                let mut obs = reply(&cmd, true);
                match obs.target {
                    ProbeTarget::Ping => {
                        pings += 1;
                        obs.elapsed_ms = if obs.node_id == "n2" { 20 } else { 350 };
                    }
                    ProbeTarget::Transfer64K => {
                        if !order.contains(&obs.node_id) {
                            order.push(obs.node_id.clone());
                        }
                    }
                    ProbeTarget::WinnerSpeed => {
                        winner += 1;
                        assert_eq!(obs.node_id, "n0");
                        assert_eq!(order.len(), count);
                        assert_eq!(obs.bytes_read, 4 * 1024 * 1024);
                        obs.body_window_bytes = Some(obs.bytes_read - 8192);
                        obs.body_window_us = Some(400_000);
                    }
                    ProbeTarget::Transfer256K => bulk += 1,
                    ProbeTarget::Service { .. } => {
                        *services.entry(obs.node_id.clone()).or_insert(0) += 1
                    }
                    _ => panic!("unexpected command {cmd:?}"),
                }
                now += 500;
                let next = probe_reply(&mut engine, obs, now);
                if order.is_empty() && next.iter().any(|cmd| !is_ping(cmd)) {
                    assert!(pings < count);
                    if width == 6 {
                        assert_eq!(pings, 1);
                    }
                }
                queue.extend(next);
                if order.len() == 2 {
                    assert!(engine
                        .state_view(now)
                        .ranked_nodes
                        .iter()
                        .any(|n| n.admitted));
                }
            }
            let view = engine.state_view(now);
            assert!(overlap);
            assert_eq!(view.phase, "idle");
            assert_eq!(view.effective_depth, depth);
            assert_eq!(order.len(), count);
            assert_eq!(order[0], "n0");
            if width == 6 && !transfer_first {
                assert_eq!(order[1], "n2");
            }
            assert_eq!(pings, count);
            assert_eq!(
                view.ranked_nodes.iter().filter(|n| n.admitted).count(),
                count
            );
            assert!(view.bytes_spent_hour <= view.bytes_budget_hour);
            assert_eq!(winner, 0);
            assert_eq!(
                view.winner_bytes_spent_hour,
                winner as u64 * 4 * 1024 * 1024
            );
            let measured: Vec<_> = view
                .ranked_nodes
                .iter()
                .filter_map(|n| n.winner_speed_kbps)
                .collect();
            assert_eq!(measured, vec![83_722; winner]);
            assert_eq!(bulk, usize::from(depth == EffectiveCheckDepth::Enhanced));
            assert_eq!(services.len(), 5);
            assert_eq!(view.ranked_nodes.iter().filter(|n| n.finalist).count(), 5);
            for row in &view.ranked_nodes {
                assert_eq!(
                    services.get(&row.node_id).copied().unwrap_or(0),
                    if row.finalist { 2 } else { 0 }
                );
                assert_eq!(row.yt_ok, row.finalist.then_some(true));
                assert_eq!(row.tg_ok, row.finalist.then_some(true));
            }
        }
    }
}

#[test]
fn network_change_invalidates_both_stages_and_late_bytes_still_cost_traffic() {
    let nodes = (0..24).map(|id| node(&format!("n{id}"))).collect();
    let mut engine = connected_engine(SmartSettings::default(), nodes, NetworkKind::Wifi);
    let start = || SmartEvent::StartSelection {
        trigger: SelectionTrigger::ManualRefresh,
    };
    let first = engine.handle_event(start(), 1000);
    assert_eq!(first.len(), 6);
    let mut overlap = vec![];
    for cmd in first {
        overlap.extend(probe_reply(&mut engine, reply(&cmd, true), 1500));
    }
    assert_eq!(overlap.len(), 7);
    let cancel = engine.handle_event(
        SmartEvent::NetworkChanged {
            network: net(NetworkKind::Cellular, 2),
        },
        1600,
    );
    assert!(cancel
        .iter()
        .any(|cmd| matches!(cmd, SmartCommand::CancelInflightProbes { .. })));
    let restarted = engine.handle_event(start(), 1700);
    assert_eq!(restarted.len(), 2);
    for cmd in overlap {
        assert!(probe_reply(&mut engine, reply(&cmd, true), 1800).is_empty());
    }
    let view = engine.state_view(1850);
    assert_eq!(view.phase, "ping_ordering");
    assert_eq!(view.effective_depth, EffectiveCheckDepth::Enhanced);
    assert_eq!(view.bytes_spent_hour, 65536);
    assert!(view
        .ranked_nodes
        .iter()
        .all(|n| n.last_outcome.is_none() && n.ping_ms.is_none()));
}

#[test]
fn metered_wifi_rotates_unseen_reserves_and_reports_budget_exhaustion() {
    let nodes = (0..24).map(|id| node(&format!("n{id}"))).collect();
    let mut engine = connected_engine(
        SmartSettings {
            check_telegram: false,
            check_youtube: false,
            ..Default::default()
        },
        nodes,
        NetworkKind::Wifi,
    );
    let mut network = net(NetworkKind::Wifi, 2);
    network.metered = true;
    engine.handle_event(SmartEvent::NetworkChanged { network }, 500);
    let mut now = 1000;
    for (expected, budget_limited) in [(6, false), (10, true)] {
        let mut cmds: VecDeque<_> = engine
            .handle_event(
                SmartEvent::StartSelection {
                    trigger: SelectionTrigger::ManualRefresh,
                },
                now,
            )
            .into();
        assert_eq!(cmds.len(), 2);
        let mut delays = 0;
        while let Some(cmd) = cmds.pop_front() {
            let obs = reply(&cmd, true);
            delays += usize::from(obs.target == ProbeTarget::Ping);
            now += 500;
            cmds.extend(probe_reply(&mut engine, obs, now));
        }
        let view = engine.state_view(now);
        assert_eq!(delays, 6);
        assert_eq!(
            view.ranked_nodes.iter().filter(|n| n.admitted).count(),
            expected
        );
        assert_eq!(view.budget_limited, budget_limited);
    }
    let view = engine.state_view(now);
    engine.handle_event(
        SmartEvent::AccountTransfer {
            bytes: view.bytes_budget_hour - view.bytes_spent_hour,
        },
        now,
    );
    let cmds = engine.handle_event(
        SmartEvent::StartSelection {
            trigger: SelectionTrigger::ManualRefresh,
        },
        now + 1,
    );
    assert!(!cmds
        .iter()
        .any(|cmd| matches!(cmd, SmartCommand::RunProbe { .. })));
    let view = engine.state_view(now + 2);
    assert!(view.budget_limited);
    assert_eq!(view.ranked_nodes.iter().filter(|n| n.admitted).count(), 10);
}

#[test]
fn equal_mobile_transfers_compare_services_on_the_active_route_before_switching() {
    let nodes = (0..8).map(|id| node(&format!("n{id}"))).collect();
    let mut engine = connected_engine(SmartSettings::default(), nodes, NetworkKind::Cellular);
    let mut now = 1000;
    let mut cmds: VecDeque<_> = engine
        .handle_event(
            SmartEvent::StartSelection {
                trigger: SelectionTrigger::ManualRefresh,
            },
            now,
        )
        .into();
    while let Some(cmd) = cmds.pop_front() {
        assert!(
            !matches!(cmd, SmartCommand::ApplyOutbound { .. }),
            "equal results must keep the active route"
        );
        now += 500;
        cmds.extend(probe_reply(&mut engine, reply(&cmd, true), now));
    }
    let view = engine.state_view(now);
    let active = view
        .ranked_nodes
        .iter()
        .find(|n| n.node_id == "n0")
        .unwrap();
    assert_eq!(active.services_passed, 2);
    assert!(
        matches!(view.last_decision, SmartDecisionSummary::Keep { node_id, .. } if node_id == "n0")
    );
}

#[test]
fn equal_mobile_transfers_still_allow_switch_when_active_services_fail() {
    let nodes = (0..8).map(|id| node(&format!("n{id}"))).collect();
    let mut engine = connected_engine(SmartSettings::default(), nodes, NetworkKind::Cellular);
    let mut now = 1000;
    let mut cmds: VecDeque<_> = engine
        .handle_event(
            SmartEvent::StartSelection {
                trigger: SelectionTrigger::Startup,
            },
            now,
        )
        .into();
    let mut active_failures = 0;
    while let Some(cmd) = cmds.pop_front() {
        if let SmartCommand::ApplyOutbound { node_id, .. } = cmd {
            assert_ne!(node_id, "n0");
            assert_eq!(active_failures, 2);
            let view = engine.state_view(now);
            let reserve = view
                .ranked_nodes
                .iter()
                .find(|n| n.node_id == node_id)
                .unwrap();
            assert_eq!(reserve.services_passed, 2);
            assert_eq!(reserve.ready_count, 2);
            return;
        }
        let failed = matches!(&cmd, SmartCommand::RunProbe { node_id, target: ProbeTarget::Service {..}, .. } if node_id == "n0");
        active_failures += usize::from(failed);
        now += 500;
        let mut sample = reply(&cmd, !failed);
        if failed {
            sample.http_status = Some(451);
            sample.failure_reason = Some("http_451".into());
        }
        cmds.extend(probe_reply(&mut engine, sample, now));
    }
    panic!("a confirmed reserve should replace the failing route");
}

#[test]
fn only_unmetered_basic_wifi_and_ethernet_refill_on_each_reply() {
    use CheckDepthSetting::{Always, Auto, Off};
    use NetworkKind::{Cellular, Ethernet, Unknown, Wifi};
    for (kind, metered, check_depth, width, stream) in [
        (Wifi, false, Auto, 6, true),
        (Ethernet, false, Off, 6, true),
        (Wifi, true, Auto, 2, false),
        (Wifi, false, Always, 2, false),
        (Unknown, false, Auto, 3, false),
        (Cellular, false, Off, 2, false),
        (Cellular, true, Auto, 2, false),
    ] {
        let settings = SmartSettings {
            check_depth,
            ..Default::default()
        };
        let network = NetworkState {
            metered,
            ..net(kind, 1)
        };
        let policy = umiray_core::smart::compute_policy(&settings, &network, true, false);
        assert_eq!(
            (policy.ping_batch_size, policy.stream_pings),
            (width, stream)
        );
        assert_eq!(policy.max_concurrent_transfers, 1);
    }
}

#[test]
fn wifi_ping_failures_keep_live_slots_without_timing_out_the_whole_survey() {
    let nodes = (0..28).map(|id| node(&format!("n{id}"))).collect();
    let mut engine = connected_engine(SmartSettings::default(), nodes, NetworkKind::Wifi);
    let mut batch = engine.handle_event(
        SmartEvent::StartSelection {
            trigger: SelectionTrigger::ManualRefresh,
        },
        1000,
    );
    for now in [5200, 9400, 13600, 17800] {
        assert_eq!(batch.len(), 6);
        let mut next = vec![];
        for ping in batch {
            assert_eq!(reply(&ping, false).target, ProbeTarget::Ping);
            next.extend(probe_reply(&mut engine, reply(&ping, false), now));
        }
        assert_eq!(engine.state_view(now).phase, "ping_ordering");
        batch = next;
    }
    assert_eq!(batch.len(), 4);
    let fast = reply(&batch[3], true);
    let next = probe_reply(&mut engine, fast.clone(), 17900);
    assert_eq!(next.len(), 1);
    let transfer = reply(&next[0], true);
    assert_eq!(transfer.target, ProbeTarget::Transfer64K);
    assert_eq!(transfer.node_id, fast.node_id);
}

#[test]
fn wifi_refill_does_not_shorten_transfer_and_late_ping_cannot_restart_a_run() {
    let nodes = (0..12).map(|id| node(&format!("n{id}"))).collect();
    let mut engine = connected_engine(
        SmartSettings {
            auto_switch_enabled: false,
            ..Default::default()
        },
        nodes,
        NetworkKind::Wifi,
    );
    let first = engine.handle_event(
        SmartEvent::StartSelection {
            trigger: SelectionTrigger::ManualRefresh,
        },
        1000,
    );
    let fast = reply(&first[5], true);
    let overlap = probe_reply(&mut engine, fast.clone(), 1100);
    assert_eq!(overlap.len(), 2);
    let mut transfer = reply(&overlap[1], true);
    assert_eq!(transfer.node_id, fast.node_id);
    assert_eq!(transfer.target, ProbeTarget::Transfer64K);
    transfer.elapsed_ms = 18000;
    let refill = probe_reply(&mut engine, reply(&first[4], true), 1200);
    assert_eq!(refill.len(), 1);
    assert_eq!(reply(&refill[0], true).target, ProbeTarget::Ping);
    engine.handle_event(SmartEvent::Tick, 17000);
    assert_eq!(engine.state_view(17000).phase, "probing_transfer");
    let next = probe_reply(&mut engine, transfer, 19100);
    assert_eq!(next.len(), 1);
    assert_eq!(
        reply(&next[0], true).node_id,
        reply(&first[4], true).node_id
    );
    engine.handle_event(
        SmartEvent::NetworkChanged {
            network: net(NetworkKind::Cellular, 2),
        },
        19200,
    );
    assert!(probe_reply(&mut engine, reply(&first[0], true), 19300).is_empty());
    assert_eq!(engine.state_view(19300).phase, "idle");
}

#[test]
fn winner_failure_and_metered_change_do_not_revise_the_selection() {
    for cancel in [false, true] {
        let mut engine = connected_engine(
            SmartSettings {
                auto_winner_speed_test: true,
                check_telegram: false,
                check_youtube: false,
                ..Default::default()
            },
            vec![node("a")],
            NetworkKind::Wifi,
        );
        let short = engine.handle_event(
            SmartEvent::StartSelection {
                trigger: SelectionTrigger::Startup,
            },
            400,
        );
        assert_eq!(reply(&short[0], true).target, ProbeTarget::Transfer64K);
        let long = probe_reply(&mut engine, reply(&short[0], true), 1400);
        let mut sample = reply(&long[0], cancel);
        assert_eq!(sample.target, ProbeTarget::WinnerSpeed);
        if cancel {
            let mut network = net(NetworkKind::Wifi, 1);
            network.metered = true;
            let cmds = engine.handle_event(SmartEvent::NetworkChanged { network }, 1450);
            assert!(cmds
                .iter()
                .any(|c| matches!(c, SmartCommand::CancelInflightProbes { .. })));
            sample.body_window_bytes = Some(4194304 - 8192);
            sample.body_window_us = Some(400000);
        } else {
            sample.bytes_read = 16384;
        }
        let cost = sample.bytes_read as u64;
        assert!(probe_reply(&mut engine, sample, 1900).is_empty());
        let state = engine.state_view(1900);
        assert_eq!(state.phase, "idle");
        assert_eq!(state.active_node_id.as_deref(), Some("a"));
        assert_eq!(state.winner_bytes_spent_hour, cost);
        assert_eq!(state.bytes_spent_hour, 65536);
        assert_eq!(state.ranked_nodes[0].winner_speed_kbps, None);
        assert!(state.ranked_nodes[0].admitted);
        if !cancel {
            assert!(matches!(
                state.last_decision,
                SmartDecisionSummary::Keep { .. }
            ));
        }
    }
}

#[test]
fn winner_measurement_follows_persistence_and_cannot_roll_back_a_switch() {
    let mut engine = connected_engine(
        SmartSettings {
            auto_winner_speed_test: true,
            ..Default::default()
        },
        vec![node("a"), node("b")],
        NetworkKind::Wifi,
    );
    let mut commands = std::collections::VecDeque::from(engine.handle_event(
        SmartEvent::StartSelection {
            trigger: SelectionTrigger::ManualRefresh,
        },
        400,
    ));
    let mut now = 400;
    let run_id = loop {
        now += 500;
        let cmd = commands.pop_front().unwrap();
        if let SmartCommand::ApplyOutbound { run_id, .. } = cmd {
            break run_id;
        }
        let mut obs = reply(&cmd, true);
        assert_ne!(obs.target, ProbeTarget::WinnerSpeed);
        if obs.node_id == "a" {
            obs = reply(&cmd, false);
        }
        commands.extend(probe_reply(&mut engine, obs, now));
    };
    let verify = engine.handle_event(
        SmartEvent::SwitchApplied {
            run_id,
            node_id: "b".into(),
            success: true,
            error: None,
        },
        now + 100,
    );
    let persist = engine.handle_event(
        SmartEvent::PostSwitchVerifyResult {
            run_id,
            node_id: "b".into(),
            observation: reply(&verify[0], true),
        },
        now + 600,
    );
    assert!(matches!(
        persist.as_slice(),
        [SmartCommand::PersistSelectedNode {
            expected_revision: 10,
            ..
        }]
    ));
    let next = engine.handle_event(
        SmartEvent::PersistResult {
            run_id,
            node_id: "b".into(),
            new_revision: Some(11),
            success: true,
            revision_conflict: false,
            error: None,
        },
        now + 700,
    );
    let long = next
        .iter()
        .find(|c| {
            matches!(
                c,
                SmartCommand::RunProbe {
                    target: ProbeTarget::WinnerSpeed,
                    ..
                }
            )
        })
        .unwrap();
    let obs = reply(long, false);
    assert_eq!(obs.node_id, "b");
    assert!(probe_reply(&mut engine, obs, now + 1200).is_empty());
    let state = engine.state_view(now + 1200);
    assert!(matches!(
        state.last_decision,
        SmartDecisionSummary::Switched { .. }
    ));
    assert_eq!(state.phase, "idle");
    assert_eq!(state.active_node_id.as_deref(), Some("b"));
}

#[test]
fn winner_requires_unmetered_wifi_and_a_foreground_survey_even_in_strict_mode() {
    for (trigger, metered, automatic, expected) in [
        (SelectionTrigger::BackgroundTick, false, true, 0),
        (SelectionTrigger::ManualRefresh, true, true, 0),
        (SelectionTrigger::ManualRefresh, false, false, 0),
        (SelectionTrigger::ManualRefresh, false, true, 1),
        (SelectionTrigger::Startup, false, false, 0),
        (SelectionTrigger::Startup, false, true, 1),
    ] {
        let mut engine = connected_engine(
            SmartSettings {
                check_depth: CheckDepthSetting::Always,
                auto_winner_speed_test: automatic,
                ..Default::default()
            },
            vec![node("a"), node("b")],
            NetworkKind::Wifi,
        );
        let mut network = net(NetworkKind::Wifi, 1);
        network.metered = metered;
        engine.handle_event(SmartEvent::NetworkChanged { network }, 350);
        let mut now = 400;
        let mut queue: VecDeque<_> = engine
            .handle_event(SmartEvent::StartSelection { trigger }, now)
            .into();
        assert!(!queue.is_empty());
        let mut measured = 0;
        while let Some(cmd) = queue.pop_front() {
            let sample = reply(&cmd, true);
            measured += usize::from(sample.target == ProbeTarget::WinnerSpeed);
            now += 500;
            queue.extend(probe_reply(&mut engine, sample, now));
        }
        let state = engine.state_view(now);
        assert_eq!(state.phase, "idle");
        assert_eq!(measured, expected);
        assert_eq!(state.winner_bytes_spent_hour, expected as u64 * 4194304);
        assert_eq!(
            engine.state_view(now + 3_600_001).winner_bytes_spent_hour,
            0
        );
    }
}

#[test]
fn picking_a_smart_reserve_keeps_background_failover_enabled() {
    for auto_switch_enabled in [true, false] {
        let mut engine = connected_engine(
            SmartSettings {
                auto_switch_enabled,
                ..Default::default()
            },
            vec![node("a"), node("b")],
            NetworkKind::Wifi,
        );
        let mut now = 400;
        let mut queue: VecDeque<_> = engine
            .handle_event(
                SmartEvent::StartSelection {
                    trigger: SelectionTrigger::ManualRefresh,
                },
                now,
            )
            .into();
        while let Some(cmd) = queue.pop_front() {
            now += 500;
            queue.extend(probe_reply(&mut engine, reply(&cmd, true), now));
        }
        assert!(engine
            .state_view(now)
            .ranked_nodes
            .iter()
            .all(|n| n.finalist));
        engine.handle_event(
            SmartEvent::ManualNodeSelected {
                node_id: "b".into(),
                profile_revision: 11,
            },
            now + 1,
        );
        assert!(!engine.state_view(now + 1).manual_mode);
        let mut apply = None;
        for tick in 0..3 {
            now += 300_000;
            let mut work: VecDeque<_> = engine
                .handle_event(
                    SmartEvent::StartSelection {
                        trigger: SelectionTrigger::BackgroundTick,
                    },
                    now,
                )
                .into();
            assert!(
                matches!(work.front(), Some(SmartCommand::RunProbe { node_id, .. }) if node_id == "b")
            );
            while let Some(cmd) = work.pop_front() {
                if let SmartCommand::ApplyOutbound { node_id, .. } = cmd {
                    assert_eq!(tick, 2);
                    apply = Some(node_id);
                    break;
                }
                if let SmartCommand::RunProbe {
                    ref node_id,
                    target,
                    ..
                } = cmd
                {
                    assert_eq!(target, ProbeTarget::Transfer64K);
                    now += 500;
                    work.extend(probe_reply(
                        &mut engine,
                        reply(&cmd, tick == 0 || node_id != "b"),
                        now,
                    ));
                }
            }
            assert_eq!(engine.state_view(now).active_node_id.as_deref(), Some("b"));
        }
        assert_eq!(apply.as_deref(), auto_switch_enabled.then_some("a"));
    }
}

#[test]
fn startup_keeps_verified_route_and_stops_at_four_confirmed_reserves() {
    for (trigger, expected) in [
        (SelectionTrigger::Startup, 5),
        (SelectionTrigger::ManualRefresh, 12),
    ] {
        let nodes = (0..12).map(|id| node(&format!("n{id}"))).collect();
        let mut engine = connected_engine(SmartSettings::default(), nodes, NetworkKind::Wifi);
        let mut now = 1000;
        let mut queue: VecDeque<_> = engine
            .handle_event(SmartEvent::StartSelection { trigger }, now)
            .into();
        let mut checked = BTreeMap::new();
        while let Some(cmd) = queue.pop_front() {
            let mut obs = reply(&cmd, true);
            if obs.target == ProbeTarget::Transfer64K {
                *checked.entry(obs.node_id.clone()).or_insert(0) += 1;
                if trigger == SelectionTrigger::Startup && obs.node_id == "n0" {
                    obs.elapsed_ms = 1150;
                }
            }
            now += 500;
            queue.extend(probe_reply(&mut engine, obs, now));
        }
        assert_eq!(checked.len(), expected);
        assert!(checked
            .iter()
            .all(|(id, count)| *count == if id == "n0" { 1 } else { 2 }));
        let view = engine.state_view(now);
        assert_eq!(view.ranked_nodes.iter().filter(|n| n.finalist).count(), 5);
        assert!(matches!(
            view.last_decision,
            SmartDecisionSummary::Keep { .. }
        ));
    }
}

#[test]
fn faster_ru_reserve_is_last_among_confirmed_candidates() {
    let mut ru = node("ru");
    ru.is_ru = true;
    let mut engine = connected_engine(
        SmartSettings::default(),
        vec![node("active"), ru, node("other")],
        NetworkKind::Wifi,
    );
    let mut now = 1000;
    let mut queue: VecDeque<_> = engine
        .handle_event(
            SmartEvent::StartSelection {
                trigger: SelectionTrigger::ManualRefresh,
            },
            now,
        )
        .into();
    while let Some(cmd) = queue.pop_front() {
        if let SmartCommand::ApplyOutbound { node_id, .. } = cmd {
            assert_eq!(node_id, "other");
            return;
        }
        let mut obs = reply(&cmd, true);
        if obs.target == ProbeTarget::Transfer64K {
            if obs.node_id == "active" {
                obs = reply(&cmd, false);
            }
            if obs.node_id == "ru" {
                obs.elapsed_ms = 100;
            }
        }
        now += 500;
        queue.extend(probe_reply(&mut engine, obs, now));
    }
    panic!("expected verified non-RU reserve");
}

#[test]
fn startup_reuses_only_fresh_verified_transfer_once_and_charges_it_once() {
    for case in [
        "fresh",
        "expired",
        "other-session",
        "other-network",
        "revision",
        "unverified",
        "short",
        "refresh",
        "wrong-node",
        "wifi",
        "ethernet",
        "target",
        "wifi-network-changed",
        "wifi-cancelled",
    ] {
        let kind = match case {
            "wifi" | "wifi-network-changed" | "wifi-cancelled" => NetworkKind::Wifi,
            "ethernet" => NetworkKind::Ethernet,
            _ => NetworkKind::Cellular,
        };
        let reuse = matches!(case, "fresh" | "wifi");
        let mut engine = connected_engine(
            SmartSettings {
                check_depth: CheckDepthSetting::Off,
                check_telegram: false,
                check_youtube: false,
                ..Default::default()
            },
            vec![node("active")],
            kind,
        );
        engine.handle_event(SmartEvent::VpnDisconnected, 350);
        let mut observation = obs_64k(0, "active", 1, 1200, 65536, 0, true);
        observation.session_gen = 2;
        match case {
            "other-session" => observation.session_gen = 1,
            "other-network" => observation.network_gen = 7,
            "revision" => observation.node_revision = 8,
            "unverified" => observation.verified = false,
            "short" => observation.bytes_read = 30000,
            "wrong-node" => observation.node_id = "other".into(),
            "target" => observation.target = ProbeTarget::VerifyActiveRoute,
            _ => {}
        }
        let cost = observation.bytes_read as u64;
        engine.handle_event(SmartEvent::StartupTransfer { observation }, 400);
        if case == "wifi-network-changed" {
            engine.handle_event(
                SmartEvent::NetworkChanged {
                    network: NetworkState {
                        kind,
                        generation: 2,
                        validated: true,
                        ..Default::default()
                    },
                },
                410,
            );
        }
        if case == "wifi-cancelled" {
            engine.handle_event(SmartEvent::VpnDisconnected, 410);
        }
        engine.handle_event(
            SmartEvent::VpnConnected {
                session_gen: 2,
                active_node_id: Some("active".into()),
                profile_revision: 10,
            },
            420,
        );
        let mut now = if case == "expired" { 10500 } else { 500 };
        let trigger = if case == "refresh" {
            SelectionTrigger::ManualRefresh
        } else {
            SelectionTrigger::Startup
        };
        let mut queue: VecDeque<_> = engine
            .handle_event(SmartEvent::StartSelection { trigger }, now)
            .into();
        let mut transfers = 0;
        while let Some(cmd) = queue.pop_front() {
            let mut obs = reply(&cmd, true);
            if case == "wifi-network-changed" {
                obs.network_gen = 2;
            }
            if obs.target == ProbeTarget::Transfer64K {
                transfers += 1;
            }
            now += 500;
            queue.extend(probe_reply(&mut engine, obs, now));
        }
        assert_eq!(transfers, u64::from(!reuse), "{case}");
        let state = engine.state_view(now);
        assert_eq!(state.bytes_spent_hour, cost + transfers * 65536, "{case}");
        assert_eq!(state.ranked_nodes[0].ready_count, 1, "{case}");
        assert_eq!(
            state.ranked_nodes[0].transfer_64k_ms,
            Some(if reuse { 1200 } else { 500 }),
            "{case}"
        );
        let mut next: VecDeque<_> = engine
            .handle_event(
                SmartEvent::StartSelection {
                    trigger: SelectionTrigger::Startup,
                },
                now + 100,
            )
            .into();
        let mut repeated = 0;
        while let Some(cmd) = next.pop_front() {
            let mut obs = reply(&cmd, true);
            if case == "wifi-network-changed" {
                obs.network_gen = 2;
            }
            repeated += usize::from(obs.target == ProbeTarget::Transfer64K);
            now += 500;
            next.extend(probe_reply(&mut engine, obs, now));
        }
        assert_eq!(repeated, 1, "{case}");
    }
}

#[test]
fn cellular_startup_can_replace_slow_ready_route_after_two_confirmations() {
    for (active_ms, switch) in [(750, false), (8100, true)] {
        let mut engine = connected_engine(
            SmartSettings::default(),
            vec![node("current"), node("reserve")],
            NetworkKind::Cellular,
        );
        let mut now = 500;
        let mut queue: VecDeque<_> = engine
            .handle_event(
                SmartEvent::StartSelection {
                    trigger: SelectionTrigger::Startup,
                },
                now,
            )
            .into();
        let mut confirmations = 0;
        let mut did_switch = false;
        while let Some(cmd) = queue.pop_front() {
            if let SmartCommand::ApplyOutbound { node_id, .. } = cmd {
                assert_eq!(node_id, "reserve");
                assert_eq!(confirmations, 2);
                did_switch = true;
                break;
            }
            let mut obs = reply(&cmd, true);
            if obs.target == ProbeTarget::Transfer64K {
                if obs.node_id == "current" {
                    obs.elapsed_ms = active_ms;
                } else {
                    confirmations += 1;
                }
            }
            now += 500;
            queue.extend(probe_reply(&mut engine, obs, now));
        }
        assert_eq!(did_switch, switch);
    }
}

#[test]
fn ambiguous_service_is_neutral_and_cannot_contaminate_another_route() {
    use umiray_core::smart::ServiceKind::Youtube;
    let mut history = ObservationHistory::new();
    for id in ["a", "b"] {
        for attempt in 1..=2 {
            history.record(obs_64k(1, id, attempt, 500, 65_536, 0, true), 100);
        }
    }
    let service = |id: &str, attempt, status, reason: Option<&str>| ProbeObservation {
        target: ProbeTarget::Service { service: Youtube },
        target_bytes: 0,
        http_status: status,
        failure_reason: reason.map(str::to_owned),
        ..obs_64k(1, id, attempt, 500, 0, 0, reason.is_none())
    };
    history.record(service("b", 1, Some(204), None), 101);
    let enhanced = EffectiveCheckDepth::Enhanced;
    for (i, (status, reason)) in [
        (Some(451), "http_451"),
        (Some(403), "http_403"),
        (Some(429), "http_429"),
        (Some(302), "redirect_302"),
        (Some(200), "challenge"),
        (None, "connect_http_451"),
        (Some(451), "probe_sel_not_verified_or_restored"),
        (None, "timeout"),
        (None, "tls"),
        (None, "dns"),
    ].into_iter().enumerate() {
        history.record(service("a", i as u64 + 1, status, Some(reason)), 102 + i as u64);
        let a = evaluate_node(&node("a"), &history, 1, 200, &[Youtube]);
        let b = evaluate_node(&node("b"), &history, 1, 200, &[Youtube]);
        let denied = reason == "http_451";
        assert_eq!(a.yt_ok, denied.then_some(false));
        assert_eq!(a.services_checked, u8::from(denied));
        assert_eq!(a.is_confirmed_for_failover(enhanced), !denied);
        assert!(a.is_confirmed_for_failover(EffectiveCheckDepth::Basic));
        assert_eq!(b.yt_ok, Some(true));
        let mut ranked = vec![a, b];
        rank_evaluations(&mut ranked, enhanced);
        assert_eq!(ranked[0].node_id, if denied { "b" } else { "a" });
    }
}

fn winner_obs(
    session_gen: u64,
    network_gen: u64,
    run_id: u64,
    node_id: &str,
    attempt: u64,
    verified: bool,
    bytes: usize,
) -> ProbeObservation {
    ProbeObservation {
        session_gen,
        network_gen,
        run_id,
        node_id: node_id.to_string(),
        node_revision: 1,
        attempt,
        target: ProbeTarget::WinnerSpeed,
        verified,
        http_status: if verified { Some(200) } else { None },
        bytes_read: bytes,
        target_bytes: 4 * 1024 * 1024,
        tls_ms: Some(100),
        first_byte_ms: Some(200),
        repeat_first_byte_ms: None,
        bytes_16k_ms: Some(260),
        bytes_32k_ms: Some(300),
        body_window_bytes: Some(bytes.saturating_sub(8_192)),
        body_window_us: Some(250_000),
        elapsed_ms: 600,
        max_idle_ms: 50,
        failure_stage: None,
        failure_reason: if verified {
            None
        } else {
            Some("eof_short".to_string())
        },
    }
}

fn setup_wifi_three_finalists(now_start: u64, automatic: bool) -> (SmartEngine, u64) {
    let mut engine = SmartEngine::new(SmartSettings {
        auto_winner_speed_test: automatic,
        ..Default::default()
    });
    let mut now = now_start;
    engine.handle_event(
        SmartEvent::SyncNodes {
            nodes: vec![node("a"), node("b"), node("c"), node("d"), node("e"), node("extra")],
            active_node_id: Some("a".into()),
            profile_revision: 1,
        },
        now,
    );
    engine.handle_event(
        SmartEvent::NetworkChanged {
            network: NetworkState {
                kind: NetworkKind::Wifi,
                generation: 1,
                key: "wifi:wlan0:home".into(),
                validated: true,
                metered: false,
            },
        },
        now,
    );
    engine.handle_event(
        SmartEvent::VpnConnected {
            session_gen: 1,
            active_node_id: Some("a".into()),
            profile_revision: 1,
        },
        now,
    );
    let mut queue: VecDeque<SmartCommand> = engine
        .handle_event(
            SmartEvent::StartSelection {
                trigger: SelectionTrigger::Startup,
            },
            now,
        )
        .into();
    let mut winner_completed = false;
    while let Some(cmd) = queue.pop_front() {
        now += 100;
        match cmd {
            SmartCommand::RunProbe {
                session_gen,
                network_gen,
                run_id,
                node_id,
                attempt,
                target,
                ..
            } => {
                let obs = match target {
                    ProbeTarget::Ping => ProbeObservation {
                        session_gen,
                        network_gen,
                        run_id,
                        node_id,
                        node_revision: 1,
                        attempt,
                        target,
                        verified: true,
                        http_status: Some(204),
                        bytes_read: 0,
                        target_bytes: 0,
                        tls_ms: None,
                        first_byte_ms: None,
                        repeat_first_byte_ms: None,
                        bytes_16k_ms: None,
                        bytes_32k_ms: None,
                        body_window_bytes: None,
                        body_window_us: None,
                        elapsed_ms: 40,
                        max_idle_ms: 0,
                        failure_stage: None,
                        failure_reason: None,
                    },
                    ProbeTarget::Transfer64K => ProbeObservation {
                        session_gen,
                        network_gen,
                        run_id,
                        node_id: node_id.clone(),
                        node_revision: 1,
                        attempt,
                        target,
                        verified: true,
                        http_status: Some(200),
                        bytes_read: 65_536,
                        target_bytes: 65_536,
                        tls_ms: Some(100),
                        first_byte_ms: Some(200),
                        repeat_first_byte_ms: None,
                        bytes_16k_ms: Some(300),
                        bytes_32k_ms: Some(400),
                        body_window_bytes: None,
                        body_window_us: None,
                        elapsed_ms: match node_id.as_str() {
                            "a" => 400,
                            "extra" => 900,
                            _ => 500,
                        },
                        max_idle_ms: 20,
                        failure_stage: None,
                        failure_reason: None,
                    },
                    ProbeTarget::Transfer256K => ProbeObservation {
                        session_gen,
                        network_gen,
                        run_id,
                        node_id,
                        node_revision: 1,
                        attempt,
                        target,
                        verified: true,
                        http_status: Some(200),
                        bytes_read: 262_144,
                        target_bytes: 262_144,
                        tls_ms: Some(100),
                        first_byte_ms: Some(200),
                        repeat_first_byte_ms: None,
                        bytes_16k_ms: Some(300),
                        bytes_32k_ms: Some(400),
                        body_window_bytes: None,
                        body_window_us: None,
                        elapsed_ms: 600,
                        max_idle_ms: 20,
                        failure_stage: None,
                        failure_reason: None,
                    },
                    ProbeTarget::Service { .. } => ProbeObservation {
                        session_gen,
                        network_gen,
                        run_id,
                        node_id,
                        node_revision: 1,
                        attempt,
                        target,
                        verified: true,
                        http_status: Some(204),
                        bytes_read: 0,
                        target_bytes: 0,
                        tls_ms: Some(80),
                        first_byte_ms: Some(120),
                        repeat_first_byte_ms: None,
                        bytes_16k_ms: None,
                        bytes_32k_ms: None,
                        body_window_bytes: None,
                        body_window_us: None,
                        elapsed_ms: 150,
                        max_idle_ms: 0,
                        failure_stage: None,
                        failure_reason: None,
                    },
                    ProbeTarget::WinnerSpeed => {
                        winner_completed = true;
                        winner_obs(
                            session_gen,
                            network_gen,
                            run_id,
                            &node_id,
                            attempt,
                            true,
                            4 * 1024 * 1024,
                        )
                    }
                    _ => continue,
                };
                queue.extend(engine.handle_event(SmartEvent::ProbeResult { observation: obs }, now));
            }
            SmartCommand::ApplyOutbound { run_id, node_id, .. } => {
                queue.extend(engine.handle_event(
                    SmartEvent::SwitchApplied { run_id, node_id, success: true, error: None },
                    now,
                ));
            }
            SmartCommand::VerifyActiveRoute { session_gen, network_gen, run_id, node_id, attempt, .. } => {
                let obs = ProbeObservation {
                    session_gen,
                    network_gen,
                    run_id,
                    node_id: node_id.clone(),
                    node_revision: 1,
                    attempt,
                    target: ProbeTarget::VerifyActiveRoute,
                    verified: true,
                    http_status: Some(200),
                    bytes_read: 65_536,
                    target_bytes: 65_536,
                    tls_ms: Some(80),
                    first_byte_ms: Some(120),
                    repeat_first_byte_ms: None,
                    bytes_16k_ms: Some(160),
                    bytes_32k_ms: Some(200),
                    body_window_bytes: None,
                    body_window_us: None,
                    elapsed_ms: 300,
                    max_idle_ms: 20,
                    failure_stage: None,
                    failure_reason: None,
                };
                queue.extend(engine.handle_event(
                    SmartEvent::PostSwitchVerifyResult { run_id, node_id, observation: obs },
                    now,
                ));
            }
            SmartCommand::PersistSelectedNode { run_id, node_id, expected_revision } => {
                queue.extend(engine.handle_event(
                    SmartEvent::PersistResult {
                        run_id,
                        node_id,
                        new_revision: Some(expected_revision + 1),
                        success: true,
                        revision_conflict: false,
                        error: None,
                    },
                    now,
                ));
            }
            _ => {}
        }
    }
    assert_eq!(winner_completed, automatic);
    assert_eq!(engine.state_view(now).phase, "idle");
    (engine, now)
}

#[test]
fn smart_explicit_winner_speed_request_works_with_automatic_measurement_disabled() {
    let (mut engine, now) = setup_wifi_three_finalists(1_000, false);
    engine.handle_event(
        SmartEvent::ManualNodeSelected {
            node_id: "b".into(),
            profile_revision: 2,
        },
        now + 100,
    );
    let automatic = engine.handle_event(
        SmartEvent::SmartNodeSwitchConfirmed {
            node_id: "b".into(),
            profile_revision: 2,
        },
        now + 200,
    );
    assert!(automatic.is_empty());
    assert_eq!(engine.state_view(now + 200).winner_bytes_spent_hour, 0);

    let command = SmartEvent::StartSelection {
        trigger: SelectionTrigger::ManualWinnerSpeed,
    };
    let commands = engine.handle_event(command.clone(), now + 300);
    let [SmartCommand::RunProbe {
        target: ProbeTarget::WinnerSpeed,
        node_id,
        run_id,
        attempt,
        ..
    }] = commands.as_slice() else {
        panic!("expected one winner measurement, got {commands:?}");
    };
    assert_eq!(node_id, "b");
    let sample = winner_obs(1, 1, *run_id, node_id, *attempt, true, 4 * 1024 * 1024);
    assert!(probe_reply(&mut engine, sample, now + 800).is_empty());
    let state = engine.state_view(now + 800);
    assert_eq!(state.phase, "idle");
    assert_eq!(state.winner_bytes_spent_hour, 4 * 1024 * 1024);
    assert!(state.ranked_nodes.iter().any(|row| row.node_id == "b" && row.winner_speed_kbps.is_some()));

    let mut network = net(NetworkKind::Wifi, 1);
    network.metered = true;
    engine.handle_event(SmartEvent::NetworkChanged { network }, now + 900);
    assert!(engine.handle_event(command, now + 1_000).is_empty());
}

#[test]
fn smart_user_selected_measures_winner_speed_handles_abc_aba_and_exclusions() {
    // 1) Pick reserve finalist B -> MeasuringWinner -> success populates speed, returns idle.
    let (mut engine, mut now) = setup_wifi_three_finalists(1_000, true);
    now += 100;
    engine.handle_event(
        SmartEvent::ManualNodeSelected {
            node_id: "b".into(),
            profile_revision: 2,
        },
        now,
    );
    let cmds_b = engine.handle_event(
        SmartEvent::SmartNodeSwitchConfirmed {
            node_id: "b".into(),
            profile_revision: 2,
        },
        now,
    );
    assert_eq!(engine.state_view(now).phase, "measuring_winner");
    let (run_b, att_b) = match cmds_b.as_slice() {
        [SmartCommand::RunProbe { run_id, node_id, attempt, target: ProbeTarget::WinnerSpeed, .. }] => {
            assert_eq!(node_id, "b");
            (*run_id, *attempt)
        }
        other => panic!("expected single WinnerSpeed for b, got {other:?}"),
    };
    now += 500;
    engine.handle_event(
        SmartEvent::ProbeResult {
            observation: winner_obs(1, 1, run_b, "b", att_b, true, 4 * 1024 * 1024),
        },
        now,
    );
    let st_b = engine.state_view(now);
    assert_eq!(st_b.phase, "idle");
    let row_b = st_b.ranked_nodes.iter().find(|r| r.node_id == "b").unwrap();
    assert!(row_b.winner_speed_kbps.unwrap_or(0) > 0);

    // 2) A -> B -> A reuse: returning to A skips duplicate 4 MiB download.
    now += 100;
    engine.handle_event(
        SmartEvent::ManualNodeSelected {
            node_id: "a".into(),
            profile_revision: 3,
        },
        now,
    );
    let reuse_cmds = engine.handle_event(
        SmartEvent::SmartNodeSwitchConfirmed {
            node_id: "a".into(),
            profile_revision: 3,
        },
        now,
    );
    assert!(reuse_cmds.is_empty(), "expected reuse without duplicate 4 MiB probe");
    let st_a = engine.state_view(now);
    assert_eq!(st_a.phase, "idle");
    assert!(
        st_a.ranked_nodes
            .iter()
            .find(|r| r.node_id == "a")
            .unwrap()
            .winner_speed_kbps
            .unwrap_or(0)
            > 0
    );

    // 3) Rapid A -> B -> C: late B rejected (bytes accounted), C accepted.
    let (mut e2, mut t2) = setup_wifi_three_finalists(2_000, true);
    t2 += 100;
    e2.handle_event(SmartEvent::ManualNodeSelected { node_id: "b".into(), profile_revision: 2 }, t2);
    let cmds_b2 = e2.handle_event(SmartEvent::SmartNodeSwitchConfirmed { node_id: "b".into(), profile_revision: 2 }, t2);
    let (run_b2, att_b2) = match cmds_b2.as_slice() {
        [SmartCommand::RunProbe { run_id, attempt, target: ProbeTarget::WinnerSpeed, .. }] => (*run_id, *attempt),
        other => panic!("expected WinnerSpeed for b, got {other:?}"),
    };
    t2 += 50;
    let cancel_c = e2.handle_event(SmartEvent::ManualNodeSelected { node_id: "c".into(), profile_revision: 3 }, t2);
    assert!(cancel_c.iter().any(|c| matches!(c, SmartCommand::CancelInflightProbes { run_id, .. } if *run_id == run_b2)));
    let cmds_c = e2.handle_event(SmartEvent::SmartNodeSwitchConfirmed { node_id: "c".into(), profile_revision: 3 }, t2);
    let (run_c, att_c) = match cmds_c.as_slice() {
        [SmartCommand::RunProbe { run_id, node_id, attempt, target: ProbeTarget::WinnerSpeed, .. }] => {
            assert_eq!(node_id, "c");
            (*run_id, *attempt)
        }
        other => panic!("expected WinnerSpeed for c, got {other:?}"),
    };
    let bytes_before_late = e2.state_view(t2).winner_bytes_spent_hour;
    t2 += 100;
    e2.handle_event(
        SmartEvent::ProbeResult {
            observation: winner_obs(1, 1, run_b2, "b", att_b2, true, 123_456),
        },
        t2,
    );
    assert_eq!(e2.state_view(t2).phase, "measuring_winner");
    // Accept C -> idle and C speed populated.
    t2 += 100;
    e2.handle_event(
        SmartEvent::ProbeResult {
            observation: winner_obs(1, 1, run_c, "c", att_c, true, 4 * 1024 * 1024),
        },
        t2,
    );
    let st_c = e2.state_view(t2);
    assert_eq!(st_c.phase, "idle");
    assert!(st_c.winner_bytes_spent_hour >= bytes_before_late);
    assert!(st_c.ranked_nodes.iter().find(|r| r.node_id == "c").unwrap().winner_speed_kbps.unwrap_or(0) > 0);
    assert_eq!(st_c.active_node_id.as_deref(), Some("c"));

    // 4) Failed WinnerSpeed keeps B active, returns idle, leaves speed empty.
    let (mut e3, mut t3) = setup_wifi_three_finalists(3_000, true);
    t3 += 100;
    e3.handle_event(SmartEvent::ManualNodeSelected { node_id: "b".into(), profile_revision: 2 }, t3);
    let cmds_fail = e3.handle_event(SmartEvent::SmartNodeSwitchConfirmed { node_id: "b".into(), profile_revision: 2 }, t3);
    let (run_f, att_f) = match cmds_fail.as_slice() {
        [SmartCommand::RunProbe { run_id, attempt, target: ProbeTarget::WinnerSpeed, .. }] => (*run_id, *attempt),
        other => panic!("expected WinnerSpeed for b, got {other:?}"),
    };
    e3.handle_event(
        SmartEvent::ProbeResult {
            observation: winner_obs(1, 1, run_f, "b", att_f, false, 65_536),
        },
        t3 + 100,
    );
    let st_f = e3.state_view(t3 + 100);
    assert_eq!(st_f.phase, "idle");
    assert_eq!(st_f.active_node_id.as_deref(), Some("b"));
    assert_eq!(st_f.ranked_nodes.iter().find(|r| r.node_id == "b").unwrap().winner_speed_kbps, None);

    // 5) Exclusions: manual, cellular, metered wifi, ethernet, disconnected, non-finalist, mismatch.
    let (mut e4, mut t4) = setup_wifi_three_finalists(4_000, true);
    t4 += 100;
    e4.handle_event(SmartEvent::ManualNodeSelected { node_id: "b".into(), profile_revision: 2 }, t4);
    assert!(e4.handle_event(SmartEvent::SmartNodeSwitchConfirmed { node_id: "b".into(), profile_revision: 99 }, t4).is_empty());
    assert!(e4.handle_event(SmartEvent::SmartNodeSwitchConfirmed { node_id: "a".into(), profile_revision: 2 }, t4).is_empty());
    e4.handle_event(SmartEvent::ManualModeChanged { manual_mode: true }, t4);
    assert!(e4.handle_event(SmartEvent::SmartNodeSwitchConfirmed { node_id: "b".into(), profile_revision: 2 }, t4).is_empty());
    e4.handle_event(SmartEvent::ManualModeChanged { manual_mode: false }, t4);
    e4.handle_event(SmartEvent::NetworkChanged { network: NetworkState { kind: NetworkKind::Wifi, generation: 1, key: "wifi:wlan0:home".into(), validated: true, metered: true } }, t4);
    assert!(e4.handle_event(SmartEvent::SmartNodeSwitchConfirmed { node_id: "b".into(), profile_revision: 2 }, t4).is_empty());
    e4.handle_event(SmartEvent::NetworkChanged { network: NetworkState { kind: NetworkKind::Cellular, generation: 2, key: "cell:rmnet0:1".into(), validated: true, metered: true } }, t4);
    assert!(e4.handle_event(SmartEvent::SmartNodeSwitchConfirmed { node_id: "b".into(), profile_revision: 2 }, t4).is_empty());
    e4.handle_event(SmartEvent::NetworkChanged { network: NetworkState { kind: NetworkKind::Ethernet, generation: 3, key: "eth:eth0:1".into(), validated: true, metered: false } }, t4);
    assert!(e4.handle_event(SmartEvent::SmartNodeSwitchConfirmed { node_id: "b".into(), profile_revision: 2 }, t4).is_empty());
    // Non-finalist
    let (mut e5, mut t5) = setup_wifi_three_finalists(5_000, true);
    t5 += 100;
    assert!(!e5.state_view(t5).ranked_nodes.iter().find(|r| r.node_id == "extra").unwrap().finalist);
    e5.handle_event(SmartEvent::ManualNodeSelected { node_id: "extra".into(), profile_revision: 2 }, t5);
    assert!(e5.handle_event(SmartEvent::SmartNodeSwitchConfirmed { node_id: "extra".into(), profile_revision: 2 }, t5).is_empty());
    // Network change / disconnect cancel active MeasuringWinner
    t5 += 100;
    e5.handle_event(SmartEvent::ManualNodeSelected { node_id: "b".into(), profile_revision: 3 }, t5);
    let _ = e5.handle_event(SmartEvent::SmartNodeSwitchConfirmed { node_id: "b".into(), profile_revision: 3 }, t5);
    assert_eq!(e5.state_view(t5).phase, "measuring_winner");
    e5.handle_event(SmartEvent::VpnDisconnected, t5 + 50);
    assert_eq!(e5.state_view(t5 + 50).phase, "idle");
}

fn post_connection_survey(nodes: usize, active_ms: u32) -> SmartEngine {
    prepared_startup_survey(
        (0..nodes).map(|id| node(&format!("n{id}"))).collect(),
        active_ms,
        NetworkKind::Cellular,
        false,
    )
}

fn prepared_startup_survey(
    nodes: Vec<NodeDescriptor>,
    active_ms: u32,
    kind: NetworkKind,
    auto_winner_speed_test: bool,
) -> SmartEngine {
    let mut engine = connected_engine(
        SmartSettings {
            check_depth: CheckDepthSetting::Off,
            check_telegram: false,
            check_youtube: false,
            auto_winner_speed_test,
            ..Default::default()
        },
        nodes,
        kind,
    );
    engine.handle_event(SmartEvent::VpnDisconnected, 350);
    let mut observation = obs_64k(0, "n0", 1, active_ms, 65_536, 0, true);
    observation.session_gen = 2;
    engine.handle_event(SmartEvent::StartupTransfer { observation }, 400);
    engine.handle_event(
        SmartEvent::VpnConnected {
            session_gen: 2,
            active_node_id: Some("n0".into()),
            profile_revision: 10,
        },
        420,
    );
    engine
}

fn start_post_connection_survey(engine: &mut SmartEngine) -> Vec<SmartCommand> {
    engine.handle_event(
        SmartEvent::StartSelection {
            trigger: SelectionTrigger::Startup,
        },
        500,
    )
}

#[test]
fn post_connection_window_profiles() {
    for profile in ["fast", "slow", "failures", "budget"] {
        let mut engine = post_connection_survey(8, 500);
        let seed_bytes = if profile == "budget" {
            let state = engine.state_view(450);
            let bytes = state.bytes_budget_hour - state.bytes_spent_hour - 20_000;
            engine.handle_event(SmartEvent::AccountTransfer { bytes }, 450);
            bytes
        } else {
            0
        };
        let mut commands = start_post_connection_survey(&mut engine);
        let deadline = engine
            .state_view(500)
            .startup_remaining_ms
            .map(|ms| 500 + ms);
        let mut scheduled = Vec::new();
        let mut now = 500;
        let mut first_b = None;
        let mut late = None;
        let mut expired = false;
        loop {
            for command in commands.drain(..) {
                if let SmartCommand::RunProbe { .. } = command {
                    let passed =
                        profile != "failures" || reply(&command, true).target == ProbeTarget::Ping;
                    let mut observation = reply(&command, passed);
                    let duration = if observation.target == ProbeTarget::Ping {
                        100
                    } else if profile == "slow" {
                        8_000
                    } else if profile == "failures" {
                        observation.bytes_read = 16_384;
                        4_000
                    } else {
                        700
                    };
                    observation.elapsed_ms = duration;
                    scheduled.push((now + u64::from(duration), observation));
                } else if let SmartCommand::CancelInflightProbes { .. } = command {
                    expired = true;
                }
            }
            let state = engine.state_view(now);
            if state.phase == "idle" {
                assert_eq!(state.active_node_id.as_deref(), Some("n0"));
                break;
            }
            let index = scheduled
                .iter()
                .enumerate()
                .min_by_key(|(_, (at, _))| *at)
                .unwrap_or_else(|| panic!("{profile}, phase {}", state.phase))
                .0;
            let (at, observation) = scheduled.swap_remove(index);
            if let Some(deadline) = deadline.filter(|deadline| at >= *deadline) {
                now = deadline;
                late = Some((at, observation));
                commands = engine.handle_event(SmartEvent::Tick, now);
            } else {
                now = at;
                commands = probe_reply(&mut engine, observation, now);
                if first_b.is_none()
                    && engine.state_view(now).ranked_nodes.iter().any(|row| {
                        row.node_id != "n0"
                            && row.ready_count >= 2
                            && row.last_outcome == Some(umiray_core::smart::ProbeOutcome::Ready)
                    })
                {
                    first_b = Some(now - 400);
                }
            }
        }
        let state = engine.state_view(now);
        let spent = state.bytes_spent_hour - seed_bytes;
        let reason = if first_b.is_some() {
            "ready"
        } else if expired {
            "deadline"
        } else if state.budget_limited {
            "budget"
        } else {
            "failed_probes"
        };
        let settled_bytes = if let Some((at, observation)) = late {
            let bytes = observation.bytes_read as u64;
            assert!(probe_reply(&mut engine, observation.clone(), at).is_empty());
            assert!(probe_reply(&mut engine, observation, at + 1).is_empty());
            let after = engine.state_view(at + 1);
            assert_eq!(after.bytes_spent_hour, state.bytes_spent_hour + bytes);
            assert_eq!(after.ranked_nodes, state.ranked_nodes);
            after.bytes_spent_hour - seed_bytes
        } else {
            spent
        };
        println!(
            "{profile}: B={first_b:?}, reason={reason}, stop_ms={}, bytes_at_stop={spent}, bytes_after_late={}",
            now - 400,
            settled_bytes,
        );
        assert_eq!(
            first_b.is_some(),
            profile == "fast" || (profile == "slow" && deadline != Some(15_400))
        );
    }
}

#[test]
fn post_connection_window_boundary_and_network_change() {
    for (offset, network_change) in [(-1, false), (0, false), (1, false), (-1, true)] {
        let mut engine = post_connection_survey(8, 500);
        let mut cmds = start_post_connection_survey(&mut engine);
        let Some(remaining) = engine.state_view(500).startup_remaining_ms else {
            return;
        };
        let at = (500 + remaining).checked_add_signed(offset).unwrap();
        let mut now = 500;
        let transfer = loop {
            let obs = reply(&cmds.remove(0), true);
            if obs.target == ProbeTarget::Transfer64K {
                if now + 20_000 < at && !network_change {
                    now += 8_000;
                    let mut preceding = obs;
                    preceding.verified = false;
                    preceding.bytes_read = 0;
                    cmds.extend(probe_reply(&mut engine, preceding, now));
                    continue;
                }
                break obs;
            }
            now += 100;
            cmds.extend(probe_reply(&mut engine, obs, now));
        };
        if network_change {
            engine.handle_event(
                SmartEvent::NetworkChanged {
                    network: net(NetworkKind::Wifi, 2),
                },
                at - 1,
            );
        }
        let next = probe_reply(&mut engine, transfer, at);
        let state = engine.state_view(at);
        let accepted = offset < 0 && !network_change;
        assert_eq!(
            state
                .ranked_nodes
                .iter()
                .any(|row| row.node_id != "n0" && row.ready_count == 1),
            accepted
        );
        assert!(!state.ranked_nodes.iter().any(|row| row.node_id != "n0" && row.finalist));
        assert_eq!(state.bytes_spent_hour, 131_072);
        assert_eq!(
            next.iter()
                .any(|command| matches!(command, SmartCommand::CancelInflightProbes { .. })),
            offset >= 0
        );
    }
}

#[test]
fn post_connection_window_does_not_interrupt_switch_transaction() {
    for verify_ok in [true, false] {
        let mut engine = post_connection_survey(2, 8_100);
        let mut commands = VecDeque::from(start_post_connection_survey(&mut engine));
        let Some(remaining) = engine.state_view(500).startup_remaining_ms else {
            return;
        };
        let deadline = 500 + remaining;
        let mut at = deadline - 2_000;
        let (run_id, node_id) = loop {
            let cmd = commands.pop_front().unwrap();
            match cmd {
                SmartCommand::ApplyOutbound {
                    run_id, node_id, ..
                } => break (run_id, node_id),
                SmartCommand::RunProbe { .. } => {
                    at += 100;
                    commands.extend(probe_reply(&mut engine, reply(&cmd, true), at));
                }
                _ => {}
            }
        };
        assert!(engine.handle_event(SmartEvent::Tick, deadline).is_empty());
        assert!(engine.can_apply(run_id, &node_id, deadline));
        let verify = engine.handle_event(
            SmartEvent::SwitchApplied {
                run_id,
                node_id: node_id.clone(),
                success: true,
                error: None,
            },
            deadline + 1,
        );
        assert!(engine
            .handle_event(SmartEvent::Tick, deadline + 2)
            .is_empty());
        let next = engine.handle_event(
            SmartEvent::PostSwitchVerifyResult {
                run_id,
                node_id,
                observation: reply(&verify[0], verify_ok),
            },
            deadline + 3,
        );
        assert!(engine
            .handle_event(SmartEvent::Tick, deadline + 4)
            .is_empty());
        if verify_ok {
            assert!(next
                .iter()
                .any(|cmd| matches!(cmd, SmartCommand::PersistSelectedNode { .. })));
        } else {
            assert!(next
                .iter()
                .any(|cmd| matches!(cmd, SmartCommand::RollbackOutbound { .. })));
        }
    }
}

#[test]
fn partial_progress_replay() {
    use umiray_core::smart::{TrafficCounters, TrafficProgressSample};

    let partial = [(0, 900), (2048, 900), (0, 900), (1024, 900)];
    // Метка описывает прогресс приложения и задаётся независимо от счётчиков UID.
    for (name, app_partial_stall, tail, expected_at) in [
        ("partial-file", true, partial, Some(30_000)),
        ("partial-screen-off", true, partial, Some(30_000)),
        ("healthy-identical-uid", false, partial, Some(30_000)),
        (
            "masked-by-parallel-transfer",
            true,
            [(80_000, 900); 4],
            None,
        ),
        ("chat", false, [(0, 900), (300, 0), (0, 0), (300, 0)], None),
        ("idle", false, [(0, 0); 4], None),
        (
            "paused-download",
            false,
            [(0, 900), (0, 0), (80_000, 900), (1024, 900)],
            None,
        ),
        ("doze", false, partial, None),
        ("probe-between-samples", false, partial, None),
        ("counter-reset", false, partial, None),
        ("new-network", false, partial, None),
        ("new-session", false, partial, None),
        ("new-node", false, partial, None),
        ("delayed", false, partial, None),
        ("delayed-delivery", false, partial, None),
        ("out-of-order", false, partial, None),
        ("auto-check-off", false, partial, None),
        ("ordinary", false, partial, None),
        ("manual", false, partial, None),
        ("full-stall", false, [(0, 900); 4], None),
    ] {
        let settings = SmartSettings {
            check_depth: if name == "ordinary" {
                CheckDepthSetting::Off
            } else {
                CheckDepthSetting::Always
            },
            auto_check_enabled: name != "auto-check-off",
            auto_switch_enabled: true,
            ..SmartSettings::default()
        };
        let mut engine =
            connected_engine(settings, vec![node("n1"), node("n2")], NetworkKind::Wifi);
        if name == "manual" {
            engine.handle_event(SmartEvent::ManualModeChanged { manual_mode: true }, 400);
        }
        let mut rx = 10_000;
        let mut tx = 10_000;
        let mut signal = None;
        let mut legacy_probe = false;
        for (i, (drx, dtx)) in [(0, 0), (100_000, 1000), (90_000, 1000)]
            .into_iter()
            .chain(tail)
            .enumerate()
        {
            let time = (i as u64) * 5_000;
            if i == 3 {
                match name {
                    "counter-reset" => {
                        rx = 0;
                        tx = 0;
                    }
                    "new-network" => {
                        engine.handle_event(
                            SmartEvent::NetworkChanged {
                                network: net(NetworkKind::Wifi, 2),
                            },
                            time,
                        );
                    }
                    "new-session" => {
                        engine.handle_event(
                            SmartEvent::VpnConnected {
                                session_gen: 2,
                                active_node_id: Some("n1".into()),
                                profile_revision: 10,
                            },
                            time,
                        );
                    }
                    "new-node" => {
                        engine.handle_event(
                            SmartEvent::SyncNodes {
                                nodes: vec![node("n1"), node("n2")],
                                active_node_id: Some("n2".into()),
                                profile_revision: 11,
                            },
                            time,
                        );
                    }
                    _ => {}
                }
            }
            rx += drx;
            tx += dtx;
            let elapsed_ms = match name {
                "delayed" if i >= 3 => time + 12_000,
                "out-of-order" if i == 4 => time - 6_000,
                _ => time,
            };
            let commands = engine.handle_event(
                SmartEvent::TrafficSample {
                    counters: TrafficCounters {
                        rx_bytes: rx,
                        tx_bytes: tx,
                        interactive: name != "partial-screen-off" && name != "doze",
                        device_idle: name == "doze" && i >= 3,
                        progress: Some(TrafficProgressSample {
                            elapsed_ms,
                            probe_epoch: u64::from(name == "probe-between-samples" && i >= 3),
                            // Первый отсчёт после смены намеренно принадлежит прежнему контексту.
                            session_gen: if name == "new-session" && i >= 4 {
                                2
                            } else {
                                1
                            },
                            network_gen: if name == "new-network" && i >= 4 {
                                2
                            } else {
                                1
                            },
                        }),
                        ..TrafficCounters::default()
                    },
                },
                1_000
                    + time
                    + if name == "delayed-delivery" && i >= 3 {
                        12_000
                    } else {
                        0
                    },
            );
            for command in commands {
                match command {
                    SmartCommand::PartialDegradationObserved => {
                        assert!(signal.replace(time).is_none(), "{name}");
                    }
                    SmartCommand::RunProbe {
                        node_id,
                        target: ProbeTarget::Transfer64K,
                        ..
                    } if name == "full-stall" && node_id == "n1" => legacy_probe = true,
                    SmartCommand::LogEvent { .. } if name == "full-stall" => {}
                    other => panic!("{name}: unexpected command {other:?}"),
                }
            }
        }
        println!(
            "{name},app_partial_stall={app_partial_stall},partial_at_ms={signal:?},legacy_probe={legacy_probe}"
        );
        assert_eq!(signal, expected_at, "{name}");
        assert_eq!(legacy_probe, name == "full-stall", "{name}");
    }
}

#[test]
fn weak_flow_checks_active_route_only_with_fresh_user_demand() {
    use umiray_core::smart::{TrafficCounters, TrafficProgressSample};
    for (name, tail, connections, last_tx, expect_probe) in [
        ("trickle", [1024; 4], 1, 900, true),
        ("bursts", [0, 2048, 0, 1024], 1, 900, true),
        ("modest-drop", [5000; 4], 1, 900, false),
        ("no-user", [1024; 4], 0, 900, false),
        ("stale-count", [1024; 4], 1, 0, false),
        ("recovered", [1024, 1024, 1024, 80000], 1, 900, false),
    ] {
        let mut engine = connected_engine(
            SmartSettings {
                check_depth: CheckDepthSetting::Always,
                ..SmartSettings::default()
            },
            vec![node("a"), node("b")],
            NetworkKind::Cellular,
        );
        let (mut rx, mut tx) = (0, 0);
        // Новый период хорошей передачи после проверки не отменяет лимит в пять минут.
        for start in [1000, 51000, 301000] {
            let mut probes = 0;
            for (i, delta) in [0, 100000, 100000].into_iter().chain(tail).enumerate() {
                let t = start + i as u64 * 5000;
                rx += delta;
                tx += if i == 6 { last_tx } else { 900 };
                let commands = engine.handle_event(
                    SmartEvent::TrafficSample {
                        counters: TrafficCounters {
                            rx_bytes: rx,
                            tx_bytes: tx,
                            interactive: true,
                            device_idle: false,
                            active_connections: connections,
                            progress: Some(TrafficProgressSample {
                                elapsed_ms: t,
                                probe_epoch: start,
                                session_gen: 1,
                                network_gen: 1,
                            }),
                        },
                    },
                    t,
                );
                for cmd in commands {
                    match &cmd {
                        SmartCommand::PartialDegradationObserved
                        | SmartCommand::LogEvent { .. } => {}
                        SmartCommand::RunProbe {
                            node_id,
                            target: ProbeTarget::Transfer64K,
                            ..
                        } => {
                            assert_eq!((i, node_id.as_str()), (6, "a"), "{name}");
                            probes += 1;
                            let bulk = probe_reply(&mut engine, reply(&cmd, true), t + 700);
                            assert!(matches!(bulk.as_slice(), [SmartCommand::RunProbe {
                                target: ProbeTarget::Transfer256K, node_id, ..
                            }] if node_id == "a"));
                            assert!(probe_reply(&mut engine, reply(&bulk[0], true), t + 1400)
                                .is_empty());
                        }
                        other => panic!("{name}: {other:?}"),
                    }
                }
            }
            assert_eq!(
                probes,
                i32::from(expect_probe && start != 51000),
                "{name} at {start}"
            );
        }
    }
}

#[test]
fn slow_bulk_needs_a_repeat_and_a_faster_reserve() {
    for (second_slow, reserve_slow, switch) in [
        (false, false, false),
        (true, true, false),
        (true, false, true),
    ] {
        let mut engine = connected_engine(
            SmartSettings {
                check_depth: CheckDepthSetting::Always,
                check_telegram: false,
                check_youtube: false,
                check_cloudflare: false,
                ..SmartSettings::default()
            },
            vec![node("a"), node("b")],
            NetworkKind::Cellular,
        );
        let mut now = 500;
        let mut pending = VecDeque::from(engine.handle_event(
            SmartEvent::StartSelection {
                trigger: SelectionTrigger::StallSuspected,
            },
            now,
        ));
        let (mut active_bulk, mut reserve_bulk, mut applied) = (0, 0, false);
        while let Some(cmd) = pending.pop_front() {
            match &cmd {
                SmartCommand::RunProbe {
                    node_id, target, ..
                } => {
                    let mut obs = reply(&cmd, true);
                    if *target == ProbeTarget::Transfer256K {
                        let slow = if node_id == "a" {
                            active_bulk += 1;
                            active_bulk == 1 || second_slow
                        } else {
                            reserve_bulk += 1;
                            reserve_slow
                        };
                        if slow {
                            obs.elapsed_ms = 20000;
                        }
                    }
                    now += u64::from(obs.elapsed_ms);
                    pending.extend(probe_reply(&mut engine, obs, now));
                }
                SmartCommand::ApplyOutbound { node_id, .. } => {
                    assert_eq!(node_id, "b");
                    applied = true;
                }
                SmartCommand::LogEvent { .. } | SmartCommand::ScheduleRetry { .. }
                    if reserve_slow => {}
                other => panic!("unexpected command {other:?}"),
            }
        }
        assert_eq!(
            (active_bulk, reserve_bulk, applied),
            (2, i32::from(second_slow), switch)
        );
    }
}

#[test]
fn repeated_stall_reuses_bulk_but_real_progress_rearms_detection() {
    use umiray_core::smart::{TrafficCounters, TrafficProgressSample};
    let mut engine = connected_engine(
        SmartSettings {
            check_depth: CheckDepthSetting::Always,
            ..SmartSettings::default()
        },
        vec![node("a"), node("b")],
        NetworkKind::Cellular,
    );
    let sample = |engine: &mut SmartEngine, t: u64, rx, epoch| {
        engine.handle_event(
            SmartEvent::TrafficSample {
                counters: TrafficCounters {
                    rx_bytes: rx,
                    tx_bytes: t,
                    interactive: true,
                    active_connections: 1,
                    device_idle: false,
                    progress: Some(TrafficProgressSample {
                        elapsed_ms: t,
                        probe_epoch: epoch,
                        session_gen: 1,
                        network_gen: 1,
                    }),
                },
            },
            t,
        )
    };
    let respond = |engine: &mut SmartEngine, cmds: Vec<SmartCommand>, t: u64, expect_bulk| {
        let probe = cmds
            .iter()
            .find(|c| matches!(c, SmartCommand::RunProbe { .. }))
            .unwrap();
        let follow = probe_reply(engine, reply(probe, true), t + 750);
        if expect_bulk {
            assert!(matches!(
                follow.as_slice(),
                [SmartCommand::RunProbe {
                    target: ProbeTarget::Transfer256K,
                    ..
                }]
            ));
            assert!(probe_reply(engine, reply(&follow[0], true), t + 1500).is_empty());
        } else {
            assert!(follow.is_empty());
        }
    };
    assert!(sample(&mut engine, 5000, 0, 0).is_empty());
    assert!(sample(&mut engine, 10000, 0, 0).is_empty());
    let first = sample(&mut engine, 15000, 0, 0);
    respond(&mut engine, first, 15000, true);
    // Поступили байты собственных проверок, пользовательский поток по-прежнему стоит.
    for t in (20000..=75000).step_by(5000) {
        assert!(sample(&mut engine, t, 327680, 4).is_empty());
    }
    let repeat = sample(&mut engine, 80000, 327680, 4);
    respond(&mut engine, repeat, 80000, false);
    assert!(sample(&mut engine, 85000, 393216, 6).is_empty());
    assert!(sample(&mut engine, 90000, 524288, 6).is_empty());
    assert!(sample(&mut engine, 95000, 524288, 6).is_empty());
    let again = sample(&mut engine, 100000, 524288, 6);
    respond(&mut engine, again, 100000, true);
}

#[test]
fn healthy_route_limit_does_not_follow_network_or_prevent_manual_refresh() {
    for manual in [true, false] {
        let mut engine = connected_engine(
            SmartSettings {
                check_depth: CheckDepthSetting::Always,
                ..SmartSettings::default()
            },
            vec![node("a"), node("b")],
            NetworkKind::Cellular,
        );
        let start = SmartEvent::StartSelection {
            trigger: SelectionTrigger::StallSuspected,
        };
        let probe = engine.handle_event(start.clone(), 500);
        let bulk = probe_reply(&mut engine, reply(&probe[0], true), 1200);
        probe_reply(&mut engine, reply(&bulk[0], true), 2000);
        assert!(engine.handle_event(start.clone(), 3000).is_empty());
        assert!(engine
            .handle_event(
                SmartEvent::StartSelection {
                    trigger: SelectionTrigger::BackgroundTick,
                },
                4000
            )
            .is_empty());
        let next = if manual {
            SmartEvent::StartSelection {
                trigger: SelectionTrigger::ManualRefresh,
            }
        } else {
            engine.handle_event(
                SmartEvent::NetworkChanged {
                    network: net(NetworkKind::Cellular, 2),
                },
                5000,
            );
            start
        };
        assert!(engine
            .handle_event(next, 6000)
            .iter()
            .any(|c| matches!(c, SmartCommand::RunProbe { .. })));
    }
}

#[test]
fn t029_discovery_preserves_reserve_and_background_retries_first_failure() {
    for (depth, reserve) in [
        (CheckDepthSetting::Off, 256 * 1024),
        (CheckDepthSetting::Always, 512 * 1024),
    ] {
        let mut engine = connected_engine(
            SmartSettings {
                check_depth: depth,
                ..Default::default()
            },
            vec![node("a")],
            NetworkKind::Wifi,
        );
        let budget = engine.state_view(400).bytes_budget_hour;
        engine.handle_event(SmartEvent::AccountTransfer { bytes: 65_536 }, 399);
        engine.handle_event(
            SmartEvent::AccountTransfer {
                bytes: budget - reserve - 65_536,
            },
            400,
        );
        let discovery = engine.handle_event(
            SmartEvent::StartSelection {
                trigger: SelectionTrigger::ManualRefresh,
            },
            401,
        );
        assert!(discovery
            .iter()
            .all(|command| !matches!(command, SmartCommand::RunProbe { .. })));
        let [SmartCommand::ScheduleRetry {
            retry_id, delay_ms, ..
        }, ..] = discovery.as_slice()
        else {
            panic!("expected backoff timer: {discovery:?}");
        };
        assert_eq!(*delay_ms, 30_000);
        let due = 401 + delay_ms;
        assert!(engine
            .handle_event(
                SmartEvent::RetryDue {
                    retry_id: *retry_id
                },
                due - 1
            )
            .is_empty());
        assert!(!engine
            .handle_event(
                SmartEvent::RetryDue {
                    retry_id: *retry_id
                },
                due
            )
            .is_empty());

        // После старта другой цикл ждёт только своего таймера восстановления.
        let now = 3_600_400;
        let check = engine.handle_event(
            SmartEvent::StartSelection {
                trigger: SelectionTrigger::BackgroundTick,
            },
            now,
        );
        assert!(matches!(
            check.as_slice(),
            [SmartCommand::RunProbe {
                verify_active_route: true,
                ..
            }]
        ));
        let result = probe_reply(&mut engine, reply(&check[0], false), now + 500);
        let [SmartCommand::ScheduleRetry {
            retry_id, delay_ms, ..
        }] = result.as_slice()
        else {
            panic!("expected failure confirmation: {result:?}");
        };
        assert_eq!(*delay_ms, 3_000);
        assert_eq!(engine.state_view(now + 500).consecutive_active_failures, 1);
        let check = engine.handle_event(
            SmartEvent::RetryDue {
                retry_id: *retry_id,
            },
            now + 3_500,
        );
        let mut local = reply(&check[0], false);
        local.failure_reason = Some("budget_exceeded".into());
        local.failure_stage = Some("select_outbound".into());
        local.target_bytes = 0;
        probe_reply(&mut engine, local, now + 4_000);
        let view = engine.state_view(now + 4_000);
        assert_eq!(view.consecutive_active_failures, 1);
        assert_eq!(
            view.ranked_nodes[0].last_outcome,
            Some(umiray_core::smart::ProbeOutcome::Invalid)
        );
    }
}

#[test]
fn t029_health_preserves_emergency_budget_for_failure_confirmation_and_recovery() {
    let mut engine = connected_engine(
        SmartSettings {
            check_depth: CheckDepthSetting::Off,
            ..Default::default()
        },
        vec![node("active"), node("reserve")],
        NetworkKind::Cellular,
    );
    let budget = engine.state_view(400).bytes_budget_hour;
    let spent = budget - 256 * 1024;
    let transfer_bytes = ProbeTarget::Transfer64K.expected_bytes() as u64;
    let start = SmartEvent::StartSelection {
        trigger: SelectionTrigger::BackgroundTick,
    };
    engine.handle_event(
        SmartEvent::AccountTransfer {
            bytes: transfer_bytes,
        },
        400,
    );
    engine.handle_event(
        SmartEvent::AccountTransfer {
            bytes: spent - transfer_bytes,
        },
        10_000,
    );
    for now in [11_000, 60_000, 180_000, 420_000] {
        let commands = engine.handle_event(start.clone(), now);
        assert!(commands
            .iter()
            .all(|command| !matches!(command, SmartCommand::RunProbe { .. })));
        assert_eq!(engine.state_view(now).bytes_spent_hour, spent);
    }

    // Первая запись выходит из часового окна. После запуска Health отдельная
    // передача занимает освободившийся остаток, пока проверка ещё в полёте.
    let now = 3_600_401;
    let health = engine.handle_event(start, now);
    engine.handle_event(
        SmartEvent::AccountTransfer {
            bytes: transfer_bytes,
        },
        now + 1,
    );
    let mut failed = reply(&health[0], false);
    failed.bytes_read = 1;
    let retry = probe_reply(&mut engine, failed, now + 2);
    let [SmartCommand::ScheduleRetry {
        retry_id, delay_ms, ..
    }] = retry.as_slice()
    else {
        panic!("expected confirmation timer: {retry:?}");
    };
    let now = now + 2 + delay_ms;
    let confirmation = engine.handle_event(
        SmartEvent::RetryDue {
            retry_id: *retry_id,
        },
        now,
    );
    assert_eq!(reply(&confirmation[0], false).node_id, "active");
    let recovery = probe_reply(&mut engine, reply(&confirmation[0], false), now + 1);
    let first = reply(&recovery[0], true);
    assert_eq!(first.node_id, "reserve");
    assert_eq!(first.target, ProbeTarget::Transfer64K);
    let recovery = probe_reply(&mut engine, first, now + 2);
    let confirmation = reply(&recovery[0], true);
    assert_eq!(confirmation.node_id, "reserve");
    assert_eq!(confirmation.target, ProbeTarget::Transfer64K);
    assert!(probe_reply(&mut engine, confirmation, now + 3)
        .iter()
        .all(|command| !matches!(command, SmartCommand::ApplyOutbound { .. })));
    assert_eq!(
        engine.state_view(now + 3).bytes_spent_hour,
        spent + 1 + 2 * transfer_bytes
    );
}

#[test]
fn t029_disabled_auto_check_does_not_retry_startup_or_refresh() {
    for trigger in [SelectionTrigger::Startup, SelectionTrigger::ManualRefresh] {
        for enabled_at_start in [false, true] {
            let settings = SmartSettings {
                auto_check_enabled: enabled_at_start,
                check_depth: CheckDepthSetting::Off,
                ..Default::default()
            };
            let mut engine = connected_engine(
                settings.clone(),
                vec![node("active")],
                NetworkKind::Cellular,
            );
            let mut commands: VecDeque<_> = engine
                .handle_event(SmartEvent::StartSelection { trigger }, 400)
                .into();
            let mut now = 400;
            let mut timer = None;
            while let Some(command) = commands.pop_front() {
                match command {
                    SmartCommand::RunProbe { .. } => {
                        now += 500;
                        commands.extend(probe_reply(&mut engine, reply(&command, false), now));
                    }
                    SmartCommand::ScheduleRetry {
                        retry_id, delay_ms, ..
                    } => {
                        timer = Some((retry_id, delay_ms));
                    }
                    _ => {}
                }
            }
            assert!(matches!(
                engine.state_view(now).last_decision,
                SmartDecisionSummary::Backoff { .. }
            ));
            assert_eq!(timer.is_some(), enabled_at_start);
            engine.handle_event(
                SmartEvent::UpdateSettings {
                    settings: SmartSettings {
                        auto_check_enabled: false,
                        ..settings
                    },
                },
                now + 1,
            );
            let (retry_id, delay_ms) = timer.unwrap_or((1, 30_000));
            assert!(engine
                .handle_event(SmartEvent::RetryDue { retry_id }, now + delay_ms)
                .is_empty());
        }
    }
}

#[test]
fn t029_lte_bootstrap_window_survives_profile_sync_for_unchanged_node() {
    use umiray_core::smart::{LteNodeFilter, LteNodePolicy};

    for change in [
        "profile",
        "other-node",
        "revision",
        "removed",
        "incompatible",
        "forbidden",
    ] {
        let settings = SmartSettings {
            check_depth: CheckDepthSetting::Off,
            lte_filter: LteNodeFilter {
                policy: LteNodePolicy::CellularOnly,
                ..Default::default()
            },
            ..Default::default()
        };
        let lte = NodeDescriptor {
            is_lte: true,
            ..node("lte")
        };
        let mut engine = connected_engine(
            settings.clone(),
            vec![node("regular"), lte.clone()],
            NetworkKind::Cellular,
        );
        engine.handle_event(SmartEvent::VpnDisconnected, 350);
        let mut observation = obs_64k(0, "lte", 1, 1200, 65_536, 0, true);
        observation.session_gen = 2;
        engine.handle_event(SmartEvent::StartupTransfer { observation }, 400);

        let mut nodes = vec![node("regular"), lte];
        match change {
            "other-node" => nodes[0].revision += 1,
            "revision" => nodes[1].revision += 1,
            "removed" => {
                nodes.pop();
            }
            "incompatible" => nodes[1].compatible = false,
            "forbidden" => {
                engine.handle_event(
                    SmartEvent::UpdateSettings {
                        settings: SmartSettings {
                            lte_filter: LteNodeFilter {
                                policy: LteNodePolicy::AlwaysExclude,
                                ..settings.lte_filter
                            },
                            ..settings
                        },
                    },
                    410,
                );
            }
            _ => {}
        }
        let active_node_id = Some("lte".into());
        engine.handle_event(
            SmartEvent::SyncNodes {
                nodes,
                active_node_id: active_node_id.clone(),
                profile_revision: 11,
            },
            420,
        );
        engine.handle_event(
            SmartEvent::VpnConnected {
                session_gen: 2,
                active_node_id,
                profile_revision: 11,
            },
            430,
        );
        engine.handle_event(
            SmartEvent::StartSelection {
                trigger: SelectionTrigger::Startup,
            },
            500,
        );
        let expected = if matches!(change, "profile" | "other-node") {
            match option_env!("UMIRAY_SMART_STARTUP_WINDOW") {
                Some("15") => Some(14_900),
                Some("off") => None,
                _ => Some(29_900),
            }
        } else {
            None
        };
        assert_eq!(
            engine.state_view(500).startup_remaining_ms,
            expected,
            "{change}"
        );
    }
}

#[test]
fn t029_network_and_settings_cancel_excluded_probes_without_fallback() {
    use umiray_core::smart::{LteNodeFilter, LteNodePolicy};

    let settings = SmartSettings {
        lte_filter: LteNodeFilter {
            policy: LteNodePolicy::CellularOnly,
            ..Default::default()
        },
        ..Default::default()
    };
    let lte = NodeDescriptor {
        is_lte: true,
        ..node("lte")
    };
    let mut engine = connected_engine(settings.clone(), vec![lte], NetworkKind::Cellular);
    let start = || SmartEvent::StartSelection {
        trigger: SelectionTrigger::BackgroundTick,
    };
    let probe = engine.handle_event(start(), 400);
    let mut wifi = net(NetworkKind::Wifi, 2);
    wifi.metered = true;
    let cancelled = engine.handle_event(SmartEvent::NetworkChanged { network: wifi }, 450);
    assert!(cancelled
        .iter()
        .any(|command| matches!(command, SmartCommand::CancelInflightProbes { .. })));
    assert!(probe_reply(&mut engine, reply(&probe[0], false), 600).is_empty());
    assert!(engine.handle_event(start(), 650).is_empty());
    let view = engine.state_view(650);
    assert!(view.no_eligible_nodes);
    assert_eq!(view.excluded_lte_count, 1);
    assert_eq!(view.bytes_spent_hour, 0);
    assert!(view.ranked_nodes.is_empty());

    engine.handle_event(
        SmartEvent::NetworkChanged {
            network: net(NetworkKind::Cellular, 3),
        },
        700,
    );
    assert!(!engine.state_view(700).no_eligible_nodes);
    assert!(!engine.handle_event(start(), 750).is_empty());
    let mut off_cellular = settings;
    off_cellular.lte_filter.policy = LteNodePolicy::AlwaysExclude;
    let cancelled = engine.handle_event(
        SmartEvent::UpdateSettings {
            settings: off_cellular,
        },
        800,
    );
    assert!(cancelled
        .iter()
        .any(|command| matches!(command, SmartCommand::CancelInflightProbes { .. })));
    assert!(engine.state_view(800).no_eligible_nodes);
    assert!(engine.handle_event(start(), 850).is_empty());
}

#[test]
fn t029_cellular_recovery_reserves_a_slot_for_the_other_route_class() {
    for active_is_lte in [false, true] {
        let nodes = std::iter::once(NodeDescriptor {
            is_lte: active_is_lte,
            ..node("active")
        })
        .chain((0..10).map(|id| NodeDescriptor {
            is_lte: active_is_lte,
            ..node(&format!("reserve-{id}"))
        }))
        .chain(std::iter::once(NodeDescriptor {
            is_lte: !active_is_lte,
            ..node("alternate")
        }))
        .collect();
        let mut engine = connected_engine(
            SmartSettings {
                check_depth: CheckDepthSetting::Off,
                ..Default::default()
            },
            nodes,
            NetworkKind::Cellular,
        );
        let check = engine.handle_event(
            SmartEvent::StartSelection {
                trigger: SelectionTrigger::BackgroundTick,
            },
            400,
        );
        let checked = probe_reply(&mut engine, reply(&check[0], false), 600);
        let [SmartCommand::ScheduleRetry {
            retry_id, delay_ms, ..
        }] = checked.as_slice()
        else {
            panic!("expected confirmation timer: {checked:?}");
        };
        let mut now = 600 + delay_ms;
        let mut commands = engine.handle_event(
            SmartEvent::RetryDue {
                retry_id: *retry_id,
            },
            now,
        );
        let mut tried = Vec::new();
        while let [command @ SmartCommand::RunProbe { node_id, .. }] = commands.as_slice() {
            tried.push(node_id.clone());
            assert!(tried.len() <= 4);
            now += 400;
            commands = probe_reply(&mut engine, reply(command, false), now);
        }
        assert_eq!(tried.len(), 4);
        assert_eq!(tried.first().map(String::as_str), Some("active"));
        assert!(tried.iter().any(|id| id == "alternate"));
    }
}

fn discovery_after_first_reserve(engine: &mut SmartEngine) -> (u64, VecDeque<SmartCommand>) {
    let mut commands = VecDeque::from(start_post_connection_survey(engine));
    let mut now = 500;
    assert_eq!(engine.state_view(now).startup_remaining_ms, Some(29_900));
    loop {
        let observation = reply(&commands.pop_front().unwrap(), true);
        now += 100;
        commands.extend(probe_reply(engine, observation, now));
        let state = engine.state_view(now);
        let reserves: Vec<_> = state
            .ranked_nodes
            .iter()
            .filter(|row| row.node_id != "n0" && row.finalist)
            .collect();
        if !reserves.is_empty() {
            assert_eq!(reserves.len(), 1);
            assert_eq!(reserves[0].ready_count, 2);
            assert_eq!(state.phase, "probing_transfer");
            assert!(!state.phase_label.is_empty());
            assert!(state.startup_remaining_ms.is_some());
            assert!(!commands.is_empty());
            return (now, commands);
        }
    }
}

#[test]
fn t029_background_discovery_publishes_first_reserve_and_yields_to_health() {
    let mut engine = post_connection_survey(8, 500);
    let (now, commands) = discovery_after_first_reserve(&mut engine);
    let state = engine.state_view(now);
    let discovery_run = state.run_id;
    let reserve = state
        .ranked_nodes
        .iter()
        .find(|row| row.node_id != "n0" && row.finalist)
        .unwrap()
        .node_id
        .clone();
    let health = engine.handle_event(
        SmartEvent::StartSelection {
            trigger: SelectionTrigger::BackgroundTick,
        },
        now + 1,
    );
    assert!(matches!(health.as_slice(), [
        SmartCommand::CancelInflightProbes { run_id, .. },
        SmartCommand::RunProbe { verify_active_route: true, node_id, target: ProbeTarget::Transfer64K, .. },
    ] if *run_id == discovery_run && node_id == "n0"));
    for command in commands {
        assert!(probe_reply(&mut engine, reply(&command, true), now + 2).is_empty());
    }
    assert!(engine
        .state_view(now + 2)
        .ranked_nodes
        .iter()
        .any(|row| row.node_id == reserve && row.finalist));
}

fn pending_discovery_transfer(
    engine: &mut SmartEngine,
    now: &mut u64,
    mut commands: VecDeque<SmartCommand>,
) -> ProbeObservation {
    while let Some(command) = commands.pop_front() {
        let observation = reply(&command, true);
        if observation.target == ProbeTarget::Transfer64K {
            return observation;
        }
        assert_eq!(observation.target, ProbeTarget::Ping);
        *now += 100;
        commands.extend(probe_reply(engine, observation, *now));
    }
    panic!("expected a pending discovery transfer");
}

#[test]
fn t029_discovery_deadline_during_confirmation_accounts_late_bytes_without_admission() {
    let mut engine = post_connection_survey(8, 500);
    let (mut now, commands) = discovery_after_first_reserve(&mut engine);
    let pending = pending_discovery_transfer(&mut engine, &mut now, commands);
    let confirmation = probe_reply(&mut engine, pending, now + 100);
    let late = reply(&confirmation[0], true);
    assert_eq!(engine.state_view(now + 100).phase, "confirming_candidate");

    let expiry = engine.handle_event(SmartEvent::Tick, 30_400);
    assert!(
        matches!(expiry.as_slice(), [SmartCommand::CancelInflightProbes { run_id, .. }]
        if *run_id == late.run_id)
    );
    let after_expiry = engine.state_view(30_400);
    assert_eq!(after_expiry.phase, "idle");
    assert!(probe_reply(&mut engine, late.clone(), 30_500).is_empty());
    assert!(probe_reply(&mut engine, late, 30_501).is_empty());
    let after_late = engine.state_view(30_501);
    assert_eq!(after_late.ranked_nodes, after_expiry.ranked_nodes);
    assert_eq!(
        after_late.bytes_spent_hour,
        after_expiry.bytes_spent_hour + 65_536
    );
}

#[test]
fn t029_lte_policy_change_after_discovery_ready_cancels_and_removes_excluded_reserve() {
    use umiray_core::smart::{LteNodeFilter, LteNodePolicy};

    let nodes = (0..8)
        .map(|id| NodeDescriptor {
            is_lte: id != 0,
            ..node(&format!("n{id}"))
        })
        .collect();
    let mut engine = prepared_startup_survey(nodes, 500, NetworkKind::Cellular, false);
    let (now, commands) = discovery_after_first_reserve(&mut engine);
    let run = engine.state_view(now).run_id;
    let changed = engine.handle_event(
        SmartEvent::UpdateSettings {
            settings: SmartSettings {
                check_depth: CheckDepthSetting::Off,
                check_telegram: false,
                check_youtube: false,
                lte_filter: LteNodeFilter {
                    policy: LteNodePolicy::AlwaysExclude,
                    ..Default::default()
                },
                ..Default::default()
            },
        },
        now + 1,
    );
    assert!(
        matches!(changed.as_slice(), [SmartCommand::CancelInflightProbes { run_id, .. }]
        if *run_id == run)
    );
    for command in commands {
        assert!(probe_reply(&mut engine, reply(&command, true), now + 2).is_empty());
    }
    let state = engine.state_view(now + 2);
    assert_eq!(state.phase, "idle");
    assert_eq!(state.excluded_lte_count, 7);
    assert!(state.ranked_nodes.iter().all(|row| row.node_id == "n0"));
}

#[test]
fn t029_discovery_stops_at_emergency_reserve() {
    let mut engine = post_connection_survey(8, 500);
    let (mut now, commands) = discovery_after_first_reserve(&mut engine);
    let pending = pending_discovery_transfer(&mut engine, &mut now, commands);
    let state = engine.state_view(now);
    let reserve = 256 * 1024;
    engine.handle_event(
        SmartEvent::AccountTransfer {
            bytes: state.bytes_budget_hour
                - reserve
                - state.bytes_spent_hour
                - pending.bytes_read as u64,
        },
        now + 1,
    );
    let next = probe_reply(&mut engine, pending, now + 2);
    assert!(next.is_empty(), "{next:?}");
    let state = engine.state_view(now + 2);
    assert_eq!(state.phase, "idle");
    assert!(state.budget_limited);
    assert_eq!(state.bytes_budget_hour - state.bytes_spent_hour, reserve);
    assert_eq!(
        state
            .ranked_nodes
            .iter()
            .filter(|row| row.node_id != "n0" && row.finalist)
            .count(),
        1,
    );
}

#[test]
fn t029_manual_winner_speed_preempts_discovery_after_first_reserve() {
    let mut engine = prepared_startup_survey(
        (0..8).map(|id| node(&format!("n{id}"))).collect(),
        500,
        NetworkKind::Wifi,
        false,
    );
    let (now, pending) = discovery_after_first_reserve(&mut engine);
    let discovery = engine.state_view(now).run_id;
    let measurement = engine.handle_event(
        SmartEvent::StartSelection {
            trigger: SelectionTrigger::ManualWinnerSpeed,
        },
        now + 1,
    );
    assert!(matches!(measurement.as_slice(), [
        SmartCommand::CancelInflightProbes { run_id, .. },
        SmartCommand::RunProbe { target: ProbeTarget::WinnerSpeed, node_id, .. },
    ] if *run_id == discovery && node_id == "n0"));
    for command in pending {
        assert!(probe_reply(&mut engine, reply(&command, true), now + 2).is_empty());
    }
    assert_eq!(engine.state_view(now + 2).phase, "measuring_winner");
}

#[test]
fn t029_winner_speed_after_discovery_ready_obeys_settings_network_and_deadline() {
    for (kind, automatic, expire) in [
        (NetworkKind::Wifi, true, false),
        (NetworkKind::Wifi, true, true),
        (NetworkKind::Wifi, false, false),
        (NetworkKind::Cellular, true, false),
    ] {
        let mut engine = prepared_startup_survey(
            (0..8).map(|id| node(&format!("n{id}"))).collect(),
            500,
            kind,
            automatic,
        );
        let (mut now, mut pending) = discovery_after_first_reserve(&mut engine);
        let mut winner = None;
        if expire {
            now = 30_400;
            pending = engine.handle_event(SmartEvent::Tick, now).into();
            assert!(matches!(
                pending.front(),
                Some(SmartCommand::CancelInflightProbes { .. })
            ));
        }
        while let Some(command) = pending.pop_front() {
            if matches!(command, SmartCommand::CancelInflightProbes { .. }) {
                continue;
            }
            let observation = reply(&command, true);
            now += 100;
            if observation.target == ProbeTarget::WinnerSpeed {
                assert!(winner.is_none());
                assert_eq!(observation.node_id, "n0");
                assert_eq!(engine.state_view(now).phase, "measuring_winner");
                winner = Some(observation.run_id);
            }
            pending.extend(probe_reply(&mut engine, observation, now));
        }
        assert_eq!(winner.is_some(), automatic && kind == NetworkKind::Wifi);
        assert_eq!(engine.state_view(now).phase, "idle");
    }
}

#[test]
fn t029_reputation_prioritizes_direct_get_but_requires_current_session_confirmation() {
    let mut engine = connected_engine(
        SmartSettings {
            check_depth: CheckDepthSetting::Off,
            check_telegram: false,
            check_youtube: false,
            ..Default::default()
        },
        vec![node("a"), node("b"), node("c")],
        NetworkKind::Cellular,
    );
    let mut now = 500;
    let mut commands = VecDeque::from(start_post_connection_survey(&mut engine));
    while let Some(command) = commands.pop_front() {
        let passed = !matches!(&command, SmartCommand::RunProbe {
            node_id, target: ProbeTarget::Transfer64K, ..
        } if node_id == "b");
        let observation = reply(&command, passed);
        now += 100;
        commands.extend(probe_reply(&mut engine, observation, now));
    }
    engine.handle_event(SmartEvent::VpnDisconnected, now + 1);
    engine.handle_event(
        SmartEvent::VpnConnected {
            session_gen: 2,
            active_node_id: Some("a".into()),
            profile_revision: 10,
        },
        now + 2,
    );
    let leader = engine.handle_event(
        SmartEvent::StartSelection {
            trigger: SelectionTrigger::Startup,
        },
        now + 3,
    );
    assert!(matches!(leader.as_slice(), [SmartCommand::RunProbe {
        target: ProbeTarget::Transfer64K, node_id, ..
    }] if node_id == "a"));
    let mut sample = reply(&leader[0], true);
    sample.first_byte_ms = Some(123);
    let reserve = probe_reply(&mut engine, sample, now + 4);
    let state = engine.state_view(now + 4);
    assert_eq!(
        state
            .ranked_nodes
            .iter()
            .find(|row| row.node_id == "a")
            .unwrap()
            .ping_ms,
        Some(123)
    );
    assert!(matches!(reserve.as_slice(), [SmartCommand::RunProbe {
        target: ProbeTarget::Transfer64K, node_id, ..
    }] if node_id == "c"));
    assert!(state
        .ranked_nodes
        .iter()
        .filter(|row| row.node_id != "a")
        .all(|row| row.ready_count == 0));
    let mut first_get = reply(&reserve[0], true);
    first_get.first_byte_ms = Some(120);
    let once = probe_reply(&mut engine, first_get, now + 5);
    assert!(matches!(once.as_slice(), [SmartCommand::RunProbe {
        target: ProbeTarget::Transfer64K, node_id, ..
    }] if node_id == "c"));
    let mut confirmation = reply(&once[0], true);
    confirmation.first_byte_ms = Some(850);
    confirmation.elapsed_ms = 1_000;
    probe_reply(&mut engine, confirmation, now + 6);
    let state = engine.state_view(now + 6);
    let reserve = state
        .ranked_nodes
        .iter()
        .find(|row| row.node_id == "c")
        .unwrap();
    assert_eq!(reserve.ready_count, 2);
    assert_eq!(reserve.ping_ms, Some(120));
}

#[test]
fn t029_startup_after_initial_verify_recovery_does_not_measure_winner() {
    let mut engine = connected_engine(
        SmartSettings {
            check_depth: CheckDepthSetting::Off,
            check_telegram: false,
            check_youtube: false,
            auto_winner_speed_test: true,
            ..Default::default()
        },
        vec![node("a"), node("b")],
        NetworkKind::Wifi,
    );
    let verify = enter_verify(&mut engine);
    let observation = reply(&verify, true);
    let run_id = observation.run_id;
    let node_id = observation.node_id.clone();
    assert!(matches!(
        engine
            .handle_event(
                SmartEvent::PostSwitchVerifyResult {
                    run_id,
                    node_id: node_id.clone(),
                    observation,
                },
                1_900,
            )
            .as_slice(),
        [SmartCommand::PersistSelectedNode { .. }]
    ));
    let mut now = 2_000;
    let refill = engine.handle_event(
        SmartEvent::PersistResult {
            run_id,
            node_id: node_id.clone(),
            new_revision: Some(11),
            success: true,
            revision_conflict: false,
            error: None,
        },
        now,
    );
    assert!(matches!(
        engine.state_view(now).last_decision,
        SmartDecisionSummary::Switched { ref to, .. } if to == &node_id
    ));
    let mut measured = refill
        .iter()
        .filter(|cmd| {
            matches!(
                cmd,
                SmartCommand::RunProbe {
                    target: ProbeTarget::WinnerSpeed,
                    ..
                }
            )
        })
        .count();

    // VpnService публикует уже восстановленный выход и запускает обычный startup.
    engine.handle_event(
        SmartEvent::VpnConnected {
            session_gen: 1,
            active_node_id: Some(node_id.clone()),
            profile_revision: 11,
        },
        now,
    );
    let mut queue: VecDeque<_> = engine
        .handle_event(
            SmartEvent::StartSelection {
                trigger: SelectionTrigger::Startup,
            },
            now + 1,
        )
        .into();
    assert!(!queue.is_empty());
    while let Some(cmd) = queue.pop_front() {
        if matches!(cmd, SmartCommand::RunProbe { .. }) {
            let sample = reply(&cmd, true);
            measured += usize::from(sample.target == ProbeTarget::WinnerSpeed);
            now += 500;
            queue.extend(probe_reply(&mut engine, sample, now));
        }
    }
    let state = engine.state_view(now);
    assert_eq!(state.phase, "idle");
    assert_eq!(state.active_node_id.as_ref(), Some(&node_id));
    assert_eq!(measured, 0);
    assert_eq!(state.winner_bytes_spent_hour, 0);
}

#[test]
fn t029_recovery_verifies_and_persists_first_route_before_refill() {
    let mut engine = connected_engine(
        SmartSettings {
            check_depth: CheckDepthSetting::Off,
            check_telegram: false,
            check_youtube: false,
            auto_winner_speed_test: true,
            ..Default::default()
        },
        vec![node("a"), node("b"), node("c"), node("d")],
        NetworkKind::Wifi,
    );
    let check = engine.handle_event(
        SmartEvent::StartSelection {
            trigger: SelectionTrigger::BackgroundTick,
        },
        400,
    );
    let retry = probe_reply(&mut engine, reply(&check[0], false), 600);
    let [SmartCommand::ScheduleRetry {
        retry_id,
        delay_ms: 3_000,
        ..
    }] = retry.as_slice()
    else {
        panic!("missing short retry: {retry:?}");
    };
    let check = engine.handle_event(
        SmartEvent::RetryDue {
            retry_id: *retry_id,
        },
        3_600,
    );
    let candidate = probe_reply(&mut engine, reply(&check[0], false), 3_800);
    let confirmation = probe_reply(&mut engine, reply(&candidate[0], true), 4_000);
    let apply = probe_reply(&mut engine, reply(&confirmation[0], true), 4_200);
    let [SmartCommand::ApplyOutbound {
        run_id, node_id, ..
    }] = apply.as_slice()
    else {
        panic!("missing recovery switch: {apply:?}");
    };
    let (run_id, node_id) = (*run_id, node_id.clone());
    let verify = engine.handle_event(
        SmartEvent::SwitchApplied {
            run_id,
            node_id: node_id.clone(),
            success: true,
            error: None,
        },
        4_300,
    );
    let persist = engine.handle_event(
        SmartEvent::PostSwitchVerifyResult {
            run_id,
            node_id: node_id.clone(),
            observation: reply(&verify[0], true),
        },
        4_500,
    );
    assert!(matches!(
        persist.as_slice(),
        [SmartCommand::PersistSelectedNode { .. }]
    ));
    let refill = engine.handle_event(
        SmartEvent::PersistResult {
            run_id,
            node_id: node_id.clone(),
            new_revision: Some(11),
            success: true,
            revision_conflict: false,
            error: None,
        },
        4_600,
    );
    let state = engine.state_view(4_600);
    assert_eq!(state.phase, "probing_transfer");
    assert_eq!(state.active_node_id.as_ref(), Some(&node_id));
    assert_eq!(state.startup_remaining_ms, Some(30_000));
    assert!(matches!(refill.as_slice(), [SmartCommand::LogEvent { .. },
        SmartCommand::RunProbe { target: ProbeTarget::Transfer64K, node_id: id, .. }] if id != &node_id));
    let cancelled = engine.handle_event(SmartEvent::Tick, 34_600);
    assert!(matches!(
        cancelled.as_slice(),
        [SmartCommand::CancelInflightProbes { .. }]
    ));
    assert!(matches!(
        engine.state_view(34_600).last_decision,
        SmartDecisionSummary::Switched { .. }
    ));
}

fn stalled_flow_event() -> SmartEvent {
    SmartEvent::FlowTelemetry(FlowTelemetrySample {
        active_user_flows: 1,
        failed_dials: 0,
        flows_without_progress: 1,
        ms_since_last_progress: None,
        payload_progress_seq: 0,
    })
}

fn stalled_probe_reply(command: &SmartCommand) -> ProbeObservation {
    let mut observation = reply(command, true);
    observation.bytes_read = 0;
    observation.elapsed_ms = STALL_IDLE_MS;
    observation.max_idle_ms = STALL_IDLE_MS;
    assert_eq!(classify_observation(&observation), ProbeOutcome::Stalled);
    observation
}

#[test]
fn t029_passive_shadow_detection_has_no_commands_and_correlates_active_health() {
    for passed in [true, false] {
        let mut engine =
            connected_engine(SmartSettings::default(), vec![node("a")], NetworkKind::Wifi);
        let event_json = serde_json::json!({
            "type": "flow_telemetry",
            "active_user_flows": 1,
            "failed_dials": 0,
            "flows_without_progress": 1,
            "ms_since_last_progress": null,
            "payload_progress_seq": 0
        });
        let event: SmartEvent = serde_json::from_value(event_json.clone()).unwrap();
        assert_eq!(event, stalled_flow_event());
        assert_eq!(serde_json::to_value(&event).unwrap(), event_json);
        let mut legacy_event = event_json;
        legacy_event
            .as_object_mut()
            .unwrap()
            .remove("payload_progress_seq");
        assert_eq!(
            serde_json::from_value::<SmartEvent>(legacy_event).unwrap(),
            event
        );
        assert!(engine.handle_event(event.clone(), 1_000).is_empty());
        assert_eq!(
            engine.state_view(1_000).passive_observer.phase,
            PassiveObserverPhase::Suspect
        );
        assert!(engine.handle_event(event, 5_000).is_empty());
        let view = engine.state_view(5_000);
        assert_eq!(
            view.passive_observer.phase,
            PassiveObserverPhase::Confirming
        );
        assert!(view.passive_observer.shadow_mode);
        assert_eq!(view.passive_observer.shadow_detections, 1);
        assert_eq!(view.active_node_id.as_deref(), Some("a"));

        let mut old_json = serde_json::to_value(&view).unwrap();
        assert_eq!(
            serde_json::from_value::<SmartStateView>(old_json.clone()).unwrap(),
            view
        );
        old_json.as_object_mut().unwrap().remove("passive_observer");
        let legacy: SmartStateView = serde_json::from_value(old_json).unwrap();
        assert_eq!(legacy.passive_observer, PassiveObserverView::default());

        let commands = engine.handle_event(
            SmartEvent::StartSelection {
                trigger: SelectionTrigger::BackgroundTick,
            },
            5_100,
        );
        assert!(matches!(
            commands.as_slice(),
            [SmartCommand::RunProbe {
                verify_active_route: true,
                ..
            }]
        ));
        let result = if passed {
            reply(&commands[0], true)
        } else {
            stalled_probe_reply(&commands[0])
        };
        let mut stale = result.clone();
        stale.network_gen += 1;
        assert!(probe_reply(&mut engine, stale, 5_200).is_empty());
        assert_eq!(
            engine.state_view(5_200).passive_observer,
            view.passive_observer
        );

        probe_reply(&mut engine, result, 5_100 + u64::from(STALL_IDLE_MS));
        let resolved = engine.state_view(10_100).passive_observer;
        assert_eq!(resolved.phase, PassiveObserverPhase::Cooldown);
        assert_eq!(resolved.shadow_detections, 1);
        assert_eq!(resolved.shadow_false_alarms, u32::from(passed));
        assert_eq!(resolved.shadow_confirmed_stalls, u32::from(!passed));
        assert_eq!(
            engine.state_view(65_000).passive_observer.phase,
            PassiveObserverPhase::Healthy
        );
    }
}

#[test]
fn t029_passive_shadow_suppresses_suspicion_during_background_probes() {
    let mut engine = connected_engine(SmartSettings::default(), vec![node("a")], NetworkKind::Wifi);
    let commands = engine.handle_event(
        SmartEvent::StartSelection {
            trigger: SelectionTrigger::BackgroundTick,
        },
        500,
    );
    assert!(matches!(
        commands.as_slice(),
        [SmartCommand::RunProbe { .. }]
    ));
    for now_ms in [1_000, 5_000] {
        assert!(engine.handle_event(stalled_flow_event(), now_ms).is_empty());
        assert_eq!(
            engine.state_view(now_ms).passive_observer,
            PassiveObserverView::default()
        );
    }
    probe_reply(&mut engine, reply(&commands[0], true), 5_100);
    assert!(engine.handle_event(stalled_flow_event(), 5_200).is_empty());
    assert_eq!(
        engine.state_view(5_200).passive_observer.phase,
        PassiveObserverPhase::Suspect
    );
}

#[test]
fn t029_passive_shadow_waits_for_bulk_verification() {
    let mut engine = connected_engine(
        SmartSettings {
            check_depth: CheckDepthSetting::Always,
            ..SmartSettings::default()
        },
        vec![node("a")],
        NetworkKind::Wifi,
    );
    engine.handle_event(stalled_flow_event(), 1_000);
    engine.handle_event(stalled_flow_event(), 5_000);
    let transfer = engine.handle_event(
        SmartEvent::StartSelection {
            trigger: SelectionTrigger::StallSuspected,
        },
        5_100,
    );
    assert!(matches!(
        transfer.as_slice(),
        [SmartCommand::RunProbe {
            target: ProbeTarget::Transfer64K,
            verify_active_route: true,
            ..
        }]
    ));
    let bulk = probe_reply(&mut engine, reply(&transfer[0], true), 5_600);
    assert!(matches!(
        bulk.as_slice(),
        [SmartCommand::RunProbe {
            target: ProbeTarget::Transfer256K,
            verify_active_route: true,
            ..
        }]
    ));
    let pending = engine.state_view(5_600).passive_observer;
    assert_eq!(pending.phase, PassiveObserverPhase::Confirming);
    assert_eq!(pending.shadow_false_alarms, 0);
    probe_reply(&mut engine, stalled_probe_reply(&bulk[0]), 10_600);
    let resolved = engine.state_view(10_600).passive_observer;
    assert_eq!(resolved.phase, PassiveObserverPhase::Cooldown);
    assert_eq!(resolved.shadow_detections, 1);
    assert_eq!(resolved.shadow_confirmed_stalls, 1);
    assert_eq!(resolved.shadow_false_alarms, 0);
}

#[test]
fn t029_passive_shadow_does_not_classify_zero_elapsed_probe() {
    let mut engine = connected_engine(SmartSettings::default(), vec![node("a")], NetworkKind::Wifi);
    engine.handle_event(stalled_flow_event(), 1_000);
    engine.handle_event(stalled_flow_event(), 5_000);
    let commands = engine.handle_event(
        SmartEvent::StartSelection {
            trigger: SelectionTrigger::BackgroundTick,
        },
        5_100,
    );
    let mut invalid = reply(&commands[0], true);
    invalid.elapsed_ms = 0;
    assert_eq!(classify_observation(&invalid), ProbeOutcome::Invalid);
    let pending = engine.state_view(5_100).passive_observer;
    assert_eq!(pending.phase, PassiveObserverPhase::Confirming);
    probe_reply(&mut engine, invalid, 5_200);
    assert_eq!(engine.state_view(5_200).passive_observer, pending);
    assert_eq!(
        engine.state_view(35_001).passive_observer.phase,
        PassiveObserverPhase::Cooldown
    );
}

#[test]
fn t029_passive_observer_resets_on_route_or_mode_change() {
    for (boundary, suppressed) in [
        (SmartEvent::VpnDisconnected, true),
        (SmartEvent::ManualModeChanged { manual_mode: true }, true),
        (
            SmartEvent::NetworkChanged {
                network: net(NetworkKind::Cellular, 2),
            },
            false,
        ),
        (
            SmartEvent::ManualNodeSelected {
                node_id: "b".into(),
                profile_revision: 11,
            },
            false,
        ),
    ] {
        let mut engine = connected_engine(
            SmartSettings::default(),
            vec![node("a"), node("b")],
            NetworkKind::Wifi,
        );
        assert!(engine.handle_event(stalled_flow_event(), 1_000).is_empty());
        assert!(engine.handle_event(stalled_flow_event(), 5_000).is_empty());
        assert_eq!(
            engine.state_view(5_000).passive_observer.phase,
            PassiveObserverPhase::Confirming
        );

        engine.handle_event(boundary, 5_100);
        let reset = engine.state_view(5_100).passive_observer;
        assert_eq!(reset.phase, PassiveObserverPhase::Healthy);
        assert_eq!(reset.shadow_detections, 1);

        assert!(engine.handle_event(stalled_flow_event(), 5_200).is_empty());
        assert_eq!(
            engine.state_view(5_200).passive_observer.phase,
            if suppressed {
                PassiveObserverPhase::Healthy
            } else {
                PassiveObserverPhase::Suspect
            },
        );
        if suppressed {
            assert!(engine.handle_event(stalled_flow_event(), 9_200).is_empty());
            assert_eq!(engine.state_view(9_200).passive_observer, reset);
        }
    }
}
