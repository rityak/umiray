//! Автоматизированные проверки канонических сценариев из `docs/testing/cases.md` (T-002, S-003, S-008).

use umiray_core::compiler::{compile_profile, CompileError, CompileOptions};
use umiray_core::diagnostics::{DiagnosticEvent, EventJournal, JournalQuery, LogLevel};
use umiray_core::domain::{
    EngineKind, Group, GroupStrategy, Node, NodeOverride, ProfileDocument, Rule, RuleAction,
    RuleMatcher, Source, SourceKind,
};
use umiray_core::parser::{parse_untrusted_payload, reconcile_source_nodes};

#[test]
fn cases_md_mixed_subscription_duplicate_names_broken_entry_and_xhttp_rejection() {
    let raw = "\
vless://00000000-0000-4000-8000-000000000001@edge-a.invalid:443?security=tls&type=ws&path=%2Fservice#Alpha\n\
vless://00000000-0000-4000-8000-000000000002@edge-b.invalid:443?security=tls&type=xhttp&path=%2Fservice#Alpha\n\
vless://00000000-0000-4000-8000-000000000003@edge-c.invalid:443?security=tls&type=grpc&serviceName=test#Gamma\n\
vless://broken\n";

    // 1. Разобрать три различных описания, не спутать одинаковые имена Alpha; сломанной записи вернуть предупреждение
    let parsed = parse_untrusted_payload(raw).expect("parse mixed subscription");
    assert_eq!(parsed.nodes.len(), 3);
    assert_eq!(parsed.warnings.len(), 1);
    assert_eq!(parsed.warnings[0].index, 4);
    assert_ne!(parsed.nodes[0].fingerprint, parsed.nodes[1].fingerprint);

    // 2. Отметить первый узел избранным с локальным именем; переставить строки и переименовать второй узел
    let initial_nodes: Vec<Node> = parsed
        .nodes
        .iter()
        .enumerate()
        .map(|(i, p)| Node {
            id: format!("n-{}", i + 1),
            source_id: "src-mixed".to_string(),
            external_key: Some(p.fingerprint.clone()),
            display_name: p.display_name.clone(),
            favorite: i == 0,
            protocol: p.protocol.clone(),
            override_cfg: if i == 0 {
                Some(NodeOverride {
                    display_name: Some("My Favorite Alpha".to_string()),
                    ..NodeOverride::default()
                })
            } else {
                None
            },
            dialer_node_id: None,
        })
        .collect();

    let reordered_raw = "\
vless://00000000-0000-4000-8000-000000000002@edge-b.invalid:443?security=tls&type=xhttp&path=%2Fservice#AlphaRenamed\n\
vless://00000000-0000-4000-8000-000000000001@edge-a.invalid:443?security=tls&type=ws&path=%2Fservice#Alpha\n\
vless://00000000-0000-4000-8000-000000000003@edge-c.invalid:443?security=tls&type=grpc&serviceName=test#Gamma\n";
    let reparsed = parse_untrusted_payload(reordered_raw).expect("reparse");
    let plan = reconcile_source_nodes("src-mixed", &initial_nodes, &reparsed.nodes, Some("n-1"));
    assert!(plan.is_unambiguous());

    let n1 = plan
        .resulting_nodes
        .iter()
        .find(|n| n.id == "n-1")
        .expect("n-1 preserved");
    assert!(n1.favorite);
    assert_eq!(n1.effective_display_name(), "My Favorite Alpha");
    assert_eq!(n1.protocol.transport.as_deref(), Some("ws"));

    // 3. Оставить только XHTTP в группе Secret Proxy и попробовать стоковый sing-box -> понятный отказ
    let mut doc = ProfileDocument::default();
    doc.sources.push(Source {
        id: "src-mixed".to_string(),
        name: "Mixed".to_string(),
        kind: SourceKind::SubscriptionUrl,
        url: None,
        etag: None,
        updated_at: None,
        enabled: true,
    });
    doc.nodes = plan.resulting_nodes;
    doc.groups.push(Group {
        id: "secret-proxy".to_string(),
        name: "Secret Proxy".to_string(),
        strategy: GroupStrategy::Select,
        node_ids: vec!["n-2".to_string()], // только XHTTP
        source_ids: Vec::new(),
        nested_group_ids: Vec::new(),
    });
    doc.route_profiles[0].rules = vec![
        Rule {
            id: "r-model".to_string(),
            matcher: RuleMatcher::Domain {
                value: "model.invalid".to_string(),
            },
            action: RuleAction::Group {
                group_id: "secret-proxy".to_string(),
            },
            only_engines: None,
        },
        Rule {
            id: "r-cidr".to_string(),
            matcher: RuleMatcher::Cidr {
                value: "192.0.2.0/24".to_string(),
                no_resolve: true,
            },
            action: RuleAction::Direct,
            only_engines: None,
        },
    ];

    let err = compile_profile(
        &doc,
        &CompileOptions {
            engine_override: Some(EngineKind::SingBox),
            ..CompileOptions::default()
        },
    )
    .expect_err("sing-box must reject Secret Proxy with only XHTTP");
    assert!(matches!(
        err,
        CompileError::EmptyGroupAfterFiltering {
            engine: EngineKind::SingBox,
            ..
        }
    ));
}

#[test]
fn cases_md_diagnostics_domain_and_level_filter() {
    let mut journal = EventJournal::default();
    let sample = [
        (LogLevel::Warn, Some("model.invalid"), Some("edge-a"), "timeout"),
        (LogLevel::Info, Some("model.invalid"), Some("edge-a"), "retry"),
        (LogLevel::Error, Some("other.invalid"), Some("edge-b"), "timeout"),
        (LogLevel::Error, None, None, "source unknown"),
    ];
    for (i, (level, domain, node_id, msg)) in sample.into_iter().enumerate() {
        journal.push_scrubbed(
            DiagnosticEvent {
                id: 0,
                timestamp: 100 + i as u64,
                level,
                source: "core".to_string(),
                message: msg.to_string(),
                code: None,
                engine: Some(EngineKind::SingBox),
                node_id: node_id.map(ToString::to_string),
                group_id: None,
                domain: domain.map(ToString::to_string),
                route_action: None,
                session_id: None,
            },
            &[],
        );
    }

    let page = journal.query(&JournalQuery {
        domain: Some("model.invalid".to_string()),
        levels: vec![LogLevel::Warn, LogLevel::Error],
        ..JournalQuery::default()
    });
    assert_eq!(page.events.len(), 1);
    assert_eq!(page.events[0].message, "timeout");
    assert_eq!(page.events[0].node_id.as_deref(), Some("edge-a"));

    // Общий запрос по уровню Error видит 1 неатрибутированную ошибку
    let err_page = journal.query(&JournalQuery {
        levels: vec![LogLevel::Error],
        ..JournalQuery::default()
    });
    assert_eq!(err_page.events.len(), 2);
    assert_eq!(err_page.unattributed_count, 1);
}
