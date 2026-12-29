use serde_json::{json, Value};
use std::{fs, path::PathBuf, time::UNIX_EPOCH};
use umiray_core::{crypto::StorageCipher, domain::validate_profile, storage::ProfileStore};
use umiray_mobile_ffi::{
    runtime::MobileRuntime,
    xray_routing::{DefaultRoute, SessionRoutes},
};

const LIVE: &str = "umiray.SESSION.live";
const MANAGED_NODES: &str = "\
vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=none#First
vless://11111111-2222-3333-4444-555555555556@192.0.2.2:443?security=none#Second";

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "umiray-site-exclusions-{}-{}",
            std::process::id(),
            UNIX_EPOCH.elapsed().unwrap().as_nanos(),
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn with_rulesets() -> Self {
        let dir = Self::new();
        for (id, rules) in [
            (
                "geosite:category-ads-all",
                json!({"domain": ["domain:ads.example"]}),
            ),
            ("qd:ai", json!({"domain": ["domain:proxy.example"]})),
            ("geosite:ru", json!({"domain": ["domain:ru"]})),
            ("geoip:ru", json!({"ip": ["203.0.113.0/24"]})),
        ] {
            fs::write(dir.0.join(format!("{id}.json")), rules.to_string()).unwrap();
        }
        dir
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn request(rt: &mut MobileRuntime, op: &str, args: Value) -> Value {
    serde_json::from_str(&rt.dispatch_json(op, &args.to_string())).unwrap()
}

fn call(rt: &mut MobileRuntime, op: &str, args: Value) -> Value {
    let response = request(rt, op, args);
    assert_eq!(response["ok"], true, "{op}: {}", response["error"]);
    response["data"].clone()
}

fn exclusion(pattern: &str, match_type: &str, action: &str) -> Value {
    json!({ "pattern": pattern, "match_type": match_type, "action": action })
}

fn routing(site_rules: Value) -> Value {
    json!({
        "adblock": false, "lan_direct": false, "ru_direct": false,
        "site_rules": site_rules,
    })
}

fn set_routing(rt: &mut MobileRuntime, routing: Value) -> Value {
    let revision = rt.snapshot().revision.0;
    request(
        rt,
        "set_mobile_routing",
        json!({ "expected_revision": revision, "routing": routing }),
    )
}

fn save_routing(rt: &mut MobileRuntime, routing: Value) -> Value {
    let response = set_routing(rt, routing);
    assert_eq!(response["ok"], true, "{}", response["error"]);
    response["data"]["routing"].clone()
}

fn import(rt: &mut MobileRuntime, payload: &str) {
    let revision = rt.snapshot().revision.0;
    call(
        rt,
        "import_subscription",
        json!({
            "expected_revision": revision, "source_id": "test", "source_name": "Test",
            "raw_payload": payload,
        }),
    );
}

fn provider_profile(strategy: &str) -> Value {
    json!({
        "remarks": "Test profile",
        "outbounds": [
            { "tag": "edge", "protocol": "vless", "settings": {
                "address": "192.0.2.1", "port": 443, "id": "11111111-2222-3333-4444-555555555555"
            }},
            { "tag": "provider-direct", "protocol": "freedom" }
        ],
        "routing": { "domainStrategy": strategy, "rules": [
            { "domain": ["full:proxy.example"], "outboundTag": "provider-direct" }
        ]}
    })
}

#[test]
fn site_rules_round_trip_through_sqlite_and_keep_lan_disabled() {
    let dir = TestDir::new();
    let mut rt = MobileRuntime::open(&dir.0, &dir.0).unwrap();
    assert_eq!(
        call(&mut rt, "get_mobile_routing", json!({}))["site_rules"],
        json!([])
    );
    let legacy = json!({"adblock": false, "lan_direct": false, "ru_direct": false});
    assert_eq!(save_routing(&mut rt, legacy)["site_rules"], json!([]));

    let rules = [
        (
            "  *.EXAMPLE.COM.  ",
            "domain_suffix",
            "proxy",
            "example.com",
        ),
        (".Example.NET.", "domain_suffix", "direct", "example.net"),
        (
            "*.ПРИМЕР.РФ.",
            "domain_suffix",
            "block",
            "xn--e1afmkfd.xn--p1ai",
        ),
        ("Example.COM.", "domain_exact", "block", "example.com"),
        ("198.51.100.27", "cidr", "direct", "198.51.100.27/32"),
        (
            "2001:0DB8:0:0:0:0:0:AB",
            "cidr",
            "proxy",
            "2001:db8::ab/128",
        ),
        ("203.0.113.129/24", "cidr", "block", "203.0.113.0/24"),
        ("2001:DB8:1234::42/32", "cidr", "direct", "2001:db8::/32"),
        ("10.0.0.0/8", "cidr", "direct", "10.0.0.0/8"),
        ("192.168.0.0/16", "cidr", "direct", "192.168.0.0/16"),
    ];
    let input = rules.map(|(pattern, kind, action, _)| exclusion(pattern, kind, action));
    let expected = json!(rules.map(|(_, kind, action, pattern)| exclusion(pattern, kind, action)));
    let saved = save_routing(&mut rt, routing(json!(input)));
    assert_eq!(saved["site_rules"], expected);
    assert_eq!(saved["lan_direct"], false);
    assert_eq!(rt.snapshot().nodes_count, 0);
    let revision = rt.snapshot().revision;
    drop(rt);

    let mut rt = MobileRuntime::open(&dir.0, &dir.0).unwrap();
    assert_eq!(rt.snapshot().revision, revision);
    assert_eq!(call(&mut rt, "get_mobile_routing", json!({})), saved);
    let store =
        ProfileStore::open_file(&dir.0.join("umiray.db"), StorageCipher::Plaintext).unwrap();
    let doc = store.load_profile().unwrap();
    let stored = &doc.active_route_profile().unwrap().rules;
    assert_eq!(
        stored
            .iter()
            .map(|rule| rule.id.as_str())
            .collect::<Vec<_>>(),
        [
            "mob-site-proxy-0",
            "mob-site-direct-1",
            "mob-site-block-2",
            "mob-site-block-3",
            "mob-site-direct-4",
            "mob-site-proxy-5",
            "mob-site-block-6",
            "mob-site-direct-7",
            "mob-site-direct-8",
            "mob-site-direct-9",
        ]
    );
    assert_eq!(
        saved["site_rules"],
        save_routing(&mut rt, saved.clone())["site_rules"]
    );
    assert_eq!(
        save_routing(&mut rt, routing(json!([])))["site_rules"],
        json!([])
    );
}

fn priority_routing(default_direct: bool) -> Value {
    json!({
        "adblock": true, "lan_direct": true, "ru_direct": true, "default_direct": default_direct,
        "categories": { "ai": "direct" },
        "site_rules": [
            exclusion("ads.example", "domain_exact", "direct"),
            exclusion("proxy.example", "domain_suffix", "proxy"),
            exclusion("192.168.0.0/16", "cidr", "block"),
        ],
    })
}

#[test]
fn deleting_the_last_node_preserves_site_rules_and_a_valid_profile() {
    let dir = TestDir::new();
    let mut rt = MobileRuntime::open(&dir.0, &dir.0).unwrap();
    import(&mut rt, MANAGED_NODES.lines().next().unwrap());
    assert_eq!(rt.snapshot().nodes_count, 1);
    let saved = save_routing(
        &mut rt,
        routing(json!([exclusion("proxy.example", "domain_exact", "proxy")])),
    );
    let node_id = rt.list_nodes().pop().unwrap().id;
    let revision = rt.snapshot().revision.0;
    call(
        &mut rt,
        "select_target",
        json!({"expected_revision": revision, "target": {"kind": "node", "node_id": node_id}}),
    );

    let revision = rt.snapshot().revision.0;
    call(
        &mut rt,
        "delete_source",
        json!({"expected_revision": revision, "source_id": "test"}),
    );
    assert_eq!(rt.snapshot().nodes_count, 0);
    assert_eq!(call(&mut rt, "get_mobile_routing", json!({})), saved);

    let store =
        ProfileStore::open_file(&dir.0.join("umiray.db"), StorageCipher::Plaintext).unwrap();
    let doc = store.load_profile().unwrap();
    validate_profile(&doc).unwrap();
    assert!(doc.nodes.is_empty());
    assert!(doc.active_connection().unwrap().active_target.is_none());
    assert_eq!(
        doc.active_route_profile().unwrap().rules[0].id,
        "mob-site-proxy-0"
    );
}

#[test]
fn encrypted_backup_round_trip_preserves_site_rules_and_their_order() {
    let mut original = MobileRuntime::open_in_memory(PathBuf::new()).unwrap();
    let rules = json!([
        exclusion("example.com", "domain_suffix", "proxy"),
        exclusion("ads.example.com", "domain_exact", "block"),
        exclusion("2001:db8::/32", "cidr", "direct"),
    ]);
    import(&mut original, MANAGED_NODES);
    let saved = save_routing(&mut original, routing(rules.clone()));
    assert_eq!(saved["site_rules"], rules);

    let password = "site-rules-test-password";
    let backup = call(
        &mut original,
        "export_encrypted_backup",
        json!({"password": password}),
    );
    let mut restored = MobileRuntime::open_in_memory(PathBuf::new()).unwrap();
    let revision = restored.snapshot().revision.0;
    call(
        &mut restored,
        "import_encrypted_backup",
        json!({"expected_revision": revision, "password": password, "backup_json": backup}),
    );
    assert_eq!(call(&mut restored, "get_mobile_routing", json!({})), saved);
}

fn assert_local_order(
    config: &Value,
    proxy_key: &str,
    proxy_tag: &str,
    default_direct: bool,
) -> usize {
    let rules = config["routing"]["rules"].as_array().unwrap();
    let mut expected = vec![
        json!({"type": "field", "domain": ["domain:ads.example"], "outboundTag": "umiray.block",
               "ruleTag": "umiray.adblock"}),
    ];
    expected.extend(
        [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "fc00::/7",
            "fe80::/10",
        ]
        .map(|cidr| json!({"type": "field", "ip": [cidr], "outboundTag": "umiray.direct"})),
    );
    let mut proxy = json!({"type": "field", "domain": ["domain:proxy.example"]});
    proxy[proxy_key] = json!(proxy_tag);
    expected.extend([
        json!({"type": "field", "domain": ["full:ads.example"], "outboundTag": "umiray.direct"}),
        proxy,
        json!({"type": "field", "ip": ["192.168.0.0/16"], "outboundTag": "umiray.block"}),
        json!({"type": "field", "domain": ["domain:proxy.example"], "outboundTag": "umiray.direct"}),
    ]);
    if !default_direct {
        expected.extend([
            json!({"type": "field", "domain": ["domain:ru"], "outboundTag": "umiray.direct"}),
            json!({"type": "field", "ip": ["203.0.113.0/24"], "outboundTag": "umiray.direct"}),
        ]);
    }
    let count = expected.len();
    assert_eq!(config["umiray_local_rule_count"], count);
    assert_eq!(rules[..count], expected);
    count
}

#[test]
fn managed_site_proxy_survives_empty_database_and_follows_active_node_in_both_modes() {
    let dir = TestDir::with_rulesets();
    let mut rt = MobileRuntime::open(&dir.0, &dir.0).unwrap();
    let saved = save_routing(&mut rt, priority_routing(false));
    assert_eq!(rt.snapshot().nodes_count, 0);
    drop(rt);

    let mut rt = MobileRuntime::open(&dir.0, &dir.0).unwrap();
    assert_eq!(call(&mut rt, "get_mobile_routing", json!({})), saved);
    import(&mut rt, MANAGED_NODES);
    let nodes = rt.list_nodes();
    assert_eq!(nodes.len(), 2);
    for (node, default_direct) in nodes.iter().zip([false, true]) {
        if default_direct {
            let mut routing = call(&mut rt, "get_mobile_routing", json!({}));
            routing["default_direct"] = json!(true);
            assert_eq!(
                save_routing(&mut rt, routing)["site_rules"],
                saved["site_rules"]
            );
        }
        let revision = rt.snapshot().revision.0;
        call(
            &mut rt,
            "select_target",
            json!({
                "expected_revision": revision, "target": {"kind": "node", "node_id": node.id},
            }),
        );
        let compiled = rt.compile_xray_config().unwrap();
        assert_eq!(compiled.default_direct, default_direct);
        assert!(!compiled.full_profile);
        let config: Value = serde_json::from_str(&compiled.config_json).unwrap();
        let count = assert_local_order(&config, "balancerTag", LIVE, default_direct);
        assert_eq!(
            config["routing"]["balancers"][0]["fallbackTag"],
            format!("umiray.SESSION.node.{}", node.id),
        );
        let rules = config["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), count + 1);
        assert_eq!(rules[count]["network"], "tcp,udp");
        if default_direct {
            assert_eq!(rules[count]["outboundTag"], "umiray.direct");
        } else {
            assert_eq!(rules[count]["balancerTag"], LIVE);
        }
    }
}

#[test]
fn full_profile_site_rules_precede_provider_and_use_its_balancer_in_both_modes() {
    let dir = TestDir::with_rulesets();
    let mut rt = MobileRuntime::open_in_memory(dir.0.clone()).unwrap();
    let mut profile = provider_profile("AsIs");
    profile["routing"]["balancers"] = json!([
        {"tag": "provider-pool", "selector": ["edge"], "fallbackTag": "edge"}
    ]);
    profile["observatory"] = json!({"subjectSelector": ["edge"]});
    profile["routing"]["rules"]
        .as_array_mut()
        .unwrap()
        .push(json!({"network": "tcp,udp", "balancerTag": "provider-pool"}));
    import(&mut rt, &profile.to_string());

    for default_direct in [false, true] {
        save_routing(&mut rt, priority_routing(default_direct));
        let compiled = rt.compile_xray_config().unwrap();
        assert_eq!(compiled.default_direct, default_direct);
        assert!(compiled.full_profile);
        assert_eq!(
            compiled.profile_target,
            Some(json!({"balancerTag": "provider-pool"}))
        );
        let config: Value = serde_json::from_str(&compiled.config_json).unwrap();
        let count = assert_local_order(&config, "balancerTag", "provider-pool", default_direct);
        let rules = config["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[count]["domain"], json!(["full:proxy.example"]));
        assert_eq!(rules[count]["outboundTag"], "provider-direct");
        assert_eq!(rules.last().unwrap()["network"], "tcp,udp");
        if default_direct {
            assert_eq!(rules.last().unwrap()["outboundTag"], "umiray.direct");
        } else {
            assert_eq!(rules.last().unwrap()["balancerTag"], "provider-pool");
        }
    }
}

#[test]
fn site_cidr_allows_ip_if_non_match_with_a_verified_first_outbound() {
    let dir = TestDir::with_rulesets();
    let mut rt = MobileRuntime::open_in_memory(dir.0.clone()).unwrap();
    import(&mut rt, &provider_profile("IPIfNonMatch").to_string());
    let mut settings = routing(json!([exclusion("2001:db8::abcd/48", "cidr", "proxy")]));
    save_routing(&mut rt, settings.clone());
    let compiled = rt.compile_xray_config().unwrap();
    let config: Value = serde_json::from_str(&compiled.config_json).unwrap();
    assert_eq!(config["routing"]["domainStrategy"], "IPIfNonMatch");
    assert_eq!(config["umiray_local_rule_count"], 1);
    assert_eq!(
        config["routing"]["rules"][0]["ip"],
        json!(["2001:db8::/48"])
    );
    assert_eq!(config["routing"]["rules"][0]["outboundTag"], "edge");
    assert_eq!(config["routing"]["rules"].as_array().unwrap().len(), 2);

    settings["lan_direct"] = json!(true);
    save_routing(&mut rt, settings);
    assert!(rt
        .compile_xray_config()
        .err()
        .unwrap()
        .contains("no-resolve"));
}

#[test]
fn wide_site_cidrs_are_compiled_in_canonical_form_for_dns_policy() {
    let mut rt = MobileRuntime::open_in_memory(PathBuf::new()).unwrap();
    import(&mut rt, MANAGED_NODES);
    let mut settings = routing(json!([
        exclusion("198.51.100.27/0", "cidr", "proxy"),
        exclusion("2001:db8::1/0", "cidr", "block"),
        exclusion("10.0.0.1/1", "cidr", "proxy"),
        exclusion("203.0.113.1/1", "cidr", "proxy"),
    ]));
    settings["default_direct"] = json!(true);
    save_routing(&mut rt, settings);

    let compiled = rt.compile_xray_config().unwrap();
    let config: Value = serde_json::from_str(&compiled.config_json).unwrap();
    let rules = config["routing"]["rules"].as_array().unwrap();
    assert!(compiled.default_direct);
    assert_eq!(config["umiray_local_rule_count"], 4);
    assert_eq!(
        rules[..4],
        [
            json!({"type": "field", "ip": ["0.0.0.0/0"], "balancerTag": LIVE}),
            json!({"type": "field", "ip": ["::/0"], "outboundTag": "umiray.block"}),
            json!({"type": "field", "ip": ["0.0.0.0/1"], "balancerTag": LIVE}),
            json!({"type": "field", "ip": ["128.0.0.0/1"], "balancerTag": LIVE}),
        ]
    );
}

#[test]
fn routing_draft_uses_session_smart_target_for_site_proxy() {
    let mut rt = MobileRuntime::open_in_memory(PathBuf::new()).unwrap();
    let profile = provider_profile("AsIs");
    call(
        &mut rt,
        "xray_routes",
        json!({"action": "add", "raw": profile.to_string()}),
    );
    save_routing(
        &mut rt,
        routing(json!([exclusion("proxy.example", "domain_exact", "proxy")])),
    );
    let plan = rt
        .xray_routing_plan(1, 1, &SessionRoutes::default(), DefaultRoute::VerifiedFirst)
        .unwrap();
    assert_eq!(
        plan["rules"][0],
        json!({"domain": ["full:proxy.example"], "outboundTag": "umiray.smart"}),
    );
    assert_eq!(plan["rules"][1]["outboundTag"], "provider-direct");
}

#[test]
fn sqlite_conflict_does_not_replace_site_rules_in_memory() {
    let dir = TestDir::new();
    let mut rt = MobileRuntime::open(&dir.0, &dir.0).unwrap();
    let initial = save_routing(
        &mut rt,
        routing(json!([exclusion(
            "initial.example",
            "domain_exact",
            "proxy"
        )])),
    );
    let mut other = MobileRuntime::open(&dir.0, &dir.0).unwrap();
    let updated = save_routing(
        &mut other,
        routing(json!([exclusion(
            "updated.example",
            "domain_exact",
            "proxy"
        )])),
    );
    let rejected = set_routing(&mut rt, routing(json!([])));
    assert_eq!(rejected["ok"], false);
    assert_eq!(call(&mut rt, "get_mobile_routing", json!({})), initial);
    let mut reopened = MobileRuntime::open(&dir.0, &dir.0).unwrap();
    assert_eq!(
        call(&mut reopened, "get_mobile_routing", json!({})),
        updated
    );
}

#[test]
fn invalid_rules_are_rejected_without_changing_routing_or_revision() {
    let mut rt = MobileRuntime::open_in_memory(PathBuf::new()).unwrap();
    let saved = save_routing(
        &mut rt,
        routing(json!([exclusion("ok.example", "domain_exact", "proxy")])),
    );
    let revision = rt.snapshot().revision;
    let long_label = format!("{}.example", "a".repeat(64));
    let long_name = [
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(62),
    ]
    .join(".");
    for (kind, patterns) in [
        (
            "domain_suffix",
            vec![
                "",
                "https://example.com",
                "exa mple.com",
                "example.com/path",
                "example.com..",
                "bad..example",
                "..example.com",
                "-bad.example",
                "bad-.example",
                "bad_example",
                "example%2ecom",
                "example.com\n",
                "ex\u{7f}ample.com",
                &long_label,
                &long_name,
            ],
        ),
        (
            "domain_exact",
            vec!["*.example.com", ".example.com", "example.com:443"],
        ),
        (
            "cidr",
            vec![
                "999.1.1.0/24",
                "192.0.2.0/33",
                "2001:db8::/129",
                "192.0.2.0/+24",
                "192.0.2.0/",
                "2001:db8:::/48",
                "192.0.2.0/24/25",
            ],
        ),
    ] {
        for pattern in patterns {
            let response =
                set_routing(&mut rt, routing(json!([exclusion(pattern, kind, "block")])));
            assert_eq!(response["ok"], false, "{kind} {pattern:?}");
            assert!(response["error"]
                .as_str()
                .unwrap()
                .contains("Исключение №1"));
        }
    }
    for (kind, first, second, canonical) in [
        (
            "domain_suffix",
            "*.ПРИМЕР.РФ",
            ".xn--e1afmkfd.xn--p1ai.",
            "xn--e1afmkfd.xn--p1ai",
        ),
        ("cidr", "192.0.2.7/24", "192.0.2.128/24", "192.0.2.0/24"),
        ("cidr", "2001:db8::1", "2001:0db8::1/128", "2001:db8::1/128"),
    ] {
        let response = set_routing(
            &mut rt,
            routing(json!([
                exclusion(first, kind, "direct"),
                exclusion(second, kind, "proxy"),
            ])),
        );
        assert_eq!(response["ok"], false);
        assert_eq!(
            response["error"],
            format!("Правило для {canonical} уже добавлено")
        );
    }
    let mut limit: Vec<_> = (0..256)
        .map(|index| exclusion(&format!("host{index}.example"), "domain_suffix", "block"))
        .collect();
    limit.push(exclusion("extra.example", "domain_exact", "direct"));
    let response = set_routing(&mut rt, routing(json!(limit)));
    assert_eq!(response["ok"], false);
    assert!(response["error"].as_str().unwrap().contains("256"));
    assert_eq!(rt.snapshot().revision, revision);
    assert_eq!(call(&mut rt, "get_mobile_routing", json!({})), saved);

    limit.pop();
    assert_eq!(
        save_routing(&mut rt, routing(json!(limit)))["site_rules"]
            .as_array()
            .unwrap()
            .len(),
        256
    );
}
