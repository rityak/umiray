use serde_json::{json, Value};
use std::path::PathBuf;
use umiray_core::domain::{Rule, RuleAction, RuleMatcher};
use umiray_mobile_ffi::{
    runtime::MobileRuntime,
    xray_routing::{local_rule, DefaultRoute, ProviderRouting, SessionRoutes},
};

fn source() -> Value {
    json!({
        "outbounds":[
            {"tag":"provider","protocol":"freedom","settings":{"password":"private-token"}},
            {"tag":"gateway","protocol":"freedom"}
        ],
        "routing":{
            "domainStrategy":"AsIs",
            "balancers":[{"tag":"pool","selector":["gateway"]}],
            "rules":[
                {"domain":["full:only.invalid"],"balancerTag":"pool"},
                {"network":"tcp,udp","outboundTag":"provider"}
            ]
        }
    })
}

fn edit(rt: &mut MobileRuntime, args: Value) -> Value {
    let response = rt.dispatch_json("xray_routes", &args.to_string());
    assert!(!response.contains("private-token") && !response.contains("only.invalid"));
    serde_json::from_str(&response).unwrap()
}

fn disable_builtin_routes(rt: &mut MobileRuntime) {
    let response: Value = serde_json::from_str(&rt.dispatch_json(
        "set_mobile_routing",
        &json!({"expected_revision":rt.snapshot().revision.0,
            "routing":{"adblock":false,"lan_direct":false,"ru_direct":false,"categories":{}}})
        .to_string(),
    ))
    .unwrap();
    assert_eq!(response["ok"], true, "{response}");
}

fn rule(matcher: RuleMatcher, uid: Option<u32>) -> umiray_mobile_ffi::xray_routing::LocalRule {
    let r = Rule {
        id: "test".into(),
        matcher,
        action: RuleAction::Direct,
        only_engines: None,
    };
    local_rule(&r, "umiray.direct", uid, None).unwrap()
}

#[test]
fn plans_come_from_saved_rules_and_keep_umiray_first() {
    let mut rt = MobileRuntime::open_in_memory(PathBuf::new()).unwrap();
    disable_builtin_routes(&mut rt);
    let src = source();
    assert_eq!(
        edit(&mut rt, json!({"action":"add","raw":src.to_string()}))["data"][0]["total"],
        2
    );
    let local = vec![
        rule(RuleMatcher::Process { name: "app".into() }, Some(10101)),
        rule(
            RuleMatcher::Domain {
                value: "local.invalid".into(),
            },
            None,
        ),
        rule(
            RuleMatcher::DomainSuffix {
                value: "sub.invalid".into(),
            },
            None,
        ),
        rule(
            RuleMatcher::Cidr {
                value: "192.0.2.0/24".into(),
                no_resolve: true,
            },
            None,
        ),
    ];
    let session = SessionRoutes {
        explicit: local,
        ..Default::default()
    };
    let mut plans = vec![];
    for version in 1..=3 {
        if version > 1 {
            let status = edit(
                &mut rt,
                json!({"action":"toggle","id":1,"version":version-1,"enabled":version==3}),
            );
            assert_eq!(
                status["data"][0]["included"],
                if version == 3 { 2 } else { 0 }
            );
        }
        let plan = rt
            .xray_routing_plan(1, version, &session, DefaultRoute::Balancer("pool"))
            .unwrap();
        let rules = plan["rules"].as_array().unwrap();
        assert!(rules[..4]
            .iter()
            .all(|r| r["outboundTag"] == "umiray.direct"));
        assert_eq!(rules[0]["process"][0], "10101");
        assert_eq!(rules[1]["domain"][0], "full:local.invalid");
        assert_eq!(rules[2]["domain"][0], "domain:sub.invalid");
        assert_eq!(rules[3]["ip"][0], "192.0.2.0/24");
        assert_eq!(rules.last().unwrap()["balancerTag"], "pool");
        assert_eq!(rules.len(), if version == 2 { 5 } else { 7 });
        assert_eq!(plan["balancers"], src["routing"]["balancers"]);
        if version != 2 {
            assert_eq!(rules[4..6], src["routing"]["rules"].as_array().unwrap()[..]);
        }
        plans.push(plan);
    }
    assert_eq!(plans[0], plans[2]);
    // Необязательные синтетические данные для стенда S-014 на Android.
    if let Some(dir) = std::env::var_os("UMIRAY_S014_FIXTURES") {
        for (i, plan) in plans.iter().enumerate() {
            std::fs::write(
                PathBuf::from(&dir).join(format!("{i}.json")),
                plan.to_string(),
            )
            .unwrap();
        }
    }
}

#[test]
fn reload_refresh_conflicts_and_removal_are_profile_scoped() {
    let dir = std::env::temp_dir().join(format!(
        "umiray-routes-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    let mut rt = MobileRuntime::open(&dir, &dir).unwrap();
    disable_builtin_routes(&mut rt);
    let mut src = source();
    for _ in 0..2 {
        assert_eq!(
            edit(&mut rt, json!({"action":"add","raw":src.to_string()}))["ok"],
            true
        );
    }
    edit(
        &mut rt,
        json!({"action":"toggle","id":1,"version":1,"enabled":false}),
    );
    drop(rt);
    let mut rt = MobileRuntime::open(&dir, &dir).unwrap();
    let list = edit(&mut rt, json!({"action":"list"}));
    assert_eq!(list["data"][0]["included"], 0);
    assert_eq!(list["data"][1]["included"], 2);
    src["routing"]["rules"].as_array_mut().unwrap().remove(1);
    let state = edit(
        &mut rt,
        json!({"action":"refresh","id":1,"version":2,"raw":src.to_string()}),
    );
    assert_eq!(state["data"][0]["total"], 1);
    assert_eq!(state["data"][0]["included"], 0);
    assert_eq!(
        edit(
            &mut rt,
            json!({"action":"refresh","id":1,"version":3,"raw":"private-token"})
        )["ok"],
        false
    );
    assert_eq!(
        edit(&mut rt, json!({"action":"remove","id":1,"version":2}))["ok"],
        false
    );
    assert!(rt
        .xray_routing_plan(1, 1, &SessionRoutes::default(), DefaultRoute::VerifiedFirst)
        .is_err());
    edit(
        &mut rt,
        json!({"action":"toggle","id":1,"version":3,"enabled":true}),
    );
    let restored = rt
        .xray_routing_plan(1, 4, &SessionRoutes::default(), DefaultRoute::VerifiedFirst)
        .unwrap();
    assert_eq!(restored, src["routing"]);
    let state = edit(&mut rt, json!({"action":"remove","id":1,"version":4}));
    assert_eq!(state["data"].as_array().unwrap().len(), 1);
    assert_eq!(state["data"][0]["id"], 2);
    drop(rt);
    assert!(!std::fs::read(dir.join("umiray.db"))
        .unwrap()
        .windows(13)
        .any(|w| w == b"private-token"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn invalid_options_cannot_be_silently_discarded() {
    let raw = source().to_string();
    for bad in [
        raw.replace("provider", "umiray.direct"),
        raw.replace(
            "\"balancerTag\":\"pool\"",
            "\"outboundTag\":\"provider\",\"balancerTag\":\"pool\"",
        ),
        raw.replacen("\"pool\"", "\"missing\"", 1),
        raw.replace("\"network\":", "\"webhook\":{},\"network\":"),
        raw.replace("\"network\":", "\"network\":\"tcp\",\"network\":"),
        raw.replace("\"network\":", "\"netwrok\":"),
        raw.replace("\"rules\":", "\"script\":\"x\",\"rules\":"),
        raw.replace("\"tag\":\"gateway\"", "\"tag\":\"provider\""),
        "[]".into(),
        "null".into(),
        "{}".into(),
    ] {
        assert!(ProviderRouting::parse(&bad).is_err());
    }
}

#[test]
fn ip_if_non_match_does_not_get_shadowed_by_a_final_rule() {
    let mut src = source();
    src["routing"]["rules"].as_array_mut().unwrap().pop();
    src["routing"]["domainStrategy"] = json!("IPIfNonMatch");
    let provider = ProviderRouting::parse(&src.to_string()).unwrap();
    assert!(provider
        .compose(true, &[], DefaultRoute::Balancer("pool"))
        .is_err());
    assert_eq!(
        provider
            .compose(true, &[], DefaultRoute::VerifiedFirst)
            .unwrap(),
        src["routing"]
    );
    let off = provider
        .compose(false, &[], DefaultRoute::Balancer("pool"))
        .unwrap();
    assert_eq!(off["domainStrategy"], "AsIs");
    assert_eq!(off["rules"][0]["balancerTag"], "pool");
}

#[test]
fn no_resolve_and_unknown_default_do_not_turn_into_direct() {
    let mut src = source();
    src["routing"]["domainStrategy"] = json!("IPOnDemand");
    let p = ProviderRouting::parse(&src.to_string()).unwrap();
    let local = [rule(
        RuleMatcher::Cidr {
            value: "2001:db8::/32".into(),
            no_resolve: true,
        },
        None,
    )];
    assert!(p
        .compose(true, &local, DefaultRoute::Balancer("pool"))
        .is_err());
    assert!(p
        .compose(false, &local, DefaultRoute::Outbound("missing"))
        .is_err());
    assert!(p
        .compose(false, &local, DefaultRoute::Balancer("pool"))
        .is_ok());
}

#[test]
fn active_profile_applies_even_with_provider_rules_off() {
    let mut rt = MobileRuntime::open_in_memory(PathBuf::new()).unwrap();
    let raw = source().to_string();
    edit(&mut rt, json!({"action":"add","raw":raw}));
    let args = json!({"expected_revision":rt.snapshot().revision.0,
        "routing":{"adblock":true,"ru_direct":false,"lan_direct":false,
        "categories":{"ai":"direct"}}});
    let res: Value =
        serde_json::from_str(&rt.dispatch_json("set_mobile_routing", &args.to_string())).unwrap();
    assert_eq!(res["ok"], true, "{res}");
    let mut session = SessionRoutes::default();
    session.explicit.push(rule(
        RuleMatcher::Process { name: "app".into() },
        Some(10101),
    ));
    assert!(rt
        .xray_routing_plan(1, 1, &session, DefaultRoute::Balancer("pool"))
        .is_err());
    session
        .sets
        .insert("geosite:category-ads-all".into(), "geosite:ads".into());
    session.sets.insert("qd:ai".into(), "geosite:ai".into());
    for version in 1..=2 {
        if version == 2 {
            edit(
                &mut rt,
                json!({"action":"toggle","id":1,"version":1,"enabled":false}),
            );
        }
        let plan = rt
            .xray_routing_plan(1, version, &session, DefaultRoute::Balancer("pool"))
            .unwrap();
        let rules = plan["rules"].as_array().unwrap();
        assert_eq!(rules[0]["outboundTag"], "umiray.block");
        assert_eq!(rules[1]["process"][0], "10101");
        assert_eq!(rules[2]["domain"][0], "geosite:ai");
        assert_eq!(rules.len(), if version == 1 { 6 } else { 4 });
    }
}

#[test]
fn routing_normalizes_xray_domain_list_forms() {
    for field in ["domain", "domains"] {
        let mut profile = source();
        profile["routing"]["rules"][0] =
            json!({(field):"full:a.invalid, full:b.invalid","balancerTag":"pool"});
        let provider = ProviderRouting::parse(&profile.to_string()).unwrap();
        let plan = provider
            .compose(true, &[], DefaultRoute::Balancer("pool"))
            .unwrap();
        assert_eq!(
            plan["rules"][0],
            json!({"domain":["full:a.invalid","full:b.invalid"],"balancerTag":"pool"})
        );
    }
}
