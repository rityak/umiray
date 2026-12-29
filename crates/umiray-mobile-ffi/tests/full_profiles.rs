use serde_json::{json, Value};
use umiray_mobile_ffi::runtime::MobileRuntime;
fn call(rt: &mut MobileRuntime, op: &str, args: Value) -> Value {
    let res: Value = serde_json::from_str(&rt.dispatch_json(op, &args.to_string())).unwrap();
    assert_eq!(res["ok"], true, "{op}: {}", res["error"]);
    res["data"].clone()
}
fn sample() -> Value {
    json!({"remarks":"Mobile","outbounds":[{"protocol":"vless","tag":"edge","settings":{"vnext":[{"address":"example.invalid","port":443,"users":[{"id":"11111111-2222-3333-4444-555555555555","encryption":"none"}]}]},"streamSettings":{"network":"xhttp","security":"tls","xhttpSettings":{"path":"/private-token","mode":"auto"}}},{"protocol":"freedom","tag":"direct"}],
    "routing":{"balancers":[{"tag":"pool","selector":["edge"],"strategy":{"type":"leastPing"}}],"rules":[{"domain":["full:only.invalid"],"outboundTag":"direct"},{"network":"tcp,udp","balancerTag":"pool"}]},
    "observatory":{"subjectSelector":["edge"],"probeURL":"https://example.invalid","probeInterval":"30s"}})
}
fn import(rt: &mut MobileRuntime, v: &Value) -> Value {
    let args = json!({"source_id":"src","source_name":"Example","expected_revision":rt.snapshot().revision.0,"raw_payload":v.to_string()});
    serde_json::from_str(&rt.dispatch_json("import_subscription", &args.to_string())).unwrap()
}
#[test]
fn refresh_reopen_reenable() {
    let dir = std::env::temp_dir().join(format!("t028-profile-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let mut rt = MobileRuntime::open(&dir, &dir).unwrap();
    let mut v = sample();
    let result = import(&mut rt, &v);
    assert_eq!(result["ok"], true, "{result}");
    call(
        &mut rt,
        "set_mobile_routing",
        json!({"expected_revision":result["data"]["revision"],"routing":{"adblock":false,"lan_direct":true,"ru_direct":false,"categories":{}}}),
    );
    let list = call(&mut rt, "xray_routes", json!({"action":"list"}));
    assert!(!list.to_string().contains("private-token"));
    let toggle = json!({"action":"set_profile_rules","version":list[0]["version"],"node_id":list[0]["node_id"],"enabled":false});
    let config = rt.compile_xray_config().unwrap();
    assert!(config.full_profile && config.config_json.contains("only.invalid"));
    assert!(config.config_json.find("10.0.0.0/8") < config.config_json.find("only.invalid"));
    assert!(!config.config_json.contains("vnext"));
    call(&mut rt, "xray_routes", toggle.clone());
    v["routing"]["rules"][0]["domain"] = json!(["full:new.invalid"]);
    assert_eq!(import(&mut rt, &v)["ok"], true);
    drop(rt);
    let mut rt = MobileRuntime::open(&dir, &dir).unwrap();
    assert!(!rt
        .compile_xray_config()
        .unwrap()
        .config_json
        .contains("new.invalid"));
    assert_eq!(
        rt.compile_xray_config().unwrap().profile_target,
        Some(json!({"balancerTag":"pool"}))
    );
    let stale: Value =
        serde_json::from_str(&rt.dispatch_json("xray_routes", &toggle.to_string())).unwrap();
    assert_eq!(stale["ok"], false);
    let rev = rt.snapshot().revision.0;
    call(
        &mut rt,
        "xray_routes",
        json!({"action":"set_profile_rules","version":rev,"node_id":list[0]["node_id"],"enabled":true}),
    );
    assert!(rt
        .compile_xray_config()
        .unwrap()
        .config_json
        .contains("new.invalid"));
    drop(rt);
    std::fs::remove_dir_all(dir).unwrap();
}
#[test]
fn refuses_unsafe_or_ambiguous_graph() {
    let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
    let v = sample();
    for mut bad in [
        json!({"env":{"xray.tun.fd":"3"}}),
        json!({"api":{}}),
        json!({"inbounds":[{"listen":"0.0.0.0"}]}),
    ] {
        bad.as_object_mut()
            .unwrap()
            .extend(v.as_object().unwrap().clone());
        assert_eq!(import(&mut rt, &bad)["ok"], false);
    }
    assert_eq!(import(&mut rt, &json!([v, v]))["ok"], false);
    let mut bad = v.clone();
    bad["outbounds"][0]["proxySettings"] = json!({"tag":"edge"});
    assert_eq!(import(&mut rt, &bad)["ok"], false);
    assert_eq!(rt.snapshot().nodes_count, 0);
}
#[test]
fn local_listeners_are_replaced_without_importing_ports() {
    let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
    let mut v = sample();
    v["inbounds"] = json!([{"tag":"local","protocol":"socks","listen":"127.0.0.1","port":19876}]);
    v["routing"] = json!({});
    v.as_object_mut().unwrap().remove("observatory");
    let result = import(&mut rt, &v);
    assert_eq!(result["ok"], true, "{result}");
    call(
        &mut rt,
        "set_mobile_routing",
        json!({"expected_revision":result["data"]["revision"],"routing":{"adblock":false,"lan_direct":false,"ru_direct":false,"categories":{}}}),
    );
    let cfg = rt.compile_xray_config().unwrap();
    assert!(!cfg.config_json.contains("19876"));
    v["routing"]["rules"] = json!([{"inboundTag":["local"],"outboundTag":"edge"}]);
    assert_eq!(import(&mut rt, &v)["ok"], false);
}

fn without_local_rules(rt: &mut MobileRuntime) {
    call(
        rt,
        "set_mobile_routing",
        json!({"expected_revision":rt.snapshot().revision.0,
            "routing":{"adblock":false,"lan_direct":false,"ru_direct":false,"categories":{}}}),
    );
}

fn compiled_json(rt: &MobileRuntime) -> Value {
    serde_json::from_str(&rt.compile_xray_config().unwrap().config_json).unwrap()
}

#[test]
fn rejects_implicit_freedom_fallback_for_default_and_conditional_balancers() {
    let mut profile = sample();
    profile["outbounds"].as_array_mut().unwrap().swap(0, 1);
    let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
    let result = import(&mut rt, &profile);
    assert_eq!(result["ok"], false, "{result}");
    assert!(
        result["error"].to_string().contains("fallbackTag"),
        "{result}"
    );

    profile["outbounds"]
        .as_array_mut()
        .unwrap()
        .push(json!({"tag":"deny","protocol":"blackhole"}));
    profile["routing"]["balancers"][0]["fallbackTag"] = json!("deny");
    let mut conditional = profile.clone();
    conditional["routing"]["balancers"]
        .as_array_mut()
        .unwrap()
        .push(json!({"tag":"conditional","selector":["edge"]}));
    conditional["routing"]["rules"][0] =
        json!({"domain":["full:pool.invalid"],"balancerTag":"conditional"});
    let result = import(&mut rt, &conditional);
    assert!(
        result["error"].to_string().contains("fallbackTag"),
        "{result}"
    );

    let result = import(&mut rt, &profile);
    assert_eq!(result["ok"], true, "{result}");
    without_local_rules(&mut rt);
    assert_eq!(
        compiled_json(&rt)["routing"]["balancers"][0]["fallbackTag"],
        "deny"
    );
}

#[test]
fn resolving_routes_require_ip_addresses_only_for_reachable_proxy_dials() {
    for strategy in ["IPIfNonMatch", "IPOnDemand"] {
        let mut profile = sample();
        profile["routing"]["domainStrategy"] = json!(strategy);
        profile["routing"]["rules"] = json!([
            {"domain":["domain:address.example.invalid"],"outboundTag":"edge"},
            {"ip":["203.0.113.0/24"],"outboundTag":"direct"}
        ]);
        profile["outbounds"][0]["streamSettings"]["tlsSettings"] =
            json!({"serverName":"front.invalid"});
        profile["outbounds"][0]["streamSettings"]["xhttpSettings"]["host"] = json!("http.invalid");
        let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
        let result = import(&mut rt, &profile);
        assert!(
            result["error"].to_string().contains("IP-адреса"),
            "{result}"
        );

        profile["outbounds"][0]["settings"]["vnext"][0]["address"] = json!("192.0.2.1");
        profile["outbounds"][0]["streamSettings"]["xhttpSettings"]["extra"] = json!({
            "downloadSettings":{"address":"Down.Example.Invalid.","port":443,"network":"xhttp"}
        });
        let result = import(&mut rt, &profile);
        assert!(
            result["error"].to_string().contains("IP-адреса"),
            "{result}"
        );

        profile["outbounds"][0]["streamSettings"]["xhttpSettings"]["extra"]["downloadSettings"]
            ["address"] = json!("2001:db8::1");
        profile["outbounds"].as_array_mut().unwrap().push(json!({
            "tag":"spare","protocol":"wireguard","settings":{"peers":[{"endpoint":"Backup.Example.Invalid:51820"}]}
        }));
        let mut chained = profile.clone();
        chained["outbounds"][0]["streamSettings"]["sockopt"] = json!({"dialerProxy":"spare"});
        let result = import(&mut rt, &chained);
        assert!(
            result["error"].to_string().contains("IP-адреса"),
            "{result}"
        );
        let mut chained_download = profile.clone();
        chained_download["outbounds"][0]["streamSettings"]["xhttpSettings"]["extra"]
            ["downloadSettings"]["sockopt"] = json!({"dialerProxy":"spare"});
        let result = import(&mut rt, &chained_download);
        assert!(
            result["error"].to_string().contains("IP-адреса"),
            "{result}"
        );

        for (field, value) in [
            ("dns", json!({"servers":["localhost"]})),
            ("bootstrapDomains", json!([])),
            ("umiray_local_rule_count", json!(1)),
        ] {
            let mut injected = profile.clone();
            injected[field] = value;
            assert_eq!(import(&mut rt, &injected)["ok"], false);
        }
        let result = import(&mut rt, &profile);
        assert_eq!(result["ok"], true, "{result}");
        without_local_rules(&mut rt);
        let config = compiled_json(&rt);
        assert_eq!(config["bootstrapDomains"], json!([]));
        assert_eq!(config["umiray_local_rule_count"], 0);
        assert!(config.get("dns").is_none());
        assert_eq!(config["routing"]["domainStrategy"], strategy);
        assert_eq!(config["routing"]["rules"], profile["routing"]["rules"]);
        assert_eq!(
            config["outbounds"][2]["settings"]["peers"][0]["endpoint"],
            "backup.example.invalid:51820"
        );

        let list = call(&mut rt, "xray_routes", json!({"action":"list"}));
        call(
            &mut rt,
            "xray_routes",
            json!({"action":"set_profile_rules","version":list[0]["version"],
                "node_id":list[0]["node_id"],"enabled":false}),
        );
        let config = compiled_json(&rt);
        assert_eq!(config["routing"]["domainStrategy"], "AsIs");
        assert!(config.get("bootstrapDomains").is_none());
    }
}

#[test]
fn full_profiles_reject_fallback_tag_without_observatory_even_for_random_or_round_robin() {
    for strategy in [None, Some("random"), Some("roundRobin")] {
        let mut profile = sample();
        profile.as_object_mut().unwrap().remove("observatory");
        profile["outbounds"].as_array_mut().unwrap().push(json!({
            "tag":"backup","protocol":"vless","settings":{"address":"198.51.100.12","port":443,"id":"22222222-2222-4222-8222-222222222222","encryption":"none"}
        }));
        let mut balancer = json!({
            "tag": "pool",
            "selector": ["edge", "backup"],
            "fallbackTag": "backup"
        });
        if let Some(kind) = strategy {
            balancer["strategy"] = json!({"type": kind});
        }
        profile["routing"]["balancers"] = json!([balancer]);
        profile["routing"]["rules"] = json!([{"type":"field","network":"tcp,udp","balancerTag":"pool"}]);
        let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
        let result = import(&mut rt, &profile);
        assert_eq!(result["ok"], false, "strategy={strategy:?}: {result}");
        assert!(
            result["error"].to_string().contains("observatory"),
            "strategy={strategy:?}: {result}"
        );
    }
}

#[test]
fn full_profiles_canonicalize_uplink_and_download_addresses_and_keep_http_tls_names() {
    let mut profile = sample();
    profile["outbounds"][0]["settings"]["vnext"][0]["address"] = json!("BÜCHER.Example.");
    profile["outbounds"][0]["streamSettings"]["xhttpSettings"]["extra"] = json!({
        "downloadSettings": {
            "Address":"Down.Example.Invalid.","Port":443,"Method":"SplitHTTP","security":"tls",
            "splithttpSettings":{"host":"download-host.invalid"}
        }
    });
    profile["outbounds"].as_array_mut().unwrap().push(json!({
        "tag":"spare","protocol":"wireguard","settings":{"peers":[
            {"endpoint":"BÜCHER.Example.:51820"},{"endpoint":"[2001:0db8::1]:51820"}
        ]}
    }));
    let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
    let result = import(&mut rt, &profile);
    assert_eq!(result["ok"], true, "{result}");
    without_local_rules(&mut rt);
    let config = compiled_json(&rt);
    let edge = &config["outbounds"][0];
    assert_eq!(edge["settings"]["address"], "xn--bcher-kva.example");
    let stream = &edge["streamSettings"];
    assert_eq!(stream["tlsSettings"]["serverName"], "BÜCHER.Example.");
    assert_eq!(stream["xhttpSettings"]["host"], "BÜCHER.Example.");
    let download = &stream["xhttpSettings"]["extra"]["downloadSettings"];
    assert_eq!(download["address"], "down.example.invalid");
    assert_eq!(
        download["tlsSettings"]["serverName"],
        "Down.Example.Invalid."
    );
    assert_eq!(download["xhttpSettings"]["host"], "download-host.invalid");
    assert_eq!(
        config["outbounds"][2]["settings"]["peers"],
        json!([
            {"endpoint":"xn--bcher-kva.example:51820"},{"endpoint":"[2001:db8::1]:51820"}
        ])
    );
}

#[test]
fn rejects_invalid_download_destination_and_removed_full_profile_fields() {
    let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
    let download = json!({"address":"192.0.2.4","port":443,"network":"xhttp"});
    for (field, value) in [
        ("address", json!(null)),
        ("address", json!("https://example.invalid")),
        ("port", json!(0)),
        ("port", json!(65536)),
        ("network", json!("raw")),
        (
            "xhttpSettings",
            json!({"extra":{"downloadSettings":download}}),
        ),
    ] {
        let mut invalid = download.clone();
        invalid[field] = value;
        let mut profile = sample();
        profile["outbounds"][0]["streamSettings"]["xhttpSettings"]["extra"] =
            json!({"downloadSettings":invalid});
        let result = import(&mut rt, &profile);
        assert!(
            result["error"].to_string().contains("downloadSettings"),
            "{result}"
        );
    }
    let mut profile = sample();
    profile["outbounds"][0]["streamSettings"]["xhttpSettings"] =
        json!({"mode":"stream-one","extra":{"downloadSettings":download}});
    let result = import(&mut rt, &profile);
    assert!(
        result["error"].to_string().contains("downloadSettings"),
        "{result}"
    );
    profile["outbounds"][0]["streamSettings"]["xhttpSettings"]["mode"] = json!("packet-up");
    profile["outbounds"][0]["streamSettings"]["xhttpSettings"]["extra"]["downloadSettings"]
        ["sockopt"] = json!({"dialerProxy":"edge"});
    let result = import(&mut rt, &profile);
    assert!(result["error"].to_string().contains("Цикл"), "{result}");

    let mut profile = sample();
    profile["outbounds"][0]["settings"]["vnext"][0]["users"][0]["flow"] = json!("xtls-rprx-vision");
    let result = import(&mut rt, &profile);
    assert!(
        result["error"].to_string().contains("Vision flow"),
        "{result}"
    );
    profile["outbounds"][0]["proxySettings"] = json!({"tag":"direct"});
    let result = import(&mut rt, &profile);
    assert!(
        result["error"].to_string().contains("proxySettings"),
        "{result}"
    );
}

#[test]
fn full_profiles_compile_domain_alias_and_reject_ambiguous_or_external_domains() {
    let mut profile = sample();
    profile["routing"]["rules"][0] =
        json!({"domains":"full:a.invalid, full:b.invalid","outboundTag":"edge"});
    let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
    let result = import(&mut rt, &profile);
    assert_eq!(result["ok"], true, "{result}");
    without_local_rules(&mut rt);
    assert_eq!(
        compiled_json(&rt)["routing"]["rules"][0],
        json!({"domain":["full:a.invalid", "full:b.invalid"],"outboundTag":"edge"})
    );
    profile["routing"]["rules"][0]["domain"] = json!(["full:c.invalid"]);
    assert_eq!(import(&mut rt, &profile)["ok"], false);
    profile["routing"]["rules"][0]
        .as_object_mut()
        .unwrap()
        .remove("domain");
    profile["routing"]["rules"][0]["domains"] = json!("full:a.invalid,geosite:ru");
    assert_eq!(import(&mut rt, &profile)["ok"], false);
}
