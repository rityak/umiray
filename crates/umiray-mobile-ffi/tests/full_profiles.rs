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
    import_source(rt, "src", None, v)
}

fn import_source(rt: &mut MobileRuntime, source: &str, url: Option<&str>, v: &Value) -> Value {
    let args = json!({"source_id":source,"source_name":"Example","source_url":url,
        "expected_revision":rt.snapshot().revision.0,"raw_payload":v.to_string()});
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
        profile["routing"]["rules"] =
            json!([{"type":"field","network":"tcp,udp","balancerTag":"pool"}]);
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

#[test]
fn id_and_title_have_distinct_keys_and_numeric_id_survives_rename() {
    let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
    let mut with_id = sample();
    with_id["id"] = json!(42);
    with_id["remarks"] = json!("Original");
    let mut with_title = sample();
    with_title["remarks"] = json!("42");
    let url = Some("https://example.invalid/sub");
    let response = import_source(&mut rt, "src", url, &json!([with_id, with_title]));
    assert_eq!(response["ok"], true, "{response}");
    let routes = call(&mut rt, "xray_routes", json!({"action":"list"}));
    let id = routes[0]["node_id"].clone();
    let title_id = routes[1]["node_id"].clone();
    assert_ne!(id, title_id);
    call(
        &mut rt,
        "xray_routes",
        json!({"action":"set_profile_rules","version":routes[0]["version"],
            "node_id":id,"enabled":false}),
    );

    with_id["id"] = json!(" 42 ");
    with_id["remarks"] = json!("Renamed");
    let response = import_source(&mut rt, "src", url, &json!([with_title, with_id]));
    assert_eq!(response["ok"], true, "{response}");
    let routes = call(&mut rt, "xray_routes", json!({"action":"list"}));
    assert_eq!(routes[0]["node_id"], title_id);
    assert_eq!(routes[0]["enabled"], true);
    assert_eq!(routes[1]["node_id"], id);
    assert_eq!(routes[1]["name"], "Renamed");
    assert_eq!(routes[1]["enabled"], false);
    assert_eq!(
        rt.compile_xray_config().unwrap().active_node_id,
        id.as_str().map(str::to_owned)
    );

    let response = import_source(&mut rt, "other", None, &with_id);
    assert_eq!(response["ok"], true, "{response}");
    let routes = call(&mut rt, "xray_routes", json!({"action":"list"}));
    assert_eq!(routes[2]["name"], "Renamed");
    assert_eq!(routes[2]["enabled"], true);
}

#[test]
fn clipboard_distinguishes_anonymous_topologies_and_ignores_credentials() {
    let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
    let mut first = sample();
    first.as_object_mut().unwrap().remove("remarks");
    let mut second = first.clone();
    second["outbounds"][0]["settings"]["vnext"][0]["address"] = json!("second.invalid");
    let mut rotated = first.clone();
    rotated["outbounds"][0]["settings"]["vnext"][0]["address"] = json!("EXAMPLE.INVALID.");
    rotated["outbounds"][0]["settings"]["vnext"][0]["users"][0]["id"] =
        json!("22222222-3333-4444-5555-666666666666");
    rotated["outbounds"][0]["streamSettings"]["xhttpSettings"]["path"] = json!("/rotated-token");
    for (source, payload, expected_added) in [
        ("first", first.to_string(), 1),
        ("second", second.to_string(), 1),
        ("repeated", serde_json::to_string_pretty(&first).unwrap(), 0),
        ("rotated", rotated.to_string(), 0),
    ] {
        let revision = rt.snapshot().revision.0;
        let response = call(
            &mut rt,
            "import_clipboard_nodes",
            json!({"source_id":source,"source_name":source,
                "expected_revision":revision,"raw_payload":payload}),
        );
        assert_eq!(response["added"], expected_added);
        assert_eq!(response["existing"], 1 - expected_added);
    }
    assert_eq!(rt.snapshot().nodes_count, 2);
    let response = import(&mut rt, &json!([first]));
    assert_eq!(response["ok"], false, "{response}");
    assert!(
        response["error"].to_string().contains("стабильные ID"),
        "{response}"
    );
}

#[test]
fn rejects_broad_direct_and_blackhole_rules_on_tun_even_with_first_proxy() {
    let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
    let mut profile = sample();
    profile["outbounds"].as_array_mut().unwrap().push(json!({
        "protocol":"blackhole","tag":"deny"
    }));
    for matcher in [
        json!({"network":"tcp,udp"}),
        json!({"network":"udp,tcp"}),
        json!({"network":["UDP","TCP"]}),
        json!({"port":"0-65535"}),
        json!({"port":"1-65535"}),
        json!({"port":"1-1023, 1024-65535"}),
        json!({"ip":["0.0.0.0/0","::/0"]}),
        json!({"ip":"0.0.0.0/0,::/0"}),
        json!({"inboundTag":["tun-in"]}),
        json!({"network":"udp","inboundTag":["mixed-in","tun-in"],"port":"0-65535"}),
    ] {
        for (tag, reason) in [("direct", "Direct"), ("deny", "Blackhole")] {
            let mut rule = matcher.clone();
            rule["outboundTag"] = json!(tag);
            profile["routing"]["rules"] = json!([rule, {"network":"tcp,udp","outboundTag":"edge"}]);
            let response = import(&mut rt, &profile);
            assert_eq!(response["ok"], false, "{rule}: {response}");
            assert!(
                response["error"].to_string().contains(reason),
                "{rule}: {response}"
            );
        }
    }
    for rules in [
        json!([{"network":"tcp","outboundTag":"direct"},{"network":"udp","outboundTag":"direct"}]),
        json!([{"network":"tcp","outboundTag":"edge"},{"network":"udp","outboundTag":"deny"}]),
        json!([{"ip":["0.0.0.0/0","::/0"],"outboundTag":"edge"},{"network":"tcp,udp","outboundTag":"direct"}]),
    ] {
        profile["routing"]["rules"] = rules;
        let response = import(&mut rt, &profile);
        assert_eq!(response["ok"], false, "{response}");
        assert!(
            response["error"].to_string().contains("Общий маршрут"),
            "{response}"
        );
    }
    assert_eq!(rt.snapshot().nodes_count, 0);
}

#[test]
fn first_matching_proxy_for_each_transport_is_also_used_for_disabled_rules() {
    let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
    let mut profile = sample();
    let mut proxy = profile["outbounds"][0].clone();
    proxy["tag"] = json!("proxy-2");
    profile["outbounds"].as_array_mut().unwrap().push(proxy);
    for rules in [
        json!([{"network":"tcp,udp","outboundTag":"proxy-2"}]),
        json!([{"inboundTag":["tun-in"],"outboundTag":"proxy-2"}]),
        json!([{"ip":["0.0.0.0/0","::/0"],"outboundTag":"proxy-2"}]),
        json!([
            {"inboundTag":["mixed-in"],"outboundTag":"direct"},
            {"network":"tcp,udp","domain":["domain:ru"],"outboundTag":"direct"},
            {"ip":["192.168.0.0/16"],"outboundTag":"direct"},
            {"network":"tcp","outboundTag":"proxy-2"},
            {"network":"udp","outboundTag":"proxy-2"},
            {"network":"tcp,udp","outboundTag":"direct"},
        ]),
    ] {
        profile["routing"]["rules"] = rules;
        let response = import(&mut rt, &profile);
        assert_eq!(response["ok"], true, "{response}");
        without_local_rules(&mut rt);
        let payload = rt.compile_xray_config().unwrap();
        assert_eq!(
            payload.profile_target,
            Some(json!({"outboundTag":"proxy-2"}))
        );
        let config: Value = serde_json::from_str(&payload.config_json).unwrap();
        assert!(config["routing"]["rules"]
            .as_array()
            .unwrap()
            .starts_with(profile["routing"]["rules"].as_array().unwrap()));
    }
    let list = call(&mut rt, "xray_routes", json!({"action":"list"}));
    call(
        &mut rt,
        "xray_routes",
        json!({"action":"set_profile_rules","version":list[0]["version"],
            "node_id":list[0]["node_id"],"enabled":false}),
    );
    let payload = rt.compile_xray_config().unwrap();
    assert_eq!(
        payload.profile_target,
        Some(json!({"outboundTag":"proxy-2"}))
    );
    assert_eq!(
        compiled_json(&rt)["routing"]["rules"],
        json!([{"network":"tcp,udp","outboundTag":"proxy-2"}])
    );
    let revision = rt.snapshot().revision.0;
    call(
        &mut rt,
        "set_mobile_routing",
        json!({"expected_revision":revision,
            "routing":{"adblock":false,"lan_direct":false,"ru_direct":false,"default_direct":true,"categories":{}}}),
    );
    assert_eq!(
        compiled_json(&rt)["routing"]["rules"],
        json!([{"network":"tcp,udp","outboundTag":"umiray.direct"}])
    );
    profile["routing"]["rules"] =
        json!([{"network":"tcp","outboundTag":"proxy-2"},{"network":"udp","outboundTag":"edge"}]);
    let response = import(&mut rt, &profile);
    assert_eq!(response["ok"], false, "{response}");
    assert!(
        response["error"].to_string().contains("к разным целям"),
        "{response}"
    );
}

#[test]
fn broad_balancer_rules_require_proxy_members_and_safe_fallback() {
    let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
    let mut profile = sample();
    profile["routing"]["rules"] = json!([{"inboundTag":["tun-in"],"balancerTag":"pool"}]);
    profile["routing"]["balancers"][0]["selector"] = json!(["edge", "direct"]);
    let response = import(&mut rt, &profile);
    assert_eq!(response["ok"], false, "{response}");
    assert!(
        response["error"]
            .to_string()
            .contains("балансировщик с Direct"),
        "{response}"
    );

    profile["routing"]["balancers"][0]["selector"] = json!(["edge"]);
    profile["routing"]["balancers"][0]["fallbackTag"] = json!("direct");
    let response = import(&mut rt, &profile);
    assert_eq!(response["ok"], false, "{response}");
    assert!(
        response["error"]
            .to_string()
            .contains("балансировщик с Direct"),
        "{response}"
    );

    profile["routing"]["balancers"][0]["fallbackTag"] = json!("edge");
    let response = import(&mut rt, &profile);
    assert_eq!(response["ok"], true, "{response}");
    without_local_rules(&mut rt);
    let list = call(&mut rt, "xray_routes", json!({"action":"list"}));
    call(
        &mut rt,
        "xray_routes",
        json!({"action":"set_profile_rules","version":list[0]["version"],
            "node_id":list[0]["node_id"],"enabled":false}),
    );
    assert_eq!(
        rt.compile_xray_config().unwrap().profile_target,
        Some(json!({"balancerTag":"pool"}))
    );
    assert_eq!(
        compiled_json(&rt)["routing"]["rules"],
        json!([{"network":"tcp,udp","balancerTag":"pool"}])
    );
}

#[test]
fn rejects_family_wide_and_split_port_routes_in_first_match_order() {
    let mut profile = sample();
    profile["outbounds"].as_array_mut().unwrap().push(json!({
        "protocol":"blackhole","tag":"deny"
    }));
    profile["routing"]["balancers"][0]["selector"] = json!(["edge", "direct"]);
    let proxy = json!({"network":"tcp,udp","outboundTag":"edge"});
    let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
    for (before_proxy, reason) in [
        (
            json!([{"ip":["0.0.0.0/0"],"outboundTag":"direct"}]),
            "Direct",
        ),
        (json!([{"ip":["::/0"],"outboundTag":"deny"}]), "Blackhole"),
        (
            json!([
                {"ip":["0.0.0.0/0"],"outboundTag":"direct"},
                {"ip":["::/0"],"outboundTag":"direct"}
            ]),
            "Direct",
        ),
        (
            json!([
                {"port":"0-32767","outboundTag":"direct"},
                {"port":"9-8,32768-65535","outboundTag":"deny"}
            ]),
            "Blackhole",
        ),
        (
            json!([
                {"network":"udp","ip":["::/0"],"port":"32768-65535","balancerTag":"pool"},
                {"network":"udp","ip":["::/0"],"port":"1-32767","balancerTag":"pool"}
            ]),
            "балансировщик с Direct",
        ),
    ] {
        let mut rules = before_proxy.as_array().unwrap().clone();
        rules.push(proxy.clone());
        profile["routing"]["rules"] = json!(rules);
        let response = import(&mut rt, &profile);
        assert_eq!(response["ok"], false, "{rules:?}: {response}");
        assert!(response["error"].to_string().contains(reason), "{response}");
    }

    for rules in [
        json!([
            {"ip":["0.0.0.0/0"],"outboundTag":"edge"},
            {"ip":["0.0.0.0/0"],"outboundTag":"direct"},
            proxy,
            {"ip":["::/0"],"outboundTag":"deny"}
        ]),
        json!([
            {"port":"32768-65535","outboundTag":"edge"},
            {"port":"1-32767","outboundTag":"direct"},
            {"port":"32768-65535","outboundTag":"deny"},
            proxy
        ]),
        json!([
            {"port":"1-32767","outboundTag":"direct"},
            {"port":"32769-65535","outboundTag":"direct"},
            {"ip":["192.168.0.0/16"],"outboundTag":"direct"},
            {"domain":["domain:ru"],"outboundTag":"direct"},
            proxy
        ]),
        json!([
            {"network":"tcp","port":"1-32767","outboundTag":"direct"},
            {"network":"udp","port":"32768-65535","outboundTag":"direct"},
            proxy
        ]),
    ] {
        profile["routing"]["rules"] = rules;
        let response = import(&mut rt, &profile);
        assert_eq!(response["ok"], true, "{response}");
    }
}

#[test]
fn rejects_tun_coverage_through_source_and_local_matchers() {
    let mut profile = sample();
    let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
    let proxy = json!({"network":"tcp,udp","outboundTag":"edge"});
    for key in ["sourcePort", "localPort"] {
        for range in ["0-65535", "1-65535"] {
            profile["routing"]["rules"] = json!([
                {"inboundTag":["tun-in"],(key):range,"outboundTag":"direct"},
                proxy
            ]);
            let response = import(&mut rt, &profile);
            assert_eq!(response["ok"], false, "{key}: {response}");
            assert!(
                response["error"].to_string().contains("Direct"),
                "{response}"
            );
        }
        profile["routing"]["rules"] = json!([
            {(key):"8192-65535","outboundTag":"direct"},
            {(key):"1-8191","outboundTag":"direct"},
            proxy
        ]);
        assert_eq!(import(&mut rt, &profile)["ok"], false, "{key}");
    }
    for key in ["sourceIP", "source", "localIP"] {
        for rules in [
            json!([{(key):["0.0.0.0/0","::/0"],"outboundTag":"direct"}, proxy]),
            json!([
                {(key):["0.0.0.0/0"],"outboundTag":"direct"},
                {(key):["::/0"],"outboundTag":"direct"},
                proxy
            ]),
        ] {
            profile["routing"]["rules"] = rules;
            let response = import(&mut rt, &profile);
            assert_eq!(response["ok"], false, "{key}: {response}");
            assert!(
                response["error"].to_string().contains("Direct"),
                "{response}"
            );
        }
    }

    profile["routing"]["rules"] = json!([
        {"sourceIP":["192.168.0.0/16"],"source":["0.0.0.0/0"],"outboundTag":"direct"},
        {"source":["::/0"],"port":"1-32767","outboundTag":"direct"},
        {"localIP":["0.0.0.0/0"],"domain":["domain:ru"],"outboundTag":"direct"},
        {"sourcePort":"32768-65535","outboundTag":"direct"},
        proxy
    ]);
    let response = import(&mut rt, &profile);
    assert_eq!(response["ok"], true, "{response}");
}

#[test]
fn rejects_split_cidrs_covering_a_family_before_proxy() {
    let mut profile = sample();
    let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
    let proxy = json!({"network":"tcp,udp","outboundTag":"edge"});

    for key in ["ip", "sourceIP", "source", "localIP"] {
        for (transport, halves) in [
            ("tcp", ["0.0.0.0/1", "128.0.0.0/1"]),
            ("udp", ["::/1", "8000::/1"]),
        ] {
            let rule = |value| json!({"network":transport,(key):value,"outboundTag":"direct"});
            let first = rule(json!([halves[0]]));
            let second = rule(json!([halves[1]]));
            for rules in [
                json!([rule(json!(halves)), proxy]),
                json!([first, second, proxy]),
            ] {
                profile["routing"]["rules"] = rules;
                let response = import(&mut rt, &profile);
                assert_eq!(response["ok"], false, "{key}: {response}");
                assert!(
                    response["error"].to_string().contains("Direct"),
                    "{response}"
                );
            }

            let mut first_proxy = first.clone();
            first_proxy["outboundTag"] = json!("edge");
            for rules in [
                json!([first, proxy, second]),
                json!([first_proxy, first, second, proxy]),
            ] {
                profile["routing"]["rules"] = rules;
                let response = import(&mut rt, &profile);
                assert_eq!(response["ok"], true, "{key}: {response}");
            }
        }
    }

    profile["routing"]["rules"] = json!([
        {"ip":["0.0.0.0/1","128.0.0.0/1","::/1","8000::/1"],"outboundTag":"direct"},
        proxy
    ]);
    assert_eq!(import(&mut rt, &profile)["ok"], false);
}

#[test]
fn rejects_multi_axis_port_coverage_before_proxy() {
    let mut profile = sample();
    let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
    let proxy = json!({"network":"tcp,udp","outboundTag":"edge"});
    let first = json!({"port":"1-32767","outboundTag":"direct"});
    let second = json!({"port":"32768-65535","sourcePort":"1-32767","outboundTag":"direct"});
    let third = json!({"port":"32768-65535","sourcePort":"32768-65535","outboundTag":"direct"});
    let mut lower_local = third.clone();
    lower_local["localPort"] = json!("1-32767");
    let mut upper_local = third.clone();
    upper_local["localPort"] = json!("32768-65535");

    for rules in [
        json!([first, second, third, proxy]),
        json!([first, second, lower_local, upper_local, proxy]),
    ] {
        profile["routing"]["rules"] = rules;
        let response = import(&mut rt, &profile);
        assert_eq!(response["ok"], false, "{response}");
        assert!(
            response["error"].to_string().contains("Direct"),
            "{response}"
        );
    }

    let mut gap = upper_local.clone();
    gap["localPort"] = json!("32769-65535");
    let early_proxy =
        json!({"port":65535,"sourcePort":65535,"localPort":65535,"outboundTag":"edge"});
    for rules in [
        json!([first, second, lower_local, gap, proxy]),
        json!([first, second, early_proxy, lower_local, upper_local, proxy]),
        json!([first, second, proxy, third]),
        json!([
            {"ip":["192.168.0.0/16","10.0.0.0/8"],"outboundTag":"direct"},
            {"port":53,"outboundTag":"direct"},
            {"port":"80,443","outboundTag":"direct"},
            proxy
        ]),
    ] {
        profile["routing"]["rules"] = rules;
        let response = import(&mut rt, &profile);
        assert_eq!(response["ok"], true, "{response}");
    }
}

fn reopen_with_stored_profile(
    label: &str,
    initial: &Value,
    rewrite: impl FnOnce(&mut umiray_core::domain::Node),
) -> (std::path::PathBuf, MobileRuntime) {
    use umiray_core::{crypto::StorageCipher, storage::ProfileStore};

    let dir = std::env::temp_dir().join(format!("t028-{label}-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let mut rt = MobileRuntime::open(&dir, &dir).unwrap();
    let response = import_source(&mut rt, "src", Some("https://example.invalid/sub"), initial);
    assert_eq!(response["ok"], true, "{response}");
    drop(rt);

    let mut store =
        ProfileStore::open_file(&dir.join("umiray.db"), StorageCipher::Plaintext).unwrap();
    let mut doc = store.load_profile().unwrap();
    rewrite(&mut doc.nodes[0]);
    store
        .save_profile(doc.revision, doc, "test", "legacy fixture")
        .unwrap();
    drop(store);
    let rt = MobileRuntime::open(&dir, &dir).unwrap();
    (dir, rt)
}

#[test]
fn ip_if_non_match_rejects_provider_catch_all_on_import_and_enabled_compile() {
    let mut profile = sample();
    profile["outbounds"][0]["settings"]["vnext"][0]["address"] = json!("192.0.2.1");
    let mut proxy = profile["outbounds"][0].clone();
    proxy["tag"] = json!("proxy-2");
    proxy["settings"]["vnext"][0]["address"] = json!("192.0.2.2");
    profile["outbounds"].as_array_mut().unwrap().push(proxy);

    let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
    for rules in [
        json!([{"network":"tcp,udp","outboundTag":"edge"}]),
        json!([{"network":"tcp,udp","outboundTag":"proxy-2"}]),
        json!([{"inboundTag":["tun-in"],"balancerTag":"pool"}]),
        json!([
            {"port":"1-32767","outboundTag":"proxy-2"},
            {"port":"32768-65535","outboundTag":"proxy-2"}
        ]),
    ] {
        profile["routing"]["rules"] = rules;
        profile["routing"]["domainStrategy"] = json!("IPIfNonMatch");
        let response = import(&mut rt, &profile);
        assert_eq!(response["ok"], false, "{response}");
        assert!(
            response["error"]
                .to_string()
                .contains("второй проход IPIfNonMatch"),
            "{response}"
        );
    }

    profile["routing"]["rules"] = json!([{"network":"tcp,udp","outboundTag":"proxy-2"}]);
    let mut initial = profile.clone();
    initial["routing"]["domainStrategy"] = json!("AsIs");
    let (dir, mut rt) = reopen_with_stored_profile("ip-if-non-match", &initial, |node| {
        node.protocol
            .secrets
            .insert("xray_json".into(), profile.to_string());
    });
    without_local_rules(&mut rt);
    let error = rt.compile_xray_config().err().unwrap();
    assert!(error.contains("второй проход IPIfNonMatch"), "{error}");
    let list = call(&mut rt, "xray_routes", json!({"action":"list"}));
    call(
        &mut rt,
        "xray_routes",
        json!({"action":"set_profile_rules","version":list[0]["version"],
            "node_id":list[0]["node_id"],"enabled":false}),
    );
    let config = compiled_json(&rt);
    assert_eq!(config["routing"]["domainStrategy"], "AsIs");
    assert_eq!(config["routing"]["rules"], initial["routing"]["rules"]);
    drop(rt);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn legacy_anonymous_profile_keeps_identity_after_provider_fixes_rules() {
    let mut fixed = sample();
    fixed.as_object_mut().unwrap().remove("remarks");
    let mut old = fixed.clone();
    old["outbounds"][0]["settings"]["vnext"][0]["address"] = json!("EXAMPLE.INVALID.");
    old["routing"]["rules"] = json!([
        {"network":"tcp,udp","outboundTag":"direct"},
        {"network":"tcp,udp","balancerTag":"pool"}
    ]);
    let (dir, mut rt) = reopen_with_stored_profile("legacy-anonymous", &fixed, |node| {
        node.external_key = Some(umiray_core::verify::sha256_hex(b"xray-profile:None"));
        node.protocol.extra.remove("profile_identity");
        node.protocol
            .extra
            .insert("xray_rules_enabled".into(), "false".into());
        node.protocol
            .secrets
            .insert("xray_json".into(), old.to_string());
    });
    let old_id = rt.list_nodes()[0].id.clone();
    let response = import_source(&mut rt, "src", Some("https://example.invalid/sub"), &fixed);
    assert_eq!(response["ok"], true, "{response}");
    assert_eq!(rt.snapshot().nodes_count, 1);
    let list = call(&mut rt, "xray_routes", json!({"action":"list"}));
    assert_eq!(list[0]["node_id"], old_id);
    assert_eq!(list[0]["enabled"], false);
    assert_eq!(
        rt.compile_xray_config().unwrap().active_node_id,
        Some(old_id)
    );
    drop(rt);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn trims_network_tokens_before_validation_and_compilation() {
    let mut profile = sample();
    let mut rt = MobileRuntime::open_in_memory(Default::default()).unwrap();
    for network in [
        json!("TCP, UDP"),
        json!(" TCP , UDP "),
        json!([" TCP ", " UDP "]),
    ] {
        profile["routing"]["rules"] = json!([{"network":network,"outboundTag":"direct"}]);
        let response = import(&mut rt, &profile);
        assert_eq!(response["ok"], false, "{response}");
        assert!(
            response["error"].to_string().contains("Direct"),
            "{response}"
        );

        profile["routing"]["rules"][0]["outboundTag"] = json!("edge");
        let response = import(&mut rt, &profile);
        assert_eq!(response["ok"], true, "{response}");
        without_local_rules(&mut rt);
        assert_eq!(
            compiled_json(&rt)["routing"]["rules"][0]["network"],
            "tcp,udp"
        );
    }

    for network in [
        json!("tcp, "),
        json!("tcp,other"),
        json!(["udp", " "]),
        json!(["tcp,udp"]),
    ] {
        profile["routing"]["rules"][0]["network"] = network;
        let response = import(&mut rt, &profile);
        assert_eq!(response["ok"], false, "{response}");
    }
}
