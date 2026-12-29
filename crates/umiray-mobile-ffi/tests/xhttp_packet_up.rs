use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use umiray_mobile_ffi::runtime::MobileRuntime;

const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn packet_up_uri(extra: &Value, options: &[(&str, &str)]) -> String {
    let mut uri =
        url::Url::parse("vless://11111111-2222-3333-4444-555555555555@edge.invalid:443").unwrap();
    uri.query_pairs_mut()
        .extend_pairs([
            ("type", "xhttp"),
            ("mode", "packet-up"),
            ("path", "/upload?token=a%2Bb&next=%2Fprobe"),
            ("host", "http.invalid"),
            ("security", "reality"),
            ("sni", "front.invalid"),
            ("fp", "chrome"),
            ("pbk", KEY),
            ("sid", "ab12"),
            ("spx", "/probe?ref=mode%2Btest"),
            ("alpn", "h2,http/1.1"),
        ])
        .append_pair("extra", &extra.to_string())
        .extend_pairs(options.iter().copied());
    uri.into()
}

fn import(rt: &mut MobileRuntime, uri: &str) {
    let args = json!({"expected_revision":rt.snapshot().revision.0,
        "source_id":"xhttp","source_name":"XHTTP","raw_payload":uri});
    let res: Value =
        serde_json::from_str(&rt.dispatch_json("import_subscription", &args.to_string())).unwrap();
    assert_eq!(res["ok"], true, "{res}");
    assert_eq!(res["data"]["nodes_count"], 1);
}

fn assert_packet_up_config(rt: &MobileRuntime, extra: &Value) {
    let compiled = rt.compile_xray_config().unwrap();
    let config: Value = serde_json::from_str(&compiled.config_json).unwrap();
    let outbound = &config["outbounds"][2];
    assert_eq!(outbound["protocol"], "vless");
    assert_eq!(
        outbound["settings"],
        json!({
            "id":"11111111-2222-3333-4444-555555555555",
            "address":"edge.invalid","port":443,"encryption":"none"
        })
    );
    assert_eq!(
        outbound["streamSettings"],
        json!({
            "network":"xhttp",
            "security":"reality",
            "xhttpSettings":{
                "mode":"packet-up","path":"/upload?token=a%2Bb&next=%2Fprobe","host":"http.invalid",
                "extra":extra
            },
            "realitySettings":{
                "serverName":"front.invalid","fingerprint":"chrome","password":KEY,
                "shortId":"ab12","spiderX":"/probe?ref=mode%2Btest"
            }
        })
    );
}

#[test]
fn packet_up_reality_compiles_identically_after_reopening_the_store() {
    let dir = std::env::temp_dir().join(format!(
        "umiray-packet-up-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    let extra = json!({
        "headers":{"X-Test":"packet-up"},
        "scMaxEachPostBytes":"8192-16384",
        "scMinPostsIntervalMs":25,
        "xmux":{"maxConcurrency":"2-4"},
        "downloadSettings":{
            "address":"down.invalid","port":8443,"network":"xhttp","security":"reality",
            "realitySettings":{"serverName":"down-front.invalid","fingerprint":"chrome",
                "publicKey":KEY,"shortId":"beef"},
            "xhttpSettings":{"host":"down-http.invalid","path":"/download?test=1"}
        }
    });
    let mut rt = MobileRuntime::open(&dir, &dir).unwrap();
    import(&mut rt, &packet_up_uri(&extra, &[]));
    assert_packet_up_config(&rt, &extra);
    drop(rt);

    let rt = MobileRuntime::open(&dir, &dir).unwrap();
    assert_packet_up_config(&rt, &extra);
    drop(rt);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn packet_up_with_vision_flow_fails_before_launch() {
    for flow in ["xtls-rprx-vision", "xtls-rprx-vision-udp443"] {
        let mut rt = MobileRuntime::open_in_memory(PathBuf::new()).unwrap();
        import(&mut rt, &packet_up_uri(&json!({}), &[("flow", flow)]));
        let error = rt.compile_xray_config().unwrap_err();
        assert!(
            error.contains("XHTTP") && error.contains("Vision flow"),
            "{error}"
        );
    }
}

#[test]
fn managed_xhttp_validates_download_and_preserves_original_tls_and_http_names() {
    let mut rt = MobileRuntime::open_in_memory(PathBuf::new()).unwrap();
    let extra = json!({"downloadSettings":{
        "address":"BÜCHER.Example.","port":443,"network":"xhttp","security":"tls"
    }});
    import(&mut rt, &packet_up_uri(&extra, &[]));
    let config: Value =
        serde_json::from_str(&rt.compile_xray_config().unwrap().config_json).unwrap();
    let download =
        &config["outbounds"][2]["streamSettings"]["xhttpSettings"]["extra"]["downloadSettings"];
    assert_eq!(download["address"], "xn--bcher-kva.example");
    assert_eq!(download["tlsSettings"]["serverName"], "BÜCHER.Example.");
    assert_eq!(download["xhttpSettings"]["host"], "BÜCHER.Example.");

    let extra = json!({"downloadSettings":{"port":443,"network":"xhttp"}});
    let mut rt = MobileRuntime::open_in_memory(PathBuf::new()).unwrap();
    import(&mut rt, &packet_up_uri(&extra, &[]));
    assert!(rt
        .compile_xray_config()
        .unwrap_err()
        .contains("downloadSettings"));
}

#[test]
fn managed_config_omits_ignored_legacy_mux_and_keeps_original_sni() {
    let mut rt = MobileRuntime::open_in_memory(PathBuf::new()).unwrap();
    let raw = json!({"outbounds":[{
        "type":"vless","tag":"Imported node","server":"BÜCHER.Example.","server_port":443,
        "uuid":"11111111-2222-3333-4444-555555555555",
        "tls":{"enabled":true},"multiplex":{"enabled":true}
    }]});
    import(&mut rt, &raw.to_string());
    let config: Value =
        serde_json::from_str(&rt.compile_xray_config().unwrap().config_json).unwrap();
    let edge = &config["outbounds"][2];
    assert!(edge.get("mux").is_none());
    assert_eq!(edge["settings"]["address"], "xn--bcher-kva.example");
    assert_eq!(
        edge["streamSettings"]["tlsSettings"]["serverName"],
        "BÜCHER.Example."
    );
}
