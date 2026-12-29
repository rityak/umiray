//! Сквозная матрица импорта URI/JSON → `ParsedNode` → `Node` → `compile_xray_config` (S2-3).

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use serde_json::{json, Value};
use std::path::PathBuf;
use umiray_core::domain::{Node, NodeOverride};
use umiray_core::parser::{
    compute_node_fingerprint, parse_android_payload, parse_untrusted_payload,
    reconcile_android_source_nodes, ParseError,
};
use umiray_mobile_ffi::runtime::MobileRuntime;
use umiray_mobile_ffi::xray_config::incompatibility_reason;

const REALITY_PK: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const CERT_PIN_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const CERT_PIN_HEX_ALT: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const CERT_PIN_COLON: &str = "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF";
const WG_PRIV: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
const WG_PUB: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
const WG_PSK: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";

fn new_runtime() -> MobileRuntime {
    MobileRuntime::open_in_memory(PathBuf::new()).expect("open in-memory runtime")
}

fn import_raw(rt: &mut MobileRuntime, source_id: &str, raw_payload: &str) -> Value {
    let args = json!({
        "expected_revision": rt.snapshot().revision.0,
        "source_id": source_id,
        "source_name": source_id,
        "raw_payload": raw_payload,
    });
    serde_json::from_str(&rt.dispatch_json("import_subscription", &args.to_string()))
        .expect("valid dispatch json")
}

fn compile_single_outbound(raw_payload: &str) -> Value {
    let mut rt = new_runtime();
    let res = import_raw(&mut rt, "matrix", raw_payload);
    assert_eq!(res["ok"], true, "import failed: {res}");
    assert_eq!(res["data"]["nodes_count"], 1, "expected 1 node: {res}");
    let compiled = rt.compile_xray_config().expect("compile xray config");
    let config: Value = serde_json::from_str(&compiled.config_json).expect("valid xray json");
    config["outbounds"][2].clone()
}

fn compile_err_from_uri(raw_payload: &str) -> String {
    let mut rt = new_runtime();
    let res = import_raw(&mut rt, "neg", raw_payload);
    assert_eq!(res["ok"], true, "expected import ok before compile rejection: {res}");
    rt.compile_xray_config()
        .expect_err("expected compile_xray_config error")
}

fn build_vless_uri(host: &str, port: u16, params: &[(&str, &str)], name: &str) -> String {
    let base = format!("vless://11111111-2222-3333-4444-555555555555@{host}:{port}");
    let mut url = url::Url::parse(&base).expect("valid base url");
    url.query_pairs_mut().extend_pairs(params.iter().copied());
    url.set_fragment(Some(name));
    url.into()
}

fn node_from_parsed(raw_payload: &str) -> Node {
    let parsed = parse_android_payload(raw_payload).expect("parse_android_payload");
    assert_eq!(parsed.nodes.len(), 1);
    let item = &parsed.nodes[0];
    Node {
        id: "node-check".into(),
        source_id: "src".into(),
        external_key: Some(item.fingerprint.clone()),
        display_name: item.display_name.clone(),
        favorite: false,
        protocol: item.protocol.clone(),
        override_cfg: None,
        dialer_node_id: None,
    }
}

#[test]
fn xhttp_all_modes_compile_losslessly_with_query_path_and_percent_encoding() {
    for mode in ["auto", "stream-one", "packet-up", "stream-up"] {
        let uri = build_vless_uri(
            "edge.example",
            443,
            &[
                ("type", "xhttp"),
                ("mode", mode),
                ("host", "cdn.example"),
                ("path", "/xhttp?ed=2048&k=v&tok=a%2Bb"),
                ("security", "tls"),
                ("sni", "tls.example"),
                ("alpn", "h2,http/1.1"),
                ("fp", "chrome"),
            ],
            &format!("XHTTP-{mode}"),
        );
        let outbound = compile_single_outbound(&uri);
        assert_eq!(outbound["protocol"], "vless");
        assert_eq!(outbound["settings"]["encryption"], "none");
        assert_eq!(outbound["streamSettings"]["network"], "xhttp");
        assert_eq!(outbound["streamSettings"]["security"], "tls");
        assert_eq!(outbound["streamSettings"]["xhttpSettings"]["mode"], mode);
        assert_eq!(
            outbound["streamSettings"]["xhttpSettings"]["host"],
            "cdn.example"
        );
        assert_eq!(
            outbound["streamSettings"]["xhttpSettings"]["path"],
            "/xhttp?ed=2048&k=v&tok=a%2Bb"
        );
        assert_eq!(
            outbound["streamSettings"]["tlsSettings"],
            json!({
                "serverName": "tls.example",
                "fingerprint": "chrome",
                "alpn": ["h2", "http/1.1"],
            })
        );
    }
}

#[test]
fn xhttp_legacy_splithttp_normalizes_to_xhttp() {
    let uri = build_vless_uri(
        "split.example",
        443,
        &[
            ("type", "splithttp"),
            ("mode", "stream-up"),
            ("host", "split-host.example"),
            ("path", "/split?ed=1024"),
            ("security", "tls"),
            ("sni", "split-sni.example"),
        ],
        "LegacySplitHttp",
    );
    let outbound = compile_single_outbound(&uri);
    assert_eq!(outbound["streamSettings"]["network"], "xhttp");
    assert_eq!(
        outbound["streamSettings"]["xhttpSettings"],
        json!({
            "mode": "stream-up",
            "host": "split-host.example",
            "path": "/split?ed=1024",
        })
    );
}

#[test]
fn xhttp_extra_headers_padding_xmux_and_max_post_bytes_preserved() {
    let extra = json!({
        "headers": {
            "X-Custom": "alpha",
            "User-Agent": "UmirayTest/2.0",
        },
        "xPaddingBytes": "100-500",
        "xmux": {
            "maxConcurrency": "2-4",
            "maxConnections": 0,
            "cMaxReuseTimes": "64-128",
        },
        "scMaxEachPostBytes": "32768-65536",
    });
    let extra_str = extra.to_string();
    let uri = build_vless_uri(
        "edge.example",
        443,
        &[
            ("type", "xhttp"),
            ("mode", "packet-up"),
            ("host", "cdn.example"),
            ("path", "/up?v=1"),
            ("extra", &extra_str),
            ("security", "tls"),
            ("sni", "tls.example"),
        ],
        "XHTTP-Extra",
    );
    let outbound = compile_single_outbound(&uri);
    assert_eq!(outbound["streamSettings"]["xhttpSettings"]["extra"], extra);
}

#[test]
fn xhttp_extra_download_settings_with_own_tls_preserved() {
    let extra = json!({
        "downloadSettings": {
            "address": "dl.example",
            "port": 8443,
            "network": "xhttp",
            "security": "tls",
            "tlsSettings": {
                "serverName": "dl-sni.example",
                "alpn": ["h2"],
                "fingerprint": "firefox",
                "pinnedPeerCertSha256": CERT_PIN_HEX,
            },
            "xhttpSettings": {
                "host": "dl-host.example",
                "path": "/dl?part=1",
                "mode": "stream-up",
            },
        }
    });
    let extra_str = extra.to_string();
    let uri = build_vless_uri(
        "up.example",
        443,
        &[
            ("type", "xhttp"),
            ("mode", "packet-up"),
            ("host", "up-host.example"),
            ("path", "/up"),
            ("extra", &extra_str),
            ("security", "tls"),
            ("sni", "up-sni.example"),
        ],
        "XHTTP-DL-TLS",
    );
    let outbound = compile_single_outbound(&uri);
    assert_eq!(
        outbound["streamSettings"]["xhttpSettings"]["extra"]["downloadSettings"],
        extra["downloadSettings"]
    );
}

#[test]
fn xhttp_extra_download_settings_with_own_reality_preserved() {
    let extra = json!({
        "downloadSettings": {
            "address": "dl-r.example",
            "port": 8443,
            "network": "xhttp",
            "security": "reality",
            "realitySettings": {
                "serverName": "front-dl.example",
                "fingerprint": "safari",
                "publicKey": REALITY_PK,
                "shortId": "cafe",
                "spiderX": "/dl-spx",
            },
            "xhttpSettings": {
                "host": "dl-r-host.example",
                "path": "/dl-r?x=2",
            },
        }
    });
    let extra_str = extra.to_string();
    let uri = build_vless_uri(
        "up-r.example",
        443,
        &[
            ("type", "xhttp"),
            ("mode", "packet-up"),
            ("host", "up-r-host.example"),
            ("path", "/up-r"),
            ("extra", &extra_str),
            ("security", "reality"),
            ("sni", "front-up.example"),
            ("fp", "chrome"),
            ("pbk", REALITY_PK),
            ("sid", "beef"),
        ],
        "XHTTP-DL-Reality",
    );
    let outbound = compile_single_outbound(&uri);
    assert_eq!(
        outbound["streamSettings"]["xhttpSettings"]["extra"]["downloadSettings"],
        extra["downloadSettings"]
    );
}

#[test]
fn xhttp_tls_pcs_ech_and_verify_peer_cert_by_name_preserved() {
    let uri = build_vless_uri(
        "tls.example",
        443,
        &[
            ("type", "xhttp"),
            ("mode", "auto"),
            ("security", "tls"),
            ("sni", "sni.example"),
            ("alpn", "h2,h3"),
            ("fp", "randomized"),
            ("pcs", CERT_PIN_HEX),
            ("ech", "ech-config-sample"),
            ("peerVerifyName", "alt.example"),
        ],
        "XHTTP-TLS-Full",
    );
    let outbound = compile_single_outbound(&uri);
    assert_eq!(
        outbound["streamSettings"]["tlsSettings"],
        json!({
            "serverName": "sni.example",
            "alpn": ["h2", "h3"],
            "fingerprint": "randomized",
            "pinnedPeerCertSha256": CERT_PIN_HEX,
            "echConfigList": "ech-config-sample",
            "verifyPeerCertByName": "alt.example",
        })
    );
}

#[test]
fn xhttp_reality_full_fields_preserved() {
    let uri = build_vless_uri(
        "reality.example",
        443,
        &[
            ("type", "xhttp"),
            ("mode", "stream-one"),
            ("host", "r-host.example"),
            ("path", "/r?q=1"),
            ("security", "reality"),
            ("sni", "r-sni.example"),
            ("fp", "chrome"),
            ("pbk", REALITY_PK),
            ("sid", "a1b2c3"),
            ("spx", "/seed?p=1"),
            ("pqv", "mldsa-verify-token"),
        ],
        "XHTTP-Reality",
    );
    let outbound = compile_single_outbound(&uri);
    assert_eq!(outbound["streamSettings"]["security"], "reality");
    assert_eq!(
        outbound["streamSettings"]["realitySettings"],
        json!({
            "serverName": "r-sni.example",
            "fingerprint": "chrome",
            "password": REALITY_PK,
            "shortId": "a1b2c3",
            "spiderX": "/seed?p=1",
            "mldsa65Verify": "mldsa-verify-token",
        })
    );
}

#[test]
fn xhttp_custom_encryption_string_preserved() {
    let enc = "mlkem768x25519plus.native.0rtt.TESTKEY";
    let uri = build_vless_uri(
        "enc.example",
        443,
        &[
            ("type", "xhttp"),
            ("mode", "packet-up"),
            ("encryption", enc),
            ("security", "tls"),
            ("sni", "enc.example"),
        ],
        "XHTTP-Enc",
    );
    let outbound = compile_single_outbound(&uri);
    assert_eq!(outbound["settings"]["encryption"], enc);
}

#[test]
fn xhttp_same_server_port_different_path_or_mode_have_distinct_fingerprints() {
    let uri_base = build_vless_uri(
        "same.example",
        443,
        &[
            ("type", "xhttp"),
            ("mode", "packet-up"),
            ("path", "/one"),
            ("host", "same.example"),
            ("security", "tls"),
            ("sni", "same.example"),
        ],
        "One",
    );
    let uri_diff_path = build_vless_uri(
        "same.example",
        443,
        &[
            ("type", "xhttp"),
            ("mode", "packet-up"),
            ("path", "/two"),
            ("host", "same.example"),
            ("security", "tls"),
            ("sni", "same.example"),
        ],
        "Two",
    );
    let uri_diff_mode = build_vless_uri(
        "same.example",
        443,
        &[
            ("type", "xhttp"),
            ("mode", "stream-up"),
            ("path", "/one"),
            ("host", "same.example"),
            ("security", "tls"),
            ("sni", "same.example"),
        ],
        "Three",
    );
    let payload = format!("{uri_base}\n{uri_diff_path}\n{uri_diff_mode}");
    let parsed = parse_android_payload(&payload).expect("parse 3 xhttp nodes");
    assert_eq!(parsed.nodes.len(), 3);
    assert_ne!(parsed.nodes[0].fingerprint, parsed.nodes[1].fingerprint);
    assert_ne!(parsed.nodes[0].fingerprint, parsed.nodes[2].fingerprint);
    assert_ne!(parsed.nodes[1].fingerprint, parsed.nodes[2].fingerprint);

    let plan = reconcile_android_source_nodes("src", &[], &parsed.nodes, None);
    assert!(plan.is_unambiguous(), "unexpected conflicts: {:?}", plan.conflicts);
    assert_eq!(plan.resulting_nodes.len(), 3);
}

#[test]
fn vless_tcp_reality_with_vision_flow_and_spx_preserved() {
    let uri = build_vless_uri(
        "raw.example",
        443,
        &[
            ("type", "tcp"),
            ("security", "reality"),
            ("flow", "xtls-rprx-vision"),
            ("sni", "front.example"),
            ("fp", "chrome"),
            ("pbk", REALITY_PK),
            ("sid", "0102"),
            ("spx", "/home"),
        ],
        "VLESS-TCP-Vision",
    );
    let outbound = compile_single_outbound(&uri);
    assert_eq!(outbound["protocol"], "vless");
    assert_eq!(outbound["settings"]["flow"], "xtls-rprx-vision");
    assert_eq!(outbound["settings"]["encryption"], "none");
    assert_eq!(outbound["streamSettings"]["network"], "raw");
    assert_eq!(outbound["streamSettings"]["security"], "reality");
    assert_eq!(outbound["streamSettings"]["realitySettings"]["spiderX"], "/home");
}

#[test]
fn vless_ws_tls_preserves_query_path_host_alpn_fp_and_pcs() {
    let uri = build_vless_uri(
        "ws.example",
        443,
        &[
            ("type", "ws"),
            ("path", "/ws?ed=2048&k=v"),
            ("host", "ws-host.example"),
            ("security", "tls"),
            ("sni", "ws-sni.example"),
            ("alpn", "http/1.1"),
            ("fp", "firefox"),
            ("pcs", CERT_PIN_HEX),
        ],
        "VLESS-WS",
    );
    let outbound = compile_single_outbound(&uri);
    assert_eq!(outbound["streamSettings"]["network"], "ws");
    assert_eq!(
        outbound["streamSettings"]["wsSettings"],
        json!({"path": "/ws?ed=2048&k=v", "host": "ws-host.example"})
    );
    assert_eq!(
        outbound["streamSettings"]["tlsSettings"],
        json!({
            "serverName": "ws-sni.example",
            "alpn": ["http/1.1"],
            "fingerprint": "firefox",
            "pinnedPeerCertSha256": CERT_PIN_HEX,
        })
    );
}

#[test]
fn vless_httpupgrade_tls_preserves_query_path_and_host() {
    let uri = build_vless_uri(
        "hu.example",
        443,
        &[
            ("type", "httpupgrade"),
            ("path", "/hu?a=1&b=2"),
            ("host", "hu-host.example"),
            ("security", "tls"),
            ("sni", "hu-sni.example"),
            ("alpn", "http/1.1"),
            ("fp", "edge"),
        ],
        "VLESS-HU",
    );
    let outbound = compile_single_outbound(&uri);
    assert_eq!(outbound["streamSettings"]["network"], "httpupgrade");
    assert_eq!(
        outbound["streamSettings"]["httpupgradeSettings"],
        json!({"path": "/hu?a=1&b=2", "host": "hu-host.example"})
    );
    assert_eq!(outbound["streamSettings"]["tlsSettings"]["fingerprint"], "edge");
}

#[test]
fn vless_grpc_reality_and_tls_preserve_service_authority_and_multimode() {
    let uri_multi = build_vless_uri(
        "grpc.example",
        443,
        &[
            ("type", "grpc"),
            ("serviceName", "svc.multi"),
            ("authority", "auth.example"),
            ("mode", "multi"),
            ("security", "reality"),
            ("sni", "front.example"),
            ("fp", "chrome"),
            ("pbk", REALITY_PK),
            ("sid", "aa"),
            ("spx", "/g"),
        ],
        "VLESS-gRPC-Multi",
    );
    let out_multi = compile_single_outbound(&uri_multi);
    assert_eq!(out_multi["streamSettings"]["network"], "grpc");
    assert_eq!(
        out_multi["streamSettings"]["grpcSettings"],
        json!({
            "serviceName": "svc.multi",
            "authority": "auth.example",
            "multiMode": true,
        })
    );
    assert_eq!(out_multi["streamSettings"]["realitySettings"]["spiderX"], "/g");

    let uri_gun = build_vless_uri(
        "grpc2.example",
        443,
        &[
            ("type", "grpc"),
            ("serviceName", "svc.gun"),
            ("authority", "gun.example"),
            ("mode", "gun"),
            ("security", "tls"),
            ("sni", "grpc2.example"),
            ("alpn", "h2"),
        ],
        "VLESS-gRPC-Gun",
    );
    let out_gun = compile_single_outbound(&uri_gun);
    assert_eq!(
        out_gun["streamSettings"]["grpcSettings"],
        json!({
            "serviceName": "svc.gun",
            "authority": "gun.example",
            "multiMode": false,
        })
    );
}

#[test]
fn vless_non_xhttp_custom_encryption_preserved() {
    let enc = "mlkem768x25519plus.native.0rtt.WSKEY";
    let uri = build_vless_uri(
        "ws-enc.example",
        443,
        &[
            ("type", "ws"),
            ("path", "/ws"),
            ("encryption", enc),
            ("security", "tls"),
            ("sni", "ws-enc.example"),
        ],
        "VLESS-WS-Enc",
    );
    let outbound = compile_single_outbound(&uri);
    assert_eq!(outbound["settings"]["encryption"], enc);
}

#[test]
fn hysteria2_both_schemes_compile_to_xray_hysteria_v2_with_pin_sha256() {
    let pin = CERT_PIN_COLON;
    for scheme in ["hy2", "hysteria2"] {
        let mut url = url::Url::parse(&format!("{scheme}://hy2pass@hy.example:443")).unwrap();
        url.query_pairs_mut().extend_pairs([
            ("sni", "hy-sni.example"),
            ("alpn", "h3"),
            ("fp", "chrome"),
            ("pinSHA256", pin),
        ]);
        url.set_fragment(Some("HY2"));
        let outbound = compile_single_outbound(url.as_str());
        assert_eq!(outbound["protocol"], "hysteria");
        assert_eq!(
            outbound["settings"],
            json!({"address": "hy.example", "port": 443, "version": 2})
        );
        assert_eq!(outbound["streamSettings"]["network"], "hysteria");
        assert_eq!(outbound["streamSettings"]["security"], "tls");
        assert_eq!(
            outbound["streamSettings"]["hysteriaSettings"],
            json!({"version": 2, "auth": "hy2pass"})
        );
        assert_eq!(
            outbound["streamSettings"]["tlsSettings"],
            json!({
                "serverName": "hy-sni.example",
                "alpn": ["h3"],
                "fingerprint": "chrome",
                "pinnedPeerCertSha256": pin,
            })
        );
    }
}

#[test]
fn hysteria2_obfs_mport_hop_interval_and_bandwidth_are_rejected_not_dropped() {
    for params in [
        "sni=hy.example&obfs=salamander&obfs-password=secret",
        "sni=hy.example&obfs=salamander",
        "sni=hy.example&mport=20000-30000",
        "sni=hy.example&hop-interval=30",
        "sni=hy.example&up=50&down=200",
        "sni=hy.example&upmbps=100&downmbps=300",
        "sni=hy.example&realm=corp",
    ] {
        let uri = format!("hy2://hy2pass@hy.example:443?{params}#HY2-Unsupported");
        let err = compile_err_from_uri(&uri);
        assert!(
            err.contains("Hysteria 2"),
            "expected Hysteria 2 rejection for `{params}`, got: {err}"
        );
    }
}

#[test]
fn hysteria2_obfs_none_compiles_cleanly() {
    let outbound = compile_single_outbound(
        "hy2://hy2pass@hy.example:443?sni=hy.example&obfs=none&alpn=h3#HY2-Plain",
    );
    assert_eq!(outbound["protocol"], "hysteria");
    assert_eq!(outbound["settings"]["version"], 2);
}

#[test]
fn wireguard_uri_and_json_preserve_all_fields_for_ipv4() {
    let doc = json!({
        "protocol": "wireguard",
        "tag": "WG-IPv4",
        "settings": {
            "secretKey": WG_PRIV,
            "address": ["10.0.0.2/32", "fd00::2/64"],
            "mtu": 1360,
            "reserved": [11, 22, 33],
            "peers": [{
                "endpoint": "198.51.100.7:51820",
                "publicKey": WG_PUB,
                "preSharedKey": WG_PSK,
                "keepAlive": 25,
                "allowedIPs": ["10.0.0.0/8", "fd00::/8"],
            }],
        }
    });
    let from_json = compile_single_outbound(&doc.to_string());
    let link = format!("wg://{}#WG-Link", URL_SAFE_NO_PAD.encode(doc.to_string()));
    let from_link = compile_single_outbound(&link);

    assert_eq!(from_json["protocol"], "wireguard");
    assert_eq!(from_json["settings"], from_link["settings"]);
    assert_eq!(
        from_json["settings"],
        json!({
            "secretKey": WG_PRIV,
            "noKernelTun": true,
            "address": ["10.0.0.2/32", "fd00::2/64"],
            "mtu": 1360,
            "reserved": [11, 22, 33],
            "peers": [{
                "endpoint": "198.51.100.7:51820",
                "publicKey": WG_PUB,
                "preSharedKey": WG_PSK,
                "keepAlive": 25,
                "allowedIPs": ["10.0.0.0/8", "fd00::/8"],
            }],
        })
    );
}

#[test]
fn wireguard_ipv6_endpoint_stays_bracketed_and_matches_fingerprint() {
    let doc = json!({
        "protocol": "wireguard",
        "tag": "WG-IPv6",
        "settings": {
            "secretKey": WG_PRIV,
            "address": ["10.1.0.2/32", "fd12:3456::2/128"],
            "mtu": 1280,
            "reserved": [1, 2, 3],
            "peers": [{
                "endpoint": "[2001:db8::10]:2408",
                "publicKey": WG_PUB,
                "preSharedKey": WG_PSK,
            }],
        }
    });
    let raw_json = doc.to_string();
    let link = format!("wg://{}#WG-IPv6-URI", URL_SAFE_NO_PAD.encode(&raw_json));
    let p_json = parse_android_payload(&raw_json).unwrap().nodes.remove(0);
    let p_link = parse_android_payload(&link).unwrap().nodes.remove(0);
    assert_eq!(p_json.fingerprint, p_link.fingerprint);

    let outbound = compile_single_outbound(&link);
    assert_eq!(outbound["settings"]["peers"][0]["endpoint"], "[2001:db8::10]:2408");
    assert_eq!(outbound["settings"]["reserved"], json!([1, 2, 3]));
    assert_eq!(outbound["settings"]["mtu"], 1280);
    assert_eq!(
        outbound["settings"]["address"],
        json!(["10.1.0.2/32", "fd12:3456::2/128"])
    );
}

#[test]
fn vmess_ws_httpupgrade_and_grpc_preserve_transport_tls_and_security() {
    let ws = json!({
        "v": "2",
        "ps": "VMess-WS",
        "add": "vm-ws.example",
        "port": "443",
        "id": "22222222-3333-4444-5555-666666666666",
        "aid": "0",
        "scy": "auto",
        "net": "ws",
        "host": "ws-host.example",
        "path": "/vm?ed=2048",
        "tls": "tls",
        "sni": "",
        "alpn": "http/1.1",
        "fp": "chrome",
    });
    let ws_out = compile_single_outbound(&format!("vmess://{}", STANDARD.encode(ws.to_string())));
    assert_eq!(ws_out["protocol"], "vmess");
    assert_eq!(ws_out["settings"]["security"], "auto");
    assert_eq!(
        ws_out["streamSettings"]["wsSettings"],
        json!({"path": "/vm?ed=2048", "host": "ws-host.example"})
    );
    assert_eq!(
        ws_out["streamSettings"]["tlsSettings"],
        json!({"serverName": "ws-host.example", "alpn": ["http/1.1"], "fingerprint": "chrome"})
    );

    let hu = json!({
        "ps": "VMess-HU",
        "add": "vm-hu.example",
        "port": 443,
        "id": "22222222-3333-4444-5555-666666666666",
        "scy": "aes-128-gcm",
        "net": "httpupgrade",
        "host": "hu.example",
        "path": "/hu?x=1",
        "tls": "tls",
        "sni": "hu-sni.example",
        "alpn": "http/1.1",
        "fp": "firefox",
    });
    let hu_out = compile_single_outbound(&format!("vmess://{}", STANDARD.encode(hu.to_string())));
    assert_eq!(hu_out["settings"]["security"], "aes-128-gcm");
    assert_eq!(hu_out["streamSettings"]["network"], "httpupgrade");
    assert_eq!(
        hu_out["streamSettings"]["httpupgradeSettings"],
        json!({"path": "/hu?x=1", "host": "hu.example"})
    );

    let grpc = json!({
        "ps": "VMess-gRPC",
        "add": "vm-g.example",
        "port": 443,
        "id": "22222222-3333-4444-5555-666666666666",
        "scy": "chacha20-poly1305",
        "net": "grpc",
        "host": "grpc-auth.example",
        "path": "vm.service",
        "type": "multi",
        "tls": "tls",
        "sni": "grpc-sni.example",
        "alpn": "h2",
        "fp": "safari",
    });
    let grpc_out = compile_single_outbound(&format!("vmess://{}", STANDARD.encode(grpc.to_string())));
    assert_eq!(grpc_out["settings"]["security"], "chacha20-poly1305");
    assert_eq!(grpc_out["streamSettings"]["network"], "grpc");
    assert_eq!(
        grpc_out["streamSettings"]["grpcSettings"],
        json!({
            "serviceName": "vm.service",
            "authority": "grpc-auth.example",
            "multiMode": true,
        })
    );
}

#[test]
fn trojan_ws_grpc_and_httpupgrade_preserve_all_parameters() {
    let ws = compile_single_outbound(&format!(
        "trojan://trpass@tr.example:443?type=ws&path=%2Ftr%3Fed%3D512&host=tr-h.example&sni=tr-sni.example&alpn=http/1.1&fp=chrome&pcs={CERT_PIN_HEX}#TR-WS"
    ));
    assert_eq!(ws["protocol"], "trojan");
    assert_eq!(ws["settings"]["password"], "trpass");
    assert_eq!(
        ws["streamSettings"]["wsSettings"],
        json!({"path": "/tr?ed=512", "host": "tr-h.example"})
    );
    assert_eq!(ws["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"], CERT_PIN_HEX);

    let grpc = compile_single_outbound(
        "trojan://trpass@tr.example:443?type=grpc&serviceName=tr.svc&authority=tr-auth.example&mode=multi&sni=tr-sni.example&alpn=h2&fp=firefox#TR-gRPC",
    );
    assert_eq!(
        grpc["streamSettings"]["grpcSettings"],
        json!({
            "serviceName": "tr.svc",
            "authority": "tr-auth.example",
            "multiMode": true,
        })
    );

    let hu = compile_single_outbound(
        "trojan://trpass@tr.example:443?type=httpupgrade&path=%2Ftr-hu%3Fa%3D1&host=tr-hu.example&sni=tr-sni.example&alpn=http/1.1&fp=safari#TR-HU",
    );
    assert_eq!(
        hu["streamSettings"]["httpupgradeSettings"],
        json!({"path": "/tr-hu?a=1", "host": "tr-hu.example"})
    );
}

#[test]
fn shadowsocks_sip002_legacy_2022_and_ipv6_compile() {
    let sip002_ui = STANDARD.encode("aes-256-gcm:ss-secret");
    let out1 = compile_single_outbound(&format!("ss://{sip002_ui}@ss.example:8388#SS1"));
    assert_eq!(out1["protocol"], "shadowsocks");
    assert_eq!(
        out1["settings"],
        json!({"address": "ss.example", "port": 8388, "method": "aes-256-gcm", "password": "ss-secret"})
    );

    let ss2022_key = STANDARD.encode([7u8; 16]);
    let ss2022_uri = format!(
        "ss://2022-blake3-aes-128-gcm%3A{}@[2001:db8::2]:8443#SS2022",
        url::form_urlencoded::byte_serialize(ss2022_key.as_bytes()).collect::<String>()
    );
    let out2 = compile_single_outbound(&ss2022_uri);
    assert_eq!(
        out2["settings"],
        json!({
            "address": "2001:db8::2",
            "port": 8443,
            "method": "2022-blake3-aes-128-gcm",
            "password": ss2022_key,
        })
    );
}

#[test]
fn negative_allow_insecure_rejected_across_all_protocols_and_download_settings() {
    let uris = [
        build_vless_uri(
            "x.example",
            443,
            &[("type", "xhttp"), ("mode", "auto"), ("security", "tls"), ("allowInsecure", "1")],
            "XHTTP-Insec",
        ),
        build_vless_uri(
            "t.example",
            443,
            &[("type", "tcp"), ("security", "tls"), ("allowInsecure", "1")],
            "TCP-Insec",
        ),
        build_vless_uri(
            "w.example",
            443,
            &[("type", "ws"), ("security", "tls"), ("insecure", "1")],
            "WS-Insec",
        ),
        "trojan://pw@tr.example:443?sni=tr.example&allowInsecure=1#TR-Insec".into(),
        "hy2://pw@hy.example:443?sni=hy.example&insecure=1#HY2-Insec".into(),
        "hysteria2://pw@hy.example:443?sni=hy.example&allowInsecure=1#Hysteria2-Insec".into(),
        format!(
            "vmess://{}",
            STANDARD.encode(
                json!({
                    "add": "vm.example",
                    "port": 443,
                    "id": "22222222-3333-4444-5555-666666666666",
                    "tls": "tls",
                    "allowInsecure": true,
                })
                .to_string()
            )
        ),
    ];
    for uri in uris {
        let err = compile_err_from_uri(&uri);
        assert!(
            err.contains("сертификата TLS"),
            "expected TLS verification error for `{uri}`, got: {err}"
        );
    }

    let extra_dl_insecure = json!({
        "downloadSettings": {
            "address": "dl.example",
            "port": 443,
            "network": "xhttp",
            "security": "tls",
            "tlsSettings": {"allowInsecure": true},
        }
    })
    .to_string();
    let dl_uri = build_vless_uri(
        "up.example",
        443,
        &[
            ("type", "xhttp"),
            ("mode", "packet-up"),
            ("security", "tls"),
            ("extra", &extra_dl_insecure),
        ],
        "XHTTP-DL-Insec",
    );
    let err = compile_err_from_uri(&dl_uri);
    assert!(err.contains("сертификата TLS"), "unexpected error: {err}");
}

#[test]
fn negative_vless_xhttp_encryption_none_with_vision_flow_rejected() {
    for flow in ["xtls-rprx-vision", "xtls-rprx-vision-udp443"] {
        let uri = build_vless_uri(
            "x.example",
            443,
            &[
                ("type", "xhttp"),
                ("mode", "auto"),
                ("encryption", "none"),
                ("flow", flow),
                ("security", "reality"),
                ("sni", "front.example"),
                ("pbk", REALITY_PK),
                ("sid", "01"),
            ],
            "XHTTP-Vision",
        );
        let err = compile_err_from_uri(&uri);
        assert!(
            err.contains("XHTTP") && err.contains("Vision flow"),
            "unexpected error for {flow}: {err}"
        );
    }
}

#[test]
fn negative_tuic_is_explicitly_incompatible_with_android_xray() {
    let uri = "tuic://11111111-2222-3333-4444-555555555555:secret@tuic.example:443?sni=tuic.example&alpn=h3#TUIC";
    let node = node_from_parsed(uri);
    let reason = incompatibility_reason(&node).expect("TUIC must be incompatible");
    assert!(reason.contains("TUIC"), "unexpected reason: {reason}");
    let err = compile_err_from_uri(uri);
    assert!(err.contains("TUIC"), "unexpected compile error: {err}");
}

#[test]
fn negative_xhttp_malformed_extra_and_unsupported_mode_rejected() {
    let bad_json = build_vless_uri(
        "x.example",
        443,
        &[("type", "xhttp"), ("mode", "auto"), ("extra", "{bad"), ("security", "tls")],
        "BadJson",
    );
    assert_eq!(parse_android_payload(&bad_json), Err(ParseError::NoSupportedNodes));

    let non_object = build_vless_uri(
        "x.example",
        443,
        &[("type", "xhttp"), ("mode", "auto"), ("extra", "[]"), ("security", "tls")],
        "NonObj",
    );
    assert_eq!(parse_android_payload(&non_object), Err(ParseError::NoSupportedNodes));

    let bad_mode = build_vless_uri(
        "x.example",
        443,
        &[("type", "xhttp"), ("mode", "bogus-mode"), ("security", "tls")],
        "BadMode",
    );
    assert_eq!(parse_android_payload(&bad_mode), Err(ParseError::NoSupportedNodes));

    let dup_case_key = build_vless_uri(
        "x.example",
        443,
        &[
            ("type", "xhttp"),
            ("mode", "auto"),
            ("extra", r#"{"headers":{"X-A":"1","x-a":"2"}}"#),
            ("security", "tls"),
        ],
        "DupKey",
    );
    assert_eq!(parse_android_payload(&dup_case_key), Err(ParseError::NoSupportedNodes));

    let unknown_extra_key = build_vless_uri(
        "x.example",
        443,
        &[
            ("type", "xhttp"),
            ("mode", "auto"),
            ("extra", r#"{"unknownXhttpOption":true}"#),
            ("security", "tls"),
        ],
        "UnknownExtra",
    );
    let err = compile_err_from_uri(&unknown_extra_key);
    assert!(err.contains("неподдерживаемые параметры"), "unexpected error: {err}");

    let stream_one_dl = build_vless_uri(
        "x.example",
        443,
        &[
            ("type", "xhttp"),
            ("mode", "stream-one"),
            (
                "extra",
                r#"{"downloadSettings":{"address":"dl.example","port":443,"network":"xhttp","security":"tls"}}"#,
            ),
            ("security", "tls"),
        ],
        "StreamOneDl",
    );
    let err = compile_err_from_uri(&stream_one_dl);
    assert!(err.contains("downloadSettings"), "unexpected error: {err}");
}

#[test]
fn negative_vmess_alter_id_ss_plugin_tcp_header_and_grpc_mode_rejected() {
    let vmess_aid = format!(
        "vmess://{}",
        STANDARD.encode(
            json!({
                "add": "vm.example",
                "port": 443,
                "id": "22222222-3333-4444-5555-666666666666",
                "aid": 64,
                "tls": "tls",
            })
            .to_string()
        )
    );
    assert!(compile_err_from_uri(&vmess_aid).contains("alterId"));

    let ss_plugin = format!(
        "ss://{}@ss.example:8388?plugin=v2ray-plugin%3Btls#SS-Plugin",
        STANDARD.encode("aes-256-gcm:pw")
    );
    assert!(compile_err_from_uri(&ss_plugin).contains("плагин Shadowsocks"));

    let tcp_http = build_vless_uri(
        "raw.example",
        443,
        &[("type", "tcp"), ("headerType", "http"), ("security", "tls")],
        "TCP-HTTP",
    );
    assert!(compile_err_from_uri(&tcp_http).contains("RAW"));

    let bad_grpc_mode = build_vless_uri(
        "g.example",
        443,
        &[("type", "grpc"), ("mode", "invalid"), ("security", "tls")],
        "gRPC-BadMode",
    );
    assert!(compile_err_from_uri(&bad_grpc_mode).contains("gRPC"));
}

#[test]
fn negative_nested_xhttp_download_settings_rejected() {
    let nested = json!({
        "downloadSettings": {
            "address": "dl1.example",
            "port": 443,
            "network": "xhttp",
            "security": "tls",
            "xhttpSettings": {
                "extra": {
                    "downloadSettings": {
                        "address": "dl2.example",
                        "port": 443,
                        "network": "xhttp",
                        "security": "tls",
                    }
                }
            }
        }
    })
    .to_string();
    let uri = build_vless_uri(
        "up.example",
        443,
        &[
            ("type", "xhttp"),
            ("mode", "packet-up"),
            ("security", "tls"),
            ("extra", &nested),
        ],
        "NestedDl",
    );
    let err = compile_err_from_uri(&uri);
    assert!(err.contains("downloadSettings"), "unexpected error: {err}");
}

#[test]
fn negative_conflicting_allow_insecure_and_tls_params_on_non_tls_rejected() {
    let conflict = "hy2://pw@hy.example:443?sni=hy.example&allowInsecure=1&insecure=0#Conflict";
    assert_eq!(
        parse_android_payload(conflict),
        Err(ParseError::NoSupportedNodes)
    );
    let spx_on_tls = build_vless_uri(
        "t.example",
        443,
        &[("type", "tcp"), ("security", "tls"), ("spx", "/bad")],
        "SpxOnTls",
    );
    assert_eq!(
        parse_android_payload(&spx_on_tls),
        Err(ParseError::NoSupportedNodes)
    );
    let pcs_on_reality = build_vless_uri(
        "r.example",
        443,
        &[
            ("type", "tcp"),
            ("security", "reality"),
            ("pbk", REALITY_PK),
            ("pcs", "deadbeef"),
        ],
        "PcsOnReality",
    );
    assert_eq!(
        parse_android_payload(&pcs_on_reality),
        Err(ParseError::NoSupportedNodes)
    );
}

#[test]
fn negative_xhttp_vision_rejected_for_none_only_and_custom_encryption_accepted() {
    let uri_with_enc = build_vless_uri(
        "x-enc.example",
        443,
        &[
            ("type", "xhttp"),
            ("mode", "packet-up"),
            ("encryption", "mlkem768x25519plus.native.0rtt.TEST"),
            ("flow", "xtls-rprx-vision"),
            ("security", "tls"),
            ("sni", "x-enc.example"),
        ],
        "XHTTP-CustomEnc-Flow",
    );
    let outbound = compile_single_outbound(&uri_with_enc);
    assert_eq!(
        outbound["settings"]["encryption"],
        "mlkem768x25519plus.native.0rtt.TEST"
    );
    assert_eq!(outbound["settings"]["flow"], "xtls-rprx-vision");
}

#[test]
fn ss_plugin_stored_in_secrets_not_extra_and_legacy_extra_plugin_rejected() {
    let ss_plugin = format!(
        "ss://{}@ss.example:8388?plugin=v2ray-plugin%3Btls%3Btoken%3Dsuper-secret-tok#SS-Plugin-Secret",
        STANDARD.encode("aes-256-gcm:pw")
    );
    let node = node_from_parsed(&ss_plugin);
    assert!(!node.protocol.extra.contains_key("plugin"));
    assert_eq!(
        node.protocol.extra.get("has_plugin").map(String::as_str),
        Some("true")
    );
    assert!(
        node.protocol
            .extra
            .values()
            .all(|v| !v.contains("super-secret-tok")),
        "secret leaked into extra: {:?}",
        node.protocol.extra
    );
    assert_eq!(
        node.protocol.secrets.get("ss_plugin").map(String::as_str),
        Some("v2ray-plugin;tls;token=super-secret-tok")
    );
    assert!(compile_err_from_uri(&ss_plugin).contains("плагин Shadowsocks"));

    // Legacy stored node with only extra["plugin"] must still be rejected.
    let mut legacy = node_from_parsed(&format!(
        "ss://{}@ss.example:8388#SS-Legacy",
        STANDARD.encode("aes-256-gcm:pw")
    ));
    legacy.protocol.extra.insert("plugin".into(), "obfs-local".into());
    assert!(
        incompatibility_reason(&legacy).is_some_and(|r| r.contains("плагин Shadowsocks"))
    );
}

#[test]
fn xhttp_pin_sha256_synonym_preserved_and_conflicts_rejected() {
    let uri_pin_only = build_vless_uri(
        "pin.example",
        443,
        &[
            ("type", "xhttp"),
            ("mode", "auto"),
            ("security", "tls"),
            ("sni", "pin.example"),
            ("pinSHA256", CERT_PIN_HEX),
        ],
        "XHTTP-PinSHA256",
    );
    let parsed_pin = parse_android_payload(&uri_pin_only).expect("parse xhttp pinSHA256");
    assert!(!parsed_pin.nodes[0].protocol.secrets.contains_key("xray_uri_query"));
    let out_pin = compile_single_outbound(&uri_pin_only);
    assert_eq!(
        out_pin["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"],
        CERT_PIN_HEX
    );

    let uri_matching = build_vless_uri(
        "pin.example",
        443,
        &[
            ("type", "xhttp"),
            ("mode", "auto"),
            ("security", "tls"),
            ("sni", "pin.example"),
            ("pcs", CERT_PIN_HEX),
            ("pinSHA256", CERT_PIN_HEX),
        ],
        "XHTTP-Pin-Match",
    );
    let out_match = compile_single_outbound(&uri_matching);
    assert_eq!(
        out_match["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"],
        CERT_PIN_HEX
    );

    let uri_empty_pcs = build_vless_uri(
        "pin.example",
        443,
        &[
            ("type", "xhttp"),
            ("mode", "auto"),
            ("security", "tls"),
            ("sni", "pin.example"),
            ("pcs", ""),
            ("pinSHA256", CERT_PIN_HEX),
        ],
        "XHTTP-Pin-EmptyPcs",
    );
    let out_empty = compile_single_outbound(&uri_empty_pcs);
    assert_eq!(
        out_empty["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"],
        CERT_PIN_HEX
    );

    let uri_conflict = build_vless_uri(
        "pin.example",
        443,
        &[
            ("type", "xhttp"),
            ("mode", "auto"),
            ("security", "tls"),
            ("sni", "pin.example"),
            ("pcs", CERT_PIN_HEX),
            ("pinSHA256", CERT_PIN_HEX_ALT),
        ],
        "XHTTP-Pin-Conflict",
    );
    assert_eq!(
        parse_android_payload(&uri_conflict),
        Err(ParseError::NoSupportedNodes)
    );
}

#[test]
fn empty_insecure_allow_insecure_and_encryption_params_do_not_break_import() {
    let vless_tcp = build_vless_uri(
        "emp.example",
        443,
        &[
            ("type", "tcp"),
            ("security", "tls"),
            ("sni", "emp.example"),
            ("insecure", ""),
            ("allowInsecure", ""),
            ("encryption", ""),
        ],
        "VLESS-Empty",
    );
    let vless_xhttp = build_vless_uri(
        "emp-x.example",
        443,
        &[
            ("type", "xhttp"),
            ("mode", "auto"),
            ("security", "tls"),
            ("sni", "emp-x.example"),
            ("insecure", ""),
            ("allowInsecure", ""),
            ("encryption", ""),
        ],
        "VLESS-XHTTP-Empty",
    );
    let trojan = "trojan://pw@tr.example:443?sni=tr.example&insecure=&allowInsecure=#TR-Empty";
    let hy2 = "hy2://pw@hy.example:443?sni=hy.example&insecure=&allowInsecure=#HY2-Empty";
    let vmess = format!(
        "vmess://{}",
        STANDARD.encode(
            json!({
                "add": "vm.example",
                "port": 443,
                "id": "22222222-3333-4444-5555-666666666666",
                "tls": "tls",
                "sni": "vm.example",
                "allowInsecure": "",
                "insecure": "",
            })
            .to_string()
        )
    );

    for uri in [&vless_tcp, &vless_xhttp, &trojan.to_string(), &hy2.to_string(), &vmess] {
        let desktop = parse_untrusted_payload(uri).expect("desktop import must succeed");
        assert_eq!(desktop.nodes.len(), 1, "desktop failed for {uri}");
        let android = parse_android_payload(uri).expect("android import must succeed");
        assert_eq!(android.nodes.len(), 1, "android failed for {uri}");
        let _ = compile_single_outbound(uri);
    }

    // Empty alias must not mask a non-empty allowInsecure=1.
    let masked = build_vless_uri(
        "emp.example",
        443,
        &[
            ("type", "tcp"),
            ("security", "tls"),
            ("allowInsecure", ""),
            ("insecure", "1"),
        ],
        "Masked",
    );
    assert!(compile_err_from_uri(&masked).contains("сертификата TLS"));

    // Non-empty invalid boolean still rejected.
    let invalid = build_vless_uri(
        "emp.example",
        443,
        &[("type", "tcp"), ("security", "tls"), ("allowInsecure", "maybe")],
        "Invalid",
    );
    assert_eq!(parse_untrusted_payload(&invalid), Err(ParseError::NoSupportedNodes));
}

#[test]
fn xhttp_reality_accepts_false_insecure_and_vless_tls_ignores_template_spx_slash() {
    for (k, v) in [("insecure", "0"), ("allowInsecure", "false")] {
        let uri = build_vless_uri(
            "r-x.example",
            443,
            &[
                ("type", "xhttp"),
                ("mode", "auto"),
                ("security", "reality"),
                ("sni", "front.example"),
                ("pbk", REALITY_PK),
                ("sid", "aa"),
                (k, v),
            ],
            "XHTTP-Reality-False",
        );
        let parsed = parse_android_payload(&uri).expect("parse reality xhttp with false insecure");
        assert!(!parsed.nodes[0].protocol.secrets.contains_key("xray_tls"));
        let out = compile_single_outbound(&uri);
        assert_eq!(out["streamSettings"]["security"], "reality");
        assert!(out["streamSettings"].get("tlsSettings").is_none());
    }

    let uri_reality_true = build_vless_uri(
        "r-x.example",
        443,
        &[
            ("type", "xhttp"),
            ("mode", "auto"),
            ("security", "reality"),
            ("sni", "front.example"),
            ("pbk", REALITY_PK),
            ("insecure", "1"),
        ],
        "XHTTP-Reality-True",
    );
    assert_eq!(
        parse_android_payload(&uri_reality_true),
        Err(ParseError::NoSupportedNodes)
    );

    let vless_tcp_spx_slash = build_vless_uri(
        "tls-spx.example",
        443,
        &[
            ("type", "tcp"),
            ("security", "tls"),
            ("sni", "tls-spx.example"),
            ("spx", "/"),
        ],
        "VLESS-TCP-TLS-SpxSlash",
    );
    let tcp_node = node_from_parsed(&vless_tcp_spx_slash);
    assert!(!tcp_node.protocol.extra.contains_key("spider_x"));
    assert_eq!(
        compile_single_outbound(&vless_tcp_spx_slash)["streamSettings"]["security"],
        "tls"
    );

    let vless_xhttp_spx_slash = build_vless_uri(
        "tls-xspx.example",
        443,
        &[
            ("type", "xhttp"),
            ("mode", "auto"),
            ("security", "tls"),
            ("sni", "tls-xspx.example"),
            ("spx", "/"),
        ],
        "VLESS-XHTTP-TLS-SpxSlash",
    );
    let xhttp_parsed = parse_android_payload(&vless_xhttp_spx_slash).expect("xhttp tls spx=/");
    assert!(!xhttp_parsed.nodes[0].protocol.secrets.contains_key("xray_reality"));
    assert!(!xhttp_parsed.nodes[0].protocol.secrets.contains_key("xray_uri_query"));
    assert_eq!(
        compile_single_outbound(&vless_xhttp_spx_slash)["streamSettings"]["security"],
        "tls"
    );
}

#[test]
fn fingerprint_stability_and_legacy_non_xhttp_reconciliation() {
    use umiray_core::parser::{reconcile_source_nodes, ParsedNode};

    // 1. Adding vless_encryption / vmess_security / ss_plugin keeps fingerprints stable on both
    // desktop (reconcile_source_nodes) and Android (reconcile_android_source_nodes).
    let vless_no_enc = build_vless_uri(
        "fp.example",
        443,
        &[("type", "tcp"), ("security", "tls"), ("sni", "fp.example")],
        "V1",
    );
    let vless_enc_none = build_vless_uri(
        "fp.example",
        443,
        &[
            ("type", "tcp"),
            ("security", "tls"),
            ("sni", "fp.example"),
            ("encryption", "none"),
        ],
        "V1",
    );
    let vless_custom = build_vless_uri(
        "fp.example",
        443,
        &[
            ("type", "tcp"),
            ("security", "tls"),
            ("sni", "fp.example"),
            ("encryption", "mlkem768x25519plus.native.0rtt.KEY"),
        ],
        "V1-Enc",
    );
    let p1 = parse_android_payload(&vless_no_enc).unwrap().nodes.remove(0);
    let p2 = parse_android_payload(&vless_enc_none).unwrap().nodes.remove(0);
    let p_custom = parse_android_payload(&vless_custom).unwrap().nodes.remove(0);
    assert_eq!(p1.fingerprint, p2.fingerprint);
    assert_eq!(p1.fingerprint, p_custom.fingerprint);

    let vmess_no_scy = format!(
        "vmess://{}",
        STANDARD.encode(
            json!({
                "add": "vm-fp.example",
                "port": 443,
                "id": "22222222-3333-4444-5555-666666666666",
                "tls": "tls",
                "sni": "vm-fp.example",
            })
            .to_string()
        )
    );
    let vmess_aes = format!(
        "vmess://{}",
        STANDARD.encode(
            json!({
                "add": "vm-fp.example",
                "port": 443,
                "id": "22222222-3333-4444-5555-666666666666",
                "tls": "tls",
                "sni": "vm-fp.example",
                "scy": "aes-128-gcm",
            })
            .to_string()
        )
    );
    let vm1 = parse_android_payload(&vmess_no_scy).unwrap().nodes.remove(0);
    let vm_aes = parse_android_payload(&vmess_aes).unwrap().nodes.remove(0);
    assert_eq!(vm1.fingerprint, vm_aes.fingerprint);

    let ss_plain = format!(
        "ss://{}@ss.example:8388#SS-Plain",
        STANDARD.encode("aes-256-gcm:pw")
    );
    let ss_with_plugin = format!(
        "ss://{}@ss.example:8388?plugin=v2ray-plugin%3Btls#SS-Plugin",
        STANDARD.encode("aes-256-gcm:pw")
    );
    let sp = parse_android_payload(&ss_plain).unwrap().nodes.remove(0);
    let spp = parse_android_payload(&ss_with_plugin).unwrap().nodes.remove(0);
    assert_eq!(sp.fingerprint, spp.fingerprint);

    // 2. Legacy VMess node stored with sni=None (from old empty "sni":"" bug) migrates cleanly
    // to sni=Some(host) on BOTH desktop and Android, and consecutive updates never collide IDs.
    let vmess_empty_sni = format!(
        "vmess://{}",
        STANDARD.encode(
            json!({
                "add": "vm-sni.example",
                "port": 443,
                "id": "33333333-4444-5555-6666-777777777777",
                "net": "ws",
                "host": "cdn.vm-sni.example",
                "path": "/ws",
                "tls": "tls",
                "sni": "",
            })
            .to_string()
        )
    );
    let parsed_new_sni = parse_android_payload(&vmess_empty_sni).unwrap().nodes.remove(0);
    assert_eq!(
        parsed_new_sni.protocol.sni.as_deref(),
        Some("cdn.vm-sni.example")
    );

    let mut old_proto = parsed_new_sni.protocol.clone();
    old_proto.sni = None;
    let old_fp = compute_node_fingerprint(&old_proto);
    assert_ne!(old_fp, parsed_new_sni.fingerprint);
    let old_id = format!("node-src-{}", &old_fp[..12]);
    let existing_legacy_vmess = vec![Node {
        id: old_id.clone(),
        source_id: "src".into(),
        external_key: Some(old_fp.clone()),
        display_name: "VM-Legacy-EmptySNI".into(),
        favorite: true,
        protocol: old_proto.clone(),
        override_cfg: Some(NodeOverride {
            mtu: Some(1380),
            ..NodeOverride::default()
        }),
        dialer_node_id: None,
    }];

    // Desktop reconcile_source_nodes preserves ID, favorite and override.
    let migrated = reconcile_source_nodes(
        "src",
        &existing_legacy_vmess,
        std::slice::from_ref(&parsed_new_sni),
        Some(&old_id),
    );
    assert!(migrated.is_unambiguous(), "{:?}", migrated.conflicts);
    assert!(!migrated.active_node_missing);
    assert_eq!(migrated.resulting_nodes[0].id, old_id);
    assert!(migrated.resulting_nodes[0].favorite);
    assert_eq!(
        migrated.resulting_nodes[0].external_key.as_deref(),
        Some(parsed_new_sni.fingerprint.as_str())
    );

    // Consecutive update: subscription now contains BOTH the migrated node (with sni=cdn...) AND
    // a new node whose fingerprint starts with old_fp[..12] (simulated via old_proto without TLS):
    // IDs MUST remain strictly unique (no collision on old_id!).
    let second_incoming = ParsedNode {
        display_name: "VM-NoSNI-New".into(),
        protocol: old_proto,
        fingerprint: old_fp,
    };
    let next_update = reconcile_source_nodes(
        "src",
        &migrated.resulting_nodes,
        &[second_incoming, parsed_new_sni],
        Some(&old_id),
    );
    assert!(next_update.is_unambiguous(), "{:?}", next_update.conflicts);
    assert_eq!(next_update.resulting_nodes.len(), 2);
    let unique_ids: std::collections::BTreeSet<&str> = next_update
        .resulting_nodes
        .iter()
        .map(|n| n.id.as_str())
        .collect();
    assert_eq!(
        unique_ids.len(),
        2,
        "ID collision after consecutive update: {:?}",
        next_update.resulting_nodes.iter().map(|n| &n.id).collect::<Vec<_>>()
    );
}

#[test]
fn shadowsocks_sip002_with_trailing_slash_parses_port_and_plugin() {
    let ui = STANDARD.encode("aes-256-gcm:ss-secret");
    let out = compile_single_outbound(&format!("ss://{ui}@ss.example:8388/#SS-Slash"));
    assert_eq!(
        out["settings"],
        json!({"address": "ss.example", "port": 8388, "method": "aes-256-gcm", "password": "ss-secret"})
    );

    let out_ipv6 = compile_single_outbound(&format!("ss://{ui}@[2001:db8::2]:8388/#SS-IPv6-Slash"));
    assert_eq!(
        out_ipv6["settings"],
        json!({"address": "2001:db8::2", "port": 8388, "method": "aes-256-gcm", "password": "ss-secret"})
    );

    let with_plugin = format!("ss://{ui}@ss.example:8388/?plugin=v2ray-plugin%3Btls#SS-Slash-Plugin");
    let node = node_from_parsed(&with_plugin);
    assert_eq!(node.protocol.port, 8388);
    assert_eq!(
        node.protocol.secrets.get("ss_plugin").map(String::as_str),
        Some("v2ray-plugin;tls")
    );
    assert_eq!(
        node.protocol.extra.get("has_plugin").map(String::as_str),
        Some("true")
    );
    assert!(compile_err_from_uri(&with_plugin).contains("плагин Shadowsocks"));
}

#[test]
fn hysteria2_empty_alias_does_not_hide_fallback_param() {
    let cases = [
        ("sni=hy.example&upmbps=&up=50", "up_mbps", "50"),
        ("sni=hy.example&downmbps=&down=100", "down_mbps", "100"),
        ("sni=hy.example&hop-interval=&hop_interval=30", "hop_interval", "30"),
    ];
    for (params, extra_key, expected) in cases {
        let uri = format!("hy2://hy2pass@hy.example:443?{params}#HY2-Alias");
        let node = node_from_parsed(&uri);
        assert_eq!(
            node.protocol.extra.get(extra_key).map(String::as_str),
            Some(expected),
            "expected {extra_key}={expected} for `{params}`"
        );
        let err = compile_err_from_uri(&uri);
        assert!(
            err.contains("Hysteria 2"),
            "expected Hysteria 2 rejection for `{params}`, got: {err}"
        );
    }
}
