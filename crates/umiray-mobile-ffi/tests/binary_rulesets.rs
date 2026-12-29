use serde_json::{json, Value};
use std::{fs, path::PathBuf, time::UNIX_EPOCH};
use umiray_core::compiler::ruleset::RuleSetCatalog;
use umiray_core::verify::sha256_hex;
use umiray_mobile_ffi::runtime::MobileRuntime;

const MANIFEST: &str = "rulesets.manifest.json";
const BINARY_ASSETS: [(&str, &[u8]); 2] = [
    ("geosite.dat", b"test geosite asset"),
    ("geoip.dat", b"test geoip asset"),
];
const ADBLOCK: &str = "geosite:category-ads-all";
const MANAGED_NODE: &str =
    "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=none#Managed";

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "umiray-binary-rulesets-{}-{}",
            std::process::id(),
            UNIX_EPOCH.elapsed().unwrap().as_nanos(),
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn with_binary_rulesets() -> Self {
        let dir = Self::new();
        dir.write_manifest(&manifest());
        for (file, bytes) in BINARY_ASSETS {
            fs::write(dir.0.join(file), bytes).unwrap();
        }
        dir
    }

    fn write_manifest(&self, manifest: &Value) {
        fs::write(self.0.join(MANIFEST), manifest.to_string()).unwrap();
    }

    fn write_legacy_rulesets(&self) {
        for spec in RuleSetCatalog::default().iter() {
            let ruleset = if spec.id.starts_with("geoip:") {
                json!({"ip": ["203.0.113.0/24"]})
            } else {
                json!({"domain": ["domain:legacy.example"]})
            };
            fs::write(
                self.0.join(format!("{}.json", spec.id)),
                ruleset.to_string(),
            )
            .unwrap();
        }
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn manifest() -> Value {
    let files: serde_json::Map<String, Value> = BINARY_ASSETS
        .into_iter()
        .map(|(file, bytes)| (file.to_owned(), json!(sha256_hex(bytes))))
        .collect();
    let tags: serde_json::Map<String, Value> = RuleSetCatalog::default()
        .iter()
        .map(|spec| {
            let (kind, tag) = spec.id.split_once(':').unwrap();
            let entry = match spec.id.as_str() {
                ADBLOCK => json!({"domains": 207_482, "geosite": tag, "ips": 0}),
                "qd:messengers" => json!({
                    "domains": 74, "geosite": "qd-messengers", "ips": 17, "geoip": "qd-messengers"
                }),
                _ if kind == "geoip" => json!({"domains": 0, "ips": 1, "geoip": tag}),
                _ if kind == "qd" => {
                    json!({"domains": 1, "geosite": format!("qd-{tag}"), "ips": 0})
                }
                _ => json!({"domains": 1, "geosite": tag, "ips": 0}),
            };
            (spec.id.clone(), entry)
        })
        .collect();
    json!({
        "version": 4,
        "serial": 1,
        "inputs_sha256": "0".repeat(64),
        "files": files,
        "tags": tags,
    })
}

fn provider_profile() -> Value {
    json!({
        "remarks": "Provider",
        "outbounds": [
            {"tag": "edge", "protocol": "vless", "settings": {
                "address": "192.0.2.1", "port": 443, "id": "11111111-2222-3333-4444-555555555555"
            }},
            {"tag": "provider-direct", "protocol": "freedom"},
        ],
        "routing": {"rules": [
            {"domain": ["full:provider.example"], "outboundTag": "provider-direct"},
            {"network": "tcp,udp", "outboundTag": "edge"},
        ]},
    })
}

fn import(rt: &mut MobileRuntime, payload: &str) -> Value {
    let args = json!({
        "expected_revision": rt.snapshot().revision.0, "source_id": "test", "source_name": "Test",
        "raw_payload": payload,
    });
    serde_json::from_str(&rt.dispatch_json("import_subscription", &args.to_string())).unwrap()
}

fn set_routing(rt: &mut MobileRuntime, routing: Value) {
    let args = json!({"expected_revision": rt.snapshot().revision.0, "routing": routing});
    let result: Value =
        serde_json::from_str(&rt.dispatch_json("set_mobile_routing", &args.to_string())).unwrap();
    assert_eq!(result["ok"], true, "{result}");
}

fn managed_runtime(dir: &TestDir) -> MobileRuntime {
    let mut rt = MobileRuntime::open_in_memory(dir.0.clone()).unwrap();
    let result = import(&mut rt, MANAGED_NODE);
    assert_eq!(result["ok"], true, "{result}");
    rt
}

fn adblock_rule() -> Value {
    json!({"type": "field", "domain": [ADBLOCK], "outboundTag": "umiray.block",
           "ruleTag": "umiray.adblock"})
}

fn direct_rule(field: &str, value: &str) -> Value {
    json!({"type": "field", (field): [value], "outboundTag": "umiray.direct"})
}

#[test]
fn managed_config_uses_native_binary_ruleset_references() {
    let dir = TestDir::with_binary_rulesets();
    let mut rt = managed_runtime(&dir);
    set_routing(
        &mut rt,
        json!({"adblock": true, "lan_direct": false, "ru_direct": true,
               "categories": {"messengers": "direct"}}),
    );

    let result = rt.compile_xray_config().unwrap();
    assert!(!result.full_profile);
    assert!(result.rulesets_materialized);
    assert!(result.config_json.len() < 32_768);
    let config: Value = serde_json::from_str(&result.config_json).unwrap();
    let rules = config["routing"]["rules"].as_array().unwrap();
    assert_eq!(config["umiray_local_rule_count"], 5);
    assert_eq!(
        rules[..5],
        [
            adblock_rule(),
            direct_rule("domain", "geosite:qd-messengers"),
            direct_rule("ip", "geoip:qd-messengers"),
            direct_rule("domain", "geosite:ru"),
            direct_rule("ip", "geoip:ru"),
        ]
    );
}

#[test]
fn full_profile_compiles_local_binary_rules_before_provider_rules() {
    let dir = TestDir::with_binary_rulesets();
    let mut rt = MobileRuntime::open_in_memory(dir.0.clone()).unwrap();
    let imported = import(&mut rt, &provider_profile().to_string());
    assert_eq!(imported["ok"], true, "{imported}");
    set_routing(
        &mut rt,
        json!({"adblock": true, "lan_direct": false, "ru_direct": true,
               "site_rules": [{"pattern": "local.example", "match_type": "domain_suffix", "action": "direct"}]}),
    );

    let result = rt.compile_xray_config().unwrap();
    assert!(result.full_profile);
    assert!(result.rulesets_materialized);
    assert!(result.config_json.len() < 32_768);
    let config: Value = serde_json::from_str(&result.config_json).unwrap();
    let rules = config["routing"]["rules"].as_array().unwrap();
    assert_eq!(config["umiray_local_rule_count"], 4);
    assert_eq!(
        rules[..4],
        [
            adblock_rule(),
            direct_rule("domain", "domain:local.example"),
            direct_rule("domain", "geosite:ru"),
            direct_rule("ip", "geoip:ru"),
        ]
    );
    assert_eq!(rules[4]["domain"], json!(["full:provider.example"]));

    for (field, reference) in [("domain", "geosite:ru"), ("ip", "geoip:ru")] {
        let mut provider = provider_profile();
        provider["routing"]["rules"][0] = json!({(field): [reference], "outboundTag": "edge"});
        let rejected = import(&mut rt, &provider.to_string());
        assert_eq!(rejected["ok"], false, "{reference}: {rejected}");
        assert!(rejected["error"]
            .to_string()
            .contains("Внешние базы и файлы Xray не подключены"));
    }
}

fn assert_unavailable(dir: &TestDir) {
    let mut rt = managed_runtime(dir);
    set_routing(
        &mut rt,
        json!({"adblock": true, "lan_direct": false, "ru_direct": false}),
    );
    assert_eq!(
        rt.compile_xray_config().err().unwrap(),
        "Недоступен или повреждён локальный набор правил Xray «geosite:category-ads-all»",
    );
    set_routing(
        &mut rt,
        json!({"adblock": false, "lan_direct": false, "ru_direct": false}),
    );
    assert!(!rt.compile_xray_config().unwrap().rulesets_materialized);
}

#[test]
fn v4_requires_both_nonempty_binary_files_even_with_legacy_json() {
    let dir = TestDir::with_binary_rulesets();
    dir.write_legacy_rulesets();

    for (file, bytes) in BINARY_ASSETS {
        let path = dir.0.join(file);
        fs::remove_file(&path).unwrap();
        assert_unavailable(&dir);
        fs::write(&path, []).unwrap();
        assert_unavailable(&dir);
        fs::write(&path, bytes).unwrap();
    }
}

#[test]
fn v4_rejects_a_one_byte_change_in_either_binary_file() {
    let dir = TestDir::with_binary_rulesets();
    dir.write_legacy_rulesets();

    for (file, bytes) in BINARY_ASSETS {
        let path = dir.0.join(file);
        let mut tampered = bytes.to_vec();
        tampered[0] ^= 1;
        fs::write(&path, tampered).unwrap();
        assert_unavailable(&dir);
        fs::write(&path, bytes).unwrap();
    }
}

#[test]
fn v4_rejects_oversized_binary_files_with_matching_digests() {
    let oversized_len = 32 * 1024 * 1024 + 1;
    let digest = json!(sha256_hex(&vec![0; oversized_len]));
    let dir = TestDir::with_binary_rulesets();

    for (file, bytes) in BINARY_ASSETS {
        let path = dir.0.join(file);
        let mut manifest = manifest();
        manifest["files"][file] = digest.clone();
        dir.write_manifest(&manifest);
        fs::File::create(&path)
            .unwrap()
            .set_len(oversized_len as u64)
            .unwrap();
        assert_unavailable(&dir);
        fs::write(&path, bytes).unwrap();
    }
}

#[test]
fn v4_rejects_malformed_and_incomplete_metadata_even_with_legacy_json() {
    let dir = TestDir::with_binary_rulesets();
    dir.write_legacy_rulesets();

    let mut invalid = manifest();
    invalid["tags"].as_object_mut().unwrap().remove("qd:ai");
    dir.write_manifest(&invalid);
    assert_unavailable(&dir);

    let mut invalid = manifest();
    invalid["files"]["other.dat"] = json!("0".repeat(64));
    dir.write_manifest(&invalid);
    assert_unavailable(&dir);

    let mut invalid = manifest();
    invalid["serial"] = json!(0);
    dir.write_manifest(&invalid);
    assert_unavailable(&dir);

    for entry in [
        json!({"domains": 1, "geosite": "../evil", "ips": 0}),
        json!({"domains": 1, "ips": 0}),
        json!({"domains": 0, "ips": 0}),
        json!({"domains": "invalid", "geosite": "category-ads-all", "ips": 0}),
    ] {
        let mut invalid = manifest();
        invalid["tags"][ADBLOCK] = entry;
        dir.write_manifest(&invalid);
        assert_unavailable(&dir);
    }
}

#[test]
fn different_manifest_versions_cannot_use_binary_files() {
    let dir = TestDir::with_binary_rulesets();
    for version in [3, 5] {
        let mut manifest = manifest();
        manifest["version"] = json!(version);
        dir.write_manifest(&manifest);
        assert_unavailable(&dir);
    }
}

#[test]
fn legacy_json_works_with_a_v3_manifest() {
    let dir = TestDir::new();
    dir.write_legacy_rulesets();
    dir.write_manifest(&json!({"version": 3}));
    let mut rt = managed_runtime(&dir);
    set_routing(
        &mut rt,
        json!({"adblock": true, "lan_direct": false, "ru_direct": false}),
    );

    let result = rt.compile_xray_config().unwrap();
    assert!(result.rulesets_materialized);
    let config: Value = serde_json::from_str(&result.config_json).unwrap();
    assert_eq!(
        config["routing"]["rules"][0]["domain"],
        json!(["domain:legacy.example"])
    );
}

#[test]
fn oversized_manifest_is_rejected() {
    let dir = TestDir::with_binary_rulesets();
    let mut padded = manifest();
    padded["padding"] = json!("a".repeat(256 * 1024 + 64));
    dir.write_manifest(&padded);
    assert_unavailable(&dir);
}
