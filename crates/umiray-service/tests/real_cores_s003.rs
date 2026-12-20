//! Живая проверка стыков ядер (S-003, T-007, T-009, D-016, D-018) реальными бинарниками:
//! - `Mihomo Meta v1.19.35` (`-t`, `convert-ruleset` → `.mrs`, live loopback)
//! - `Miray v1.19.33-miray.1` (`-t`, live loopback)
//! - `sing-box v1.14.10` (`check`, `rule-set compile` → `.srs`, WireGuard `endpoints`, `detour`, live loopback)
//! - `QD v0.4.5-alpha` (`qd-client`, SHA-256 + изоляция `client.db`)

use std::collections::BTreeMap;
use std::fs;
use std::net::TcpListener;
use std::time::Duration;
use umiray_core::compiler::ruleset::RuleSetCatalog;
use umiray_core::compiler::{analyze_engine_compatibility, compile_profile, CompileOptions};
use umiray_core::deps::{
    default_cores_cache_dir, load_verified_installed_core, pinned_core_for_current_platform,
};
use umiray_core::domain::{
    DnsAuthority, EngineKind, Group, GroupStrategy, KillSwitchMode, Node, ProfileDocument,
    ProtocolConfig, Rule, RuleAction, RuleMatcher, Source, SourceKind,
};
use umiray_core::settings::{
    CoreLogLevel, DnsMode, InterceptMode, MihomoDnsCache, MihomoProcessMode, MihomoTunStack,
    QdSettings, SingBoxDnsStrategy, SingBoxRejectMethod, SingBoxTlsFragmentMode,
};
use umiray_service::qd::QdLaunchPlan;
use umiray_service::rulesets::materialize_catalog;
use umiray_service::supervisor::CoreSupervisor;

fn pick_free_loopback_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral port")
        .local_addr()
        .expect("local addr")
        .port()
}

fn sample_real_profile() -> ProfileDocument {
    let mut doc = ProfileDocument::default();
    doc.sources.push(Source {
        id: "src-1".to_string(),
        name: "TestSub".to_string(),
        kind: SourceKind::LocalManual,
        url: None,
        etag: None,
        updated_at: None,
        enabled: true,
    });

    let mut vless_secrets = BTreeMap::new();
    vless_secrets.insert(
        "uuid".to_string(),
        "11111111-2222-4333-8444-555555555555".to_string(),
    );
    vless_secrets.insert(
        "public_key".to_string(),
        "r6-jS2dX4W0fP6F2qP6mS8vJ1tL4vK9nM2bV5cX8zA0".to_string(),
    );
    vless_secrets.insert("short_id".to_string(), "a1b2c3d4".to_string());

    doc.nodes.push(Node {
        id: "de-vless".to_string(),
        source_id: "src-1".to_string(),
        external_key: Some("fp-de-vless".to_string()),
        display_name: "DE-VLESS".to_string(),
        favorite: true,
        protocol: ProtocolConfig {
            protocol: "vless".to_string(),
            transport: Some("tcp".to_string()),
            server: "198.51.100.10".to_string(),
            port: 443,
            sni: Some("example.com".to_string()),
            utls_fingerprint: Some("chrome".to_string()),
            alpn: vec!["h2".to_string()],
            flow: Some("xtls-rprx-vision".to_string()),
            mux_enabled: false,
            mtu: None,
            extra: BTreeMap::new(),
            secrets: vless_secrets,
        },
        override_cfg: None,
        dialer_node_id: None,
    });

    let mut trojan_secrets = BTreeMap::new();
    trojan_secrets.insert("password".to_string(), "example-trojan-pass".to_string());
    doc.nodes.push(Node {
        id: "nl-trojan".to_string(),
        source_id: "src-1".to_string(),
        external_key: Some("fp-nl-trojan".to_string()),
        display_name: "NL-Trojan".to_string(),
        favorite: false,
        protocol: ProtocolConfig {
            protocol: "trojan".to_string(),
            transport: Some("tcp".to_string()),
            server: "198.51.100.11".to_string(),
            port: 443,
            sni: Some("example.org".to_string()),
            utls_fingerprint: None,
            alpn: Vec::new(),
            flow: None,
            mux_enabled: false,
            mtu: None,
            extra: BTreeMap::new(),
            secrets: trojan_secrets,
        },
        override_cfg: None,
        dialer_node_id: None,
    });

    doc.groups.push(Group {
        id: "grp-auto".to_string(),
        name: "AUTO".to_string(),
        strategy: GroupStrategy::Fallback,
        node_ids: vec!["de-vless".to_string(), "nl-trojan".to_string()],
        source_ids: Vec::new(),
        nested_group_ids: Vec::new(),
    });

    doc.route_profiles[0].rules = vec![
        Rule {
            id: "r-direct-domain".to_string(),
            matcher: RuleMatcher::DomainSuffix {
                value: "ru".to_string(),
            },
            action: RuleAction::Direct,
            only_engines: None,
        },
        Rule {
            id: "r-direct-cidr".to_string(),
            matcher: RuleMatcher::Cidr {
                value: "192.168.0.0/16".to_string(),
                no_resolve: true,
            },
            action: RuleAction::Direct,
            only_engines: None,
        },
        Rule {
            id: "r-ai".to_string(),
            matcher: RuleMatcher::DomainSuffix {
                value: "openai.com".to_string(),
            },
            action: RuleAction::Group {
                group_id: "grp-auto".to_string(),
            },
            only_engines: None,
        },
        Rule {
            id: "r-block".to_string(),
            matcher: RuleMatcher::Domain {
                value: "ads.example.invalid".to_string(),
            },
            action: RuleAction::Block,
            only_engines: None,
        },
    ];
    doc.route_profiles[0].default_action = RuleAction::Group {
        group_id: "grp-auto".to_string(),
    };
    doc
}

#[test]
fn real_mihomo_validates_and_runs_compiled_configs_with_basic_and_advanced_settings() {
    let Some(spec) = pinned_core_for_current_platform(EngineKind::Mihomo) else {
        return;
    };
    let cores_dir = default_cores_cache_dir();
    let Some(installed) = load_verified_installed_core(spec, &cores_dir) else {
        eprintln!("skip real_mihomo test: binary not installed");
        return;
    };

    let work_dir = std::env::temp_dir().join(format!("umiray-real-mihomo-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work_dir);
    let mut sup = CoreSupervisor::new(&work_dir);

    let mut doc = sample_real_profile();
    doc.protection.kill_switch_enabled = true;
    doc.protection.mode = KillSwitchMode::SingleOwner;
    doc.connection_profiles[0].vpn_settings.ipv6 = true;
    doc.connection_profiles[0].vpn_settings.tun_mtu = Some(1400);
    doc.connection_profiles[0].vpn_settings.sniffer_enabled = true;
    doc.connection_profiles[0].vpn_settings.log_level = CoreLogLevel::Warn;
    doc.connection_profiles[0].advanced.mihomo.stack = MihomoTunStack::Mips;
    doc.connection_profiles[0].advanced.mihomo.find_process_mode = MihomoProcessMode::Strict;
    doc.connection_profiles[0].advanced.mihomo.tcp_concurrent = true;
    doc.connection_profiles[0].advanced.mihomo.unified_delay = true;
    doc.connection_profiles[0].advanced.mihomo.prefer_h3 = true;
    doc.connection_profiles[0].advanced.mihomo.cache_algorithm = MihomoDnsCache::Lru;
    doc.connection_profiles[0].advanced.mihomo.endpoint_independent_nat = true;

    let port = pick_free_loopback_port();
    let compiled = compile_profile(
        &doc,
        &CompileOptions {
            engine_override: Some(EngineKind::Mihomo),
            mixed_port_override: Some(port),
            enable_tun_override: Some(false),
            ..CompileOptions::default()
        },
    )
    .expect("compile mihomo");

    sup.validate_config_with_binary(&installed.binary_path, &installed.binary_sha256, &compiled)
        .expect("real mihomo -t must succeed with basic + advanced settings");

    doc.connection_profiles[0].advanced.dns_mode = DnsMode::RealIp;
    doc.route_profiles[0].dns_authority = DnsAuthority::ClientManaged {
        listen_addr: "127.0.0.1:5353".to_string(),
        bypass_domains: vec!["vpn-boot.invalid".to_string()],
    };
    let compiled_smart = compile_profile(
        &doc,
        &CompileOptions {
            engine_override: Some(EngineKind::Mihomo),
            mixed_port_override: Some(port),
            enable_tun_override: Some(false),
            ..CompileOptions::default()
        },
    )
    .expect("compile mihomo smart dns");
    sup.validate_config_with_binary(
        &installed.binary_path,
        &installed.binary_sha256,
        &compiled_smart,
    )
    .expect("real mihomo -t must accept RealIp + LocalUpstream Smart DNS");

    let running = sup
        .spawn_core_process(
            &installed.binary_path,
            &installed.binary_sha256,
            &compiled,
            port,
            Duration::from_secs(5),
        )
        .expect("spawn live mihomo");
    let cfg_path = running.config_path().to_path_buf();
    assert!(cfg_path.exists());
    running.stop();
    assert!(!cfg_path.exists());

    let _ = fs::remove_dir_all(&work_dir);
}

#[test]
fn real_singbox_validates_and_runs_compiled_configs_with_basic_and_advanced_settings() {
    let Some(spec) = pinned_core_for_current_platform(EngineKind::SingBox) else {
        return;
    };
    let cores_dir = default_cores_cache_dir();
    let Some(installed) = load_verified_installed_core(spec, &cores_dir) else {
        eprintln!("skip real_singbox test: binary not installed");
        return;
    };

    let work_dir =
        std::env::temp_dir().join(format!("umiray-real-singbox-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work_dir);
    let mut sup = CoreSupervisor::new(&work_dir);

    let mut doc = sample_real_profile();
    doc.connection_profiles[0].vpn_settings.ipv6 = true;
    doc.connection_profiles[0].vpn_settings.tun_mtu = Some(1400);
    doc.connection_profiles[0].vpn_settings.sniffer_enabled = true;
    doc.connection_profiles[0].vpn_settings.log_level = CoreLogLevel::Warn;
    doc.connection_profiles[0].advanced.singbox.tls_fragment_mode =
        SingBoxTlsFragmentMode::ClientHello;
    doc.connection_profiles[0]
        .advanced
        .singbox
        .tls_fragment_fallback_delay_ms = Some(500);
    doc.connection_profiles[0].advanced.singbox.dns_strategy =
        Some(SingBoxDnsStrategy::PreferIpv4);
    doc.connection_profiles[0]
        .advanced
        .singbox
        .independent_dns_cache = true;
    doc.connection_profiles[0].advanced.singbox.reject_method = SingBoxRejectMethod::Drop;
    doc.connection_profiles[0].advanced.singbox.sniff_timeout_ms = Some(300);

    let port = pick_free_loopback_port();
    let compiled = compile_profile(
        &doc,
        &CompileOptions {
            engine_override: Some(EngineKind::SingBox),
            mixed_port_override: Some(port),
            enable_tun_override: Some(false),
            ..CompileOptions::default()
        },
    )
    .expect("compile singbox");

    sup.validate_config_with_binary(&installed.binary_path, &installed.binary_sha256, &compiled)
        .expect("real sing-box check must succeed with basic + advanced settings");

    doc.connection_profiles[0].vpn_settings.intercept_mode = InterceptMode::Tun;
    doc.connection_profiles[0].advanced.dns_mode = DnsMode::RealIp;
    doc.route_profiles[0].dns_authority = DnsAuthority::ClientManaged {
        listen_addr: "127.0.0.1:5353".to_string(),
        bypass_domains: vec!["vpn-boot.invalid".to_string()],
    };
    let compiled_tun_smart = compile_profile(
        &doc,
        &CompileOptions {
            engine_override: Some(EngineKind::SingBox),
            mixed_port_override: Some(port),
            ..CompileOptions::default()
        },
    )
    .expect("compile singbox tun + smart dns");
    sup.validate_config_with_binary(
        &installed.binary_path,
        &installed.binary_sha256,
        &compiled_tun_smart,
    )
    .expect("real sing-box check must accept TUN + RealIp + LocalUpstream");

    let running = sup
        .spawn_core_process(
            &installed.binary_path,
            &installed.binary_sha256,
            &compiled,
            port,
            Duration::from_secs(5),
        )
        .expect("spawn live sing-box");
    let cfg_path = running.config_path().to_path_buf();
    assert!(cfg_path.exists());
    running.stop();
    assert!(!cfg_path.exists());

    let _ = fs::remove_dir_all(&work_dir);
}

#[test]
fn real_miray_validates_and_runs_compiled_configs() {
    let Some(spec) = pinned_core_for_current_platform(EngineKind::Miray) else {
        return;
    };
    let cores_dir = default_cores_cache_dir();
    let Some(installed) = load_verified_installed_core(spec, &cores_dir) else {
        eprintln!("skip real_miray test: binary not installed");
        return;
    };

    let work_dir = std::env::temp_dir().join(format!("umiray-real-miray-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work_dir);
    let mut sup = CoreSupervisor::new(&work_dir);

    let doc = sample_real_profile();
    let port = pick_free_loopback_port();
    let compiled = compile_profile(
        &doc,
        &CompileOptions {
            engine_override: Some(EngineKind::Miray),
            mixed_port_override: Some(port),
            enable_tun_override: Some(false),
            ..CompileOptions::default()
        },
    )
    .expect("compile miray");

    sup.validate_config_with_binary(&installed.binary_path, &installed.binary_sha256, &compiled)
        .expect("real miray -t must succeed");

    let running = sup
        .spawn_core_process(
            &installed.binary_path,
            &installed.binary_sha256,
            &compiled,
            port,
            Duration::from_secs(5),
        )
        .expect("spawn live miray");
    let cfg_path = running.config_path().to_path_buf();
    assert!(cfg_path.exists());
    running.stop();
    assert!(!cfg_path.exists());

    let _ = fs::remove_dir_all(&work_dir);
}

#[test]
fn real_cores_multi_protocol_wireguard_detour_and_binary_mrs_srs_parity() {
    let cores_dir = default_cores_cache_dir();
    let Some(mh_spec) = pinned_core_for_current_platform(EngineKind::Mihomo) else {
        return;
    };
    let Some(sb_spec) = pinned_core_for_current_platform(EngineKind::SingBox) else {
        return;
    };
    let (Some(mh), Some(sb)) = (
        load_verified_installed_core(mh_spec, &cores_dir),
        load_verified_installed_core(sb_spec, &cores_dir),
    ) else {
        eprintln!("skip multi-protocol parity test: cores not installed");
        return;
    };

    let work_dir = std::env::temp_dir().join(format!("umiray-seams-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work_dir);
    let rulesets_dir = work_dir.join("rulesets");

    // 1. Локальная компиляция канонического каталога в реальные бинарные .mrs и .srs
    let catalog = materialize_catalog(
        &RuleSetCatalog::default(),
        &rulesets_dir,
        Some((&mh.binary_path, &mh.binary_sha256)),
        Some((&sb.binary_path, &sb.binary_sha256)),
    )
    .expect("materialize real .mrs and .srs rulesets");

    assert!(rulesets_dir.join("rs_geosite_ru.mrs").exists());
    assert!(rulesets_dir.join("rs_geosite_ru.srs").exists());
    assert!(rulesets_dir.join("rs_geoip_ru.mrs").exists());
    assert!(rulesets_dir.join("rs_geoip_ru.srs").exists());

    // 2. Профиль со всеми протоколами + WireGuard (endpoints в sing-box) + цепочка dialer/detour + XHTTP
    let mut doc = sample_real_profile();

    let mut ss_sec = BTreeMap::new();
    ss_sec.insert("method".to_string(), "aes-256-gcm".to_string());
    ss_sec.insert("password".to_string(), "ss-secret-key".to_string());
    doc.nodes.push(Node {
        id: "ss-hop".to_string(),
        source_id: "src-1".to_string(),
        external_key: Some("fp-ss".to_string()),
        display_name: "SS-Hop".to_string(),
        favorite: false,
        protocol: ProtocolConfig {
            protocol: "shadowsocks".to_string(),
            transport: Some("tcp".to_string()),
            server: "198.51.100.20".to_string(),
            port: 8388,
            sni: None,
            utls_fingerprint: None,
            alpn: Vec::new(),
            flow: None,
            mux_enabled: false,
            mtu: None,
            extra: BTreeMap::new(),
            secrets: ss_sec,
        },
        override_cfg: None,
        dialer_node_id: None,
    });

    let mut vm_sec = BTreeMap::new();
    vm_sec.insert(
        "uuid".to_string(),
        "22222222-3333-4444-8555-666666666666".to_string(),
    );
    let mut vm_extra = BTreeMap::new();
    vm_extra.insert("ws_path".to_string(), "/ws-chain".to_string());
    doc.nodes.push(Node {
        id: "vm-chained".to_string(),
        source_id: "src-1".to_string(),
        external_key: Some("fp-vm".to_string()),
        display_name: "VMess-Chained".to_string(),
        favorite: false,
        protocol: ProtocolConfig {
            protocol: "vmess".to_string(),
            transport: Some("ws".to_string()),
            server: "198.51.100.21".to_string(),
            port: 443,
            sni: Some("vm.example.com".to_string()),
            utls_fingerprint: None,
            alpn: Vec::new(),
            flow: None,
            mux_enabled: false,
            mtu: None,
            extra: vm_extra,
            secrets: vm_sec,
        },
        override_cfg: None,
        dialer_node_id: Some("ss-hop".to_string()),
    });

    let mut hy_sec = BTreeMap::new();
    hy_sec.insert("password".to_string(), "hy2-pass".to_string());
    doc.nodes.push(Node {
        id: "hy2-1".to_string(),
        source_id: "src-1".to_string(),
        external_key: Some("fp-hy2".to_string()),
        display_name: "Hysteria2-Node".to_string(),
        favorite: false,
        protocol: ProtocolConfig {
            protocol: "hysteria2".to_string(),
            transport: Some("quic".to_string()),
            server: "198.51.100.22".to_string(),
            port: 443,
            sni: Some("hy2.example.com".to_string()),
            utls_fingerprint: None,
            alpn: Vec::new(),
            flow: None,
            mux_enabled: false,
            mtu: None,
            extra: BTreeMap::new(),
            secrets: hy_sec,
        },
        override_cfg: None,
        dialer_node_id: None,
    });

    let mut tuic_sec = BTreeMap::new();
    tuic_sec.insert(
        "uuid".to_string(),
        "33333333-4444-4555-8666-777777777777".to_string(),
    );
    tuic_sec.insert("password".to_string(), "tuic-pass".to_string());
    let mut tuic_extra = BTreeMap::new();
    tuic_extra.insert("congestion_control".to_string(), "bbr".to_string());
    doc.nodes.push(Node {
        id: "tuic-1".to_string(),
        source_id: "src-1".to_string(),
        external_key: Some("fp-tuic".to_string()),
        display_name: "TUIC-Node".to_string(),
        favorite: false,
        protocol: ProtocolConfig {
            protocol: "tuic".to_string(),
            transport: Some("quic".to_string()),
            server: "198.51.100.23".to_string(),
            port: 443,
            sni: Some("tuic.example.com".to_string()),
            utls_fingerprint: None,
            alpn: vec!["h3".to_string()],
            flow: None,
            mux_enabled: false,
            mtu: None,
            extra: tuic_extra,
            secrets: tuic_sec,
        },
        override_cfg: None,
        dialer_node_id: None,
    });

    let mut wg_sec = BTreeMap::new();
    wg_sec.insert(
        "private_key".to_string(),
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
    );
    wg_sec.insert(
        "peer_public_key".to_string(),
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".to_string(),
    );
    let mut wg_extra = BTreeMap::new();
    wg_extra.insert("address".to_string(), "172.16.0.2/32".to_string());
    doc.nodes.push(Node {
        id: "wg-1".to_string(),
        source_id: "src-1".to_string(),
        external_key: Some("fp-wg".to_string()),
        display_name: "WG-Node".to_string(),
        favorite: false,
        protocol: ProtocolConfig {
            protocol: "wireguard".to_string(),
            transport: None,
            server: "198.51.100.24".to_string(),
            port: 51820,
            sni: None,
            utls_fingerprint: None,
            alpn: Vec::new(),
            flow: None,
            mux_enabled: false,
            mtu: Some(1280),
            extra: wg_extra,
            secrets: wg_sec,
        },
        override_cfg: None,
        dialer_node_id: None,
    });

    let mut xh_sec = BTreeMap::new();
    xh_sec.insert(
        "uuid".to_string(),
        "44444444-5555-4666-8777-888888888888".to_string(),
    );
    doc.nodes.push(Node {
        id: "xhttp-base".to_string(),
        source_id: "src-1".to_string(),
        external_key: Some("fp-xhttp".to_string()),
        display_name: "XHTTP-Base".to_string(),
        favorite: false,
        protocol: ProtocolConfig {
            protocol: "vless".to_string(),
            transport: Some("xhttp".to_string()),
            server: "198.51.100.25".to_string(),
            port: 443,
            sni: Some("xh.example.com".to_string()),
            utls_fingerprint: None,
            alpn: Vec::new(),
            flow: None,
            mux_enabled: false,
            mtu: None,
            extra: BTreeMap::new(),
            secrets: xh_sec.clone(),
        },
        override_cfg: None,
        dialer_node_id: None,
    });
    doc.nodes.push(Node {
        id: "after-xhttp".to_string(),
        source_id: "src-1".to_string(),
        external_key: Some("fp-after-xhttp".to_string()),
        display_name: "Chained-After-XHTTP".to_string(),
        favorite: false,
        protocol: ProtocolConfig {
            protocol: "vless".to_string(),
            transport: Some("tcp".to_string()),
            server: "198.51.100.26".to_string(),
            port: 443,
            sni: Some("after.example.com".to_string()),
            utls_fingerprint: None,
            alpn: Vec::new(),
            flow: None,
            mux_enabled: false,
            mtu: None,
            extra: BTreeMap::new(),
            secrets: xh_sec,
        },
        override_cfg: None,
        dialer_node_id: Some("xhttp-base".to_string()),
    });

    doc.groups[0].node_ids.extend([
        "ss-hop".to_string(),
        "vm-chained".to_string(),
        "hy2-1".to_string(),
        "tuic-1".to_string(),
        "wg-1".to_string(),
        "xhttp-base".to_string(),
        "after-xhttp".to_string(),
    ]);

    doc.route_profiles[0].rules.insert(
        0,
        Rule {
            id: "r-rs-ru".to_string(),
            matcher: RuleMatcher::RuleSet {
                id: "geosite:ru".to_string(),
            },
            action: RuleAction::Direct,
            only_engines: None,
        },
    );
    doc.route_profiles[0].rules.insert(
        1,
        Rule {
            id: "r-rs-geoip-ru".to_string(),
            matcher: RuleMatcher::RuleSet {
                id: "geoip:ru".to_string(),
            },
            action: RuleAction::Direct,
            only_engines: None,
        },
    );
    doc.route_profiles[0].rules.push(Rule {
        id: "r-rs-ads".to_string(),
        matcher: RuleMatcher::RuleSet {
            id: "geosite:category-ads-all".to_string(),
        },
        action: RuleAction::Block,
        only_engines: None,
    });

    // 3. Предпросмотр совместимости до переключения на sing-box:
    let report = analyze_engine_compatibility(&doc, EngineKind::SingBox);
    assert!(report.can_activate);
    assert!(report
        .incompatible_nodes
        .iter()
        .any(|n| n.node_id == "xhttp-base"));
    assert!(report
        .incompatible_nodes
        .iter()
        .any(|n| n.node_id == "after-xhttp"));
    assert_eq!(report.degraded_groups.len(), 1);

    // 4. Живая проверка обоих скомпилированных конфигов с реальными бинарными .mrs и .srs!
    // Для Mihomo дополнительно передаём SAFE_PATHS на каталог правил (иначе Mihomo отклонит путь вне `-d`).
    let sup = CoreSupervisor::new(work_dir.join("runtime"))
        .with_safe_paths(vec![rulesets_dir.clone()]);
    let port = pick_free_loopback_port();

    let mh_compiled = compile_profile(
        &doc,
        &CompileOptions {
            engine_override: Some(EngineKind::Mihomo),
            mixed_port_override: Some(port),
            enable_tun_override: Some(false),
            ruleset_catalog: catalog.clone(),
        },
    )
    .expect("compile mihomo full multi-protocol");
    sup.validate_config_with_binary(&mh.binary_path, &mh.binary_sha256, &mh_compiled)
        .expect("real mihomo -t must validate all 6 protocols + dialer-proxy + binary .mrs");

    let sb_compiled = compile_profile(
        &doc,
        &CompileOptions {
            engine_override: Some(EngineKind::SingBox),
            mixed_port_override: Some(port),
            enable_tun_override: Some(false),
            ruleset_catalog: catalog,
        },
    )
    .expect("compile singbox full multi-protocol");
    assert!(sb_compiled.rendered.contains("\"endpoints\""));
    assert!(sb_compiled.rendered.contains("\"detour\""));
    sup.validate_config_with_binary(&sb.binary_path, &sb.binary_sha256, &sb_compiled)
        .expect("real sing-box check must validate all 6 protocols + wg endpoints + detour + binary .srs");

    let _ = fs::remove_dir_all(&work_dir);
}

#[test]
fn real_cores_live_sequential_handoff_and_qd_plan_isolation() {
    let cores_dir = default_cores_cache_dir();
    let (Some(mh), Some(sb), Some(mr)) = (
        pinned_core_for_current_platform(EngineKind::Mihomo)
            .and_then(|s| load_verified_installed_core(s, &cores_dir)),
        pinned_core_for_current_platform(EngineKind::SingBox)
            .and_then(|s| load_verified_installed_core(s, &cores_dir)),
        pinned_core_for_current_platform(EngineKind::Miray)
            .and_then(|s| load_verified_installed_core(s, &cores_dir)),
    ) else {
        eprintln!("skip live handoff test: cores not installed");
        return;
    };

    let work_dir = std::env::temp_dir().join(format!("umiray-handoff-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work_dir);
    let mut sup = CoreSupervisor::new(&work_dir);
    let doc = sample_real_profile();
    let shared_port = pick_free_loopback_port();

    for (engine, installed) in [
        (EngineKind::Mihomo, &mh),
        (EngineKind::SingBox, &sb),
        (EngineKind::Miray, &mr),
    ] {
        let compiled = compile_profile(
            &doc,
            &CompileOptions {
                engine_override: Some(engine),
                mixed_port_override: Some(shared_port),
                enable_tun_override: Some(false),
                ..CompileOptions::default()
            },
        )
        .expect("compile for handoff");

        let proc = sup
            .spawn_core_process(
                &installed.binary_path,
                &installed.binary_sha256,
                &compiled,
                shared_port,
                Duration::from_secs(5),
            )
            .unwrap_or_else(|e| panic!("failed live handoff to {engine:?}: {e}"));
        let cfg_path = proc.config_path().to_path_buf();
        assert!(cfg_path.exists());
        proc.stop();
        assert!(!cfg_path.exists());
    }

    if let Some(qd) = pinned_core_for_current_platform(EngineKind::Qd)
        .and_then(|s| load_verified_installed_core(s, &cores_dir))
    {
        let plan = QdLaunchPlan::build(
            &QdSettings::default(),
            &qd,
            &work_dir.join("profile.db"),
            &work_dir.join("qd-state"),
        )
        .expect("build real qd launch plan");
        assert!(plan.args.contains(&"-embedded".to_string()));
        assert!(plan.state_db_path.ends_with("client.db"));
    }

    let _ = fs::remove_dir_all(&work_dir);
}
