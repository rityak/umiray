//! Живая проверка скомпилированных конфигов T-007 / D-018 и `CoreSupervisor` реальными бинарниками
//! `mihomo` (v1.19.35), `miray` (v1.19.33-miray.1) и `sing-box` (v1.14.10) (S-003, T-009).

use std::collections::BTreeMap;
use std::fs;
use std::net::TcpListener;
use std::time::Duration;
use umiray_core::compiler::{compile_profile, CompileOptions};
use umiray_core::deps::{
    default_cores_cache_dir, load_verified_installed_core, pinned_core_for_current_platform,
};
use umiray_core::domain::{
    DnsAuthority, EngineKind, Group, GroupStrategy, KillSwitchMode, Node, ProfileDocument,
    ProtocolConfig, Rule, RuleAction, RuleMatcher, Source, SourceKind,
};
use umiray_core::settings::{
    CoreLogLevel, DnsMode, InterceptMode, MihomoDnsCache, MihomoProcessMode, MihomoTunStack,
    SingBoxDnsStrategy, SingBoxRejectMethod, SingBoxTlsFragmentMode,
};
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
            secrets: vless_secrets,
        },
        override_cfg: None,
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
            secrets: trojan_secrets,
        },
        override_cfg: None,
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

    // Режим RealIp + LocalUpstream Smart DNS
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

    // Живой запуск процесса mihomo на loopback mixed_port и чистая остановка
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

    // Проверка TUN-конфига (без запуска TUN, только sing-box check) + LocalUpstream Smart DNS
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

    // Живой запуск процесса sing-box на loopback mixed_port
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
