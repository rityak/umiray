//! Только Linux. Родитель никогда не меняет правила сети или маршруты.
use crate::{bench, Check};
use std::{
    env,
    net::TcpListener,
    process::{Command, ExitCode},
};
use umiray_core::domain::{EngineKind, KillSwitchMode, ProtectionPolicy};
use umiray_helper::firewall::{
    render_linux_nftables, render_linux_nftables_teardown, FirewallContext,
};

fn isolated(test: &str, policy: &str) -> Check {
    let exe = env::current_exe().map_err(|_| "exe")?;
    let out = Command::new("timeout")
        .args([
            "-k",
            "3",
            "50",
            "unshare",
            "-rnpf",
            "--kill-child",
            "--mount-proc",
            "bash",
            "-c",
            include_str!("lab.sh"),
        ])
        .arg(exe)
        .arg(test)
        .arg(policy)
        .arg(render_linux_nftables_teardown())
        .env_remove("BASH_ENV")
        .output()
        .map_err(|_| "linux_tools")?;
    if out.status.success() {
        return Ok(());
    }
    Err(match out.status.code() {
        Some(10) => "lab_setup",
        Some(11) => "baseline",
        Some(12) => "nft_apply",
        Some(13) => "leak_or_no_drop",
        Some(14) => "marked_direct",
        Some(15) => "teardown",
        Some(16) => "peer",
        Some(17) => "tun_route",
        Some(18) => "tun_http",
        Some(19) => "route_restore",
        Some(20) => "core_spawn_failed",
        Some(22) => "baseline_route",
        Some(23) => "guard_update",
        Some(24) => "probe_empty",
        Some(25) => "probe_transport_error",
        Some(26) => "probe_wrong_size",
        Some(27) => "runtime_config_retained",
        Some(28) => "ruleset_materialize_failed",
        Some(29) => "probe_missing",
        Some(21) => "tun_connect",
        Some(124 | 137) => "timeout",
        _ => "namespace_or_tools",
    })
}

pub fn tun(engine: EngineKind, guarded: bool) -> Check {
    let rules = if guarded {
        render_linux_nftables(&guard_policy(), &FirewallContext::default())
    } else {
        String::new()
    };
    isolated(
        if engine == EngineKind::Mihomo {
            "mihomo"
        } else {
            "sing-box"
        },
        &rules,
    )
}

pub fn guard_policy() -> ProtectionPolicy {
    ProtectionPolicy {
        kill_switch_enabled: true,
        ..Default::default()
    }
}

pub fn firewall(fallback: bool) -> Check {
    let policy = ProtectionPolicy {
        kill_switch_enabled: true,
        mode: if fallback {
            KillSwitchMode::ExperimentalFallbackGuard
        } else {
            KillSwitchMode::SingleOwner
        },
        ..Default::default()
    };
    isolated(
        "nft",
        &render_linux_nftables(&policy, &FirewallContext::default()),
    )
}

pub fn internal(args: &[String]) -> Option<ExitCode> {
    if !matches!(
        args.first().map(String::as_str),
        Some("--lab-peer" | "--lab-tun")
    ) {
        return None;
    }
    // Не принимать служебный режим из обычного сеанса.
    let peer = args[0] == "--lab-peer";
    let interface = if peer { "lab1:" } else { "lab0:" };
    if !std::fs::read_to_string("/proc/1/comm").is_ok_and(|s| s.trim() == "bash")
        || !std::fs::read_to_string("/proc/net/dev")
            .is_ok_and(|s| s.contains(interface) && s.lines().count() == 4)
    {
        return Some(ExitCode::FAILURE);
    }
    if peer {
        if let Ok(listener) = TcpListener::bind("203.0.113.1:19876") {
            bench::serve(listener);
        }
        return Some(ExitCode::from(16));
    }
    let engine = match args.get(1)?.as_str() {
        "mihomo" => EngineKind::Mihomo,
        "sing-box" => EngineKind::SingBox,
        _ => return Some(ExitCode::FAILURE),
    };
    Some(ExitCode::from(
        match bench::tun(engine, args.get(2).is_some_and(|s| s == "guard")) {
            Ok(()) => 0,
            Err("tun_route") => 17,
            Err("tun_http" | "tun_read" | "tun_payload") => 18,
            Err("route_restore") => 19,
            Err("core_spawn_failed") => 20,
            Err("baseline_route") => 22,
            Err("guard_update") => 23,
            Err("probe_empty") => 24,
            Err("probe_transport_error") => 25,
            Err("probe_wrong_size") => 26,
            Err("runtime_config_retained") => 27,
            Err("ruleset_materialize_failed") => 28,
            Err("probe_missing") => 29,
            Err(_) => 21,
        },
    ))
}
