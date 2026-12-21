use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use umiray_helper::{HelperRuntime, PlatformBackend, HELPER_PROTOCOL_VERSION};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(mode) = args
        .windows(2)
        .find(|w| w[0] == "--render-nftables")
        .map(|w| w[1].as_str())
    {
        let ctx = umiray_helper::firewall::FirewallContext::default();
        let rendered = match mode {
            "single-owner" => {
                let policy = umiray_core::domain::ProtectionPolicy {
                    kill_switch_enabled: true,
                    mode: umiray_core::domain::KillSwitchMode::SingleOwner,
                    allow_lan: true,
                    allow_service_network: true,
                    allow_bootstrap_dns: true,
                };
                umiray_helper::firewall::render_linux_nftables(&policy, &ctx)
            }
            "fallback-guard" => {
                let policy = umiray_core::domain::ProtectionPolicy {
                    kill_switch_enabled: true,
                    mode: umiray_core::domain::KillSwitchMode::ExperimentalFallbackGuard,
                    allow_lan: true,
                    allow_service_network: true,
                    allow_bootstrap_dns: true,
                };
                umiray_helper::firewall::render_linux_nftables(&policy, &ctx)
            }
            "teardown" => umiray_helper::firewall::render_linux_nftables_teardown(),
            other => {
                eprintln!("неизвестный режим --render-nftables: {other} (ожидается single-owner|fallback-guard|teardown)");
                return ExitCode::from(2);
            }
        };
        println!("{rendered}");
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--serve") {
        let socket = args
            .windows(2)
            .find(|w| w[0] == "--socket")
            .map(|w| PathBuf::from(&w[1]))
            .unwrap_or_else(umiray_core::paths::default_helper_socket_path);

        #[cfg(unix)]
        {
            let runtime = Arc::new(Mutex::new(HelperRuntime::default()));
            match umiray_helper::ipc::spawn_helper_server(&socket, runtime) {
                Ok(_handle) => {
                    println!(
                        "umiray-helper {} serving on {}",
                        env!("CARGO_PKG_VERSION"),
                        socket.display()
                    );
                    loop {
                        std::thread::sleep(std::time::Duration::from_secs(60));
                    }
                }
                Err(e) => {
                    eprintln!("ошибка запуска umiray-helper: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = socket;
            eprintln!("режим --serve Unix socket предназначен для Unix-платформ");
            return ExitCode::FAILURE;
        }
    }

    let backend = PlatformBackend::current();
    println!(
        "umiray-helper {} (protocol v{}, backend={:?})",
        env!("CARGO_PKG_VERSION"),
        HELPER_PROTOCOL_VERSION,
        backend
    );
    if let Some(b) = backend {
        let plan = b.one_time_elevation_plan();
        println!("elevation: {} ({})", plan.mechanism, plan.artifact_hint);
    }
    ExitCode::SUCCESS
}
