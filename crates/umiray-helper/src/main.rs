use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use umiray_helper::{HelperRuntime, PlatformBackend, HELPER_PROTOCOL_VERSION};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--serve") {
        let socket = args
            .windows(2)
            .find(|w| w[0] == "--socket")
            .map(|w| PathBuf::from(&w[1]))
            .unwrap_or_else(|| PathBuf::from("/run/umiray/helper.sock"));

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
