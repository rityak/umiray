use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use umiray_core::crypto::{FileKeyProvider, KeyProvider, StorageCipher};
use umiray_core::storage::ProfileStore;
use umiray_helper::ipc::{HelperClient, HelperEndpoint};
use umiray_service::lock::InstanceLock;
use umiray_service::{ServiceRuntime, ServiceState, SERVICE_IPC_VERSION};

fn flag_value(args: &[String], name: &str) -> Option<PathBuf> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| PathBuf::from(&w[1]))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--serve") {
        let base_dir = umiray_core::paths::default_state_dir();
        let socket = flag_value(&args, "--socket")
            .unwrap_or_else(umiray_core::paths::default_service_socket_path);
        let db_path = flag_value(&args, "--db").unwrap_or_else(|| base_dir.join("profile.db"));
        let key_path = flag_value(&args, "--key").unwrap_or_else(|| base_dir.join("local.key"));
        let lock_path = flag_value(&args, "--lock").unwrap_or_else(|| base_dir.join("service.lock"));
        let guard_path =
            flag_value(&args, "--mcp-guard").unwrap_or_else(|| base_dir.join("mcp-guard.json"));
        let runtime_dir =
            flag_value(&args, "--runtime-dir").unwrap_or_else(|| base_dir.join("runtime"));
        let cores_dir = flag_value(&args, "--cores-dir");
        let helper_socket = flag_value(&args, "--helper-socket");

        let owner_tag = format!("pid:{}", std::process::id());
        let _lock = match InstanceLock::acquire(
            &lock_path,
            &owner_tag,
            socket.display().to_string(),
        ) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("отказ запуска umiray-service: {e}");
                return ExitCode::from(3);
            }
        };

        if let Err(err) = umiray_service::supervisor::cleanup_stale_runtime_configs(&runtime_dir) {
            eprintln!("Не удалось очистить временные конфигурации: {err}");
        }

        let key = match FileKeyProvider::new(&key_path).load_or_create_key() {
            Ok(k) => k,
            Err(e) => {
                eprintln!("ошибка локального ключа хранилища: {e}");
                return ExitCode::FAILURE;
            }
        };

        let store = match ProfileStore::open_file(&db_path, StorageCipher::Encrypted(key)) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("ошибка открытия профиля SQLite: {e}");
                return ExitCode::FAILURE;
            }
        };

        let mut rt = match ServiceRuntime::new(store, owner_tag) {
            Ok(r) => r
                .with_mcp_guard_path(guard_path)
                .with_runtime_dir(runtime_dir)
                .with_profile_db_path(db_path),
            Err(e) => {
                eprintln!("ошибка инициализации службы: {e}");
                return ExitCode::FAILURE;
            }
        };

        if let Some(cd) = cores_dir {
            rt = rt.with_cores_dir(cd);
        }

        if let Some(hs) = helper_socket {
            rt = rt.with_helper_client(HelperClient::new(HelperEndpoint::unix(hs)));
        }

        #[cfg(unix)]
        {
            match umiray_service::ipc::spawn_service_server(&socket, Arc::new(Mutex::new(rt))) {
                Ok(_handle) => {
                    println!(
                        "umiray-service {} (ipc v{}) serving on {}",
                        env!("CARGO_PKG_VERSION"),
                        SERVICE_IPC_VERSION,
                        socket.display()
                    );
                    loop {
                        std::thread::sleep(std::time::Duration::from_secs(60));
                    }
                }
                Err(e) => {
                    eprintln!("ошибка запуска IPC-сервера службы: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        #[cfg(not(unix))]
        {
            let ep_file = flag_value(&args, "--socket")
                .unwrap_or_else(umiray_core::paths::default_windows_endpoint_file);
            match umiray_service::ipc::spawn_loopback_server(&ep_file, Arc::new(Mutex::new(rt))) {
                Ok(_handle) => {
                    println!(
                        "umiray-service {} (ipc v{}) serving loopback via {}",
                        env!("CARGO_PKG_VERSION"),
                        SERVICE_IPC_VERSION,
                        ep_file.display()
                    );
                    loop {
                        std::thread::sleep(std::time::Duration::from_secs(60));
                    }
                }
                Err(e) => {
                    eprintln!("ошибка запуска loopback IPC-сервера службы: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
    }

    let state = ServiceState::default();
    println!(
        "umiray-service {} (ipc v{}, revision={})",
        env!("CARGO_PKG_VERSION"),
        SERVICE_IPC_VERSION,
        state.snapshot().revision.0
    );
    ExitCode::SUCCESS
}
