use std::io;
use std::process::ExitCode;
use umiray_cli::engines::{ensure_core_installed, list_pinned_manifest_json};
use umiray_cli::mcp::serve_mcp_stdio;
use umiray_cli::{
    execute_emergency_killswitch_off, fetch_service_snapshot, guard_mcp_file, guard_mcp_launch,
    parse_args, CliCommand,
};
use umiray_core::deps::default_cores_cache_dir;
use umiray_core::diagnostics::JournalQuery;
use umiray_helper::HelperRequest;
use umiray_service::ipc::{ServiceClient, ServiceEndpoint, ServiceOp, ServiceResponseEnvelope};
use umiray_service::{ClientActor, ServiceSnapshot};

fn main() -> ExitCode {
    let cmd = parse_args(std::env::args().skip(1));
    match cmd {
        CliCommand::Status { json, socket } => {
            let (snapshot, online) = match fetch_service_snapshot(socket.as_deref()) {
                Ok(snap) => (snap, true),
                Err(_) if socket.is_none() => (ServiceSnapshot::default(), false),
                Err(err) => {
                    eprintln!("ошибка связи с umiray-service: {err}");
                    return ExitCode::FAILURE;
                }
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&snapshot).unwrap_or_default()
                );
            } else {
                let mode = if online { "online" } else { "offline-defaults" };
                println!(
                    "umiray {} ({mode}) · engine={:?} · revision={} · nodes={} · mcp={}",
                    env!("CARGO_PKG_VERSION"),
                    snapshot.active_engine,
                    snapshot.revision.0,
                    snapshot.nodes_count,
                    snapshot.mcp_enabled
                );
            }
            ExitCode::SUCCESS
        }
        CliCommand::Nodes { json, socket } => {
            let endpoint = socket
                .as_deref()
                .map(ServiceEndpoint::from_platform_path)
                .unwrap_or_else(ServiceEndpoint::default_platform);
            let client = ServiceClient::new(endpoint, ClientActor::Cli);
            match client.send(ServiceOp::ListNodes, None) {
                Ok(resp) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
                    } else {
                        println!("{resp:?}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ошибка запроса списка узлов: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        CliCommand::HelperStatus { json, socket } => {
            let endpoint = socket
                .as_deref()
                .map(ServiceEndpoint::from_platform_path)
                .unwrap_or_else(ServiceEndpoint::default_platform);
            let client = ServiceClient::new(endpoint, ClientActor::Cli);
            match client.send(ServiceOp::CheckHelper, None) {
                Ok(resp) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
                    } else {
                        println!("{resp:?}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ошибка проверки System Helper: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        CliCommand::Preview {
            engine,
            json,
            socket,
        } => {
            let endpoint = socket
                .as_deref()
                .map(ServiceEndpoint::from_platform_path)
                .unwrap_or_else(ServiceEndpoint::default_platform);
            let client = ServiceClient::new(endpoint, ClientActor::Cli);
            match client.send(ServiceOp::PreviewConfig { engine }, None) {
                Ok(ServiceResponseEnvelope::ConfigPreview {
                    redacted_preview, ..
                }) if !json => {
                    println!("{redacted_preview}");
                    ExitCode::SUCCESS
                }
                Ok(resp) => {
                    println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ошибка предпросмотра конфигурации: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        CliCommand::Diagnostics {
            domain,
            limit,
            json,
            socket,
        } => {
            let endpoint = socket
                .as_deref()
                .map(ServiceEndpoint::from_platform_path)
                .unwrap_or_else(ServiceEndpoint::default_platform);
            let client = ServiceClient::new(endpoint, ClientActor::Cli);
            let query = JournalQuery {
                domain,
                limit,
                ..JournalQuery::default()
            };
            match client.send(ServiceOp::QueryDiagnostics { query }, None) {
                Ok(resp) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
                    } else {
                        println!("{resp:?}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ошибка запроса диагностики: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        CliCommand::EnginesList { json: _ } => {
            println!("{}", list_pinned_manifest_json());
            ExitCode::SUCCESS
        }
        CliCommand::EnginesInstall {
            engine,
            cores_dir,
            json,
        } => {
            let root = cores_dir.unwrap_or_else(default_cores_cache_dir);
            match ensure_core_installed(engine, &root) {
                Ok((record, version_out)) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "installed": record,
                                "version_output": version_out,
                            }))
                            .unwrap_or_default()
                        );
                    } else {
                        println!(
                            "Установлено {:?} {} -> {}\nSHA-256 бинарника: {}\n{}",
                            record.engine,
                            record.version,
                            record.binary_path.display(),
                            record.binary_sha256,
                            version_out
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ошибка установки ядра {engine:?}: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        CliCommand::EnginesAnalyze {
            engine,
            json,
            socket,
        } => {
            let endpoint = socket
                .as_deref()
                .map(ServiceEndpoint::from_platform_path)
                .unwrap_or_else(ServiceEndpoint::default_platform);
            let client = ServiceClient::new(endpoint, ClientActor::Cli);
            match client.send(
                ServiceOp::AnalyzeEngineSwitch {
                    target_engine: engine,
                },
                None,
            ) {
                Ok(ServiceResponseEnvelope::EngineCompatibility { report, .. }) if !json => {
                    println!(
                        "Ядро: {:?} · можно активировать: {} · совместимых узлов: {} · несовместимых: {} · деградированных групп: {} · пропущенных правил: {}",
                        report.target_engine,
                        report.can_activate,
                        report.compatible_node_ids.len(),
                        report.incompatible_nodes.len(),
                        report.degraded_groups.len(),
                        report.skipped_engine_scoped_rule_ids.len()
                    );
                    for err in &report.blocking_errors {
                        println!("  [БЛОКЕР] {err}");
                    }
                    ExitCode::SUCCESS
                }
                Ok(resp) => {
                    println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ошибка анализа совместимости ядра {engine:?}: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        CliCommand::SettingsGet { json, socket } => {
            let endpoint = socket
                .as_deref()
                .map(ServiceEndpoint::from_platform_path)
                .unwrap_or_else(ServiceEndpoint::default_platform);
            let client = ServiceClient::new(endpoint, ClientActor::Cli);
            match client.send(ServiceOp::GetSettings, None) {
                Ok(resp) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
                    } else {
                        println!("{resp:?}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ошибка чтения настроек службы: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        CliCommand::Connect {
            no_tun,
            verify,
            json,
            socket,
        } => {
            let endpoint = socket
                .as_deref()
                .map(ServiceEndpoint::from_platform_path)
                .unwrap_or_else(ServiceEndpoint::default_platform);
            let client = ServiceClient::new(endpoint, ClientActor::Cli);
            let op = ServiceOp::Connect {
                enable_tun: if no_tun { Some(false) } else { None },
                verify_tunnel: verify,
            };
            match client.send(op, None) {
                Ok(resp) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
                    } else {
                        println!("{resp:?}");
                    }
                    if matches!(resp, ServiceResponseEnvelope::Connected { .. }) {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(e) => {
                    eprintln!("ошибка подключения через службу: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        CliCommand::Disconnect { json, socket } => {
            let endpoint = socket
                .as_deref()
                .map(ServiceEndpoint::from_platform_path)
                .unwrap_or_else(ServiceEndpoint::default_platform);
            let client = ServiceClient::new(endpoint, ClientActor::Cli);
            match client.send(ServiceOp::Disconnect, None) {
                Ok(resp) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
                    } else {
                        println!("{resp:?}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ошибка отключения через службу: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        CliCommand::KillSwitchOff { helper_socket } => {
            if helper_socket.is_some() {
                match execute_emergency_killswitch_off(helper_socket.as_deref()) {
                    Ok(resp) => {
                        println!("{}", serde_json::to_string(&resp).unwrap_or_default());
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("ошибка аварийного снятия Kill Switch через помощника: {e}");
                        ExitCode::FAILURE
                    }
                }
            } else {
                let req = HelperRequest::EmergencyKillSwitchOff;
                println!("{}", serde_json::to_string(&req).unwrap_or_default());
                ExitCode::SUCCESS
            }
        }
        CliCommand::MigrateInspect {
            db_path,
            json,
            socket,
        } => {
            let endpoint = socket
                .as_deref()
                .map(ServiceEndpoint::from_platform_path)
                .unwrap_or_else(ServiceEndpoint::default_platform);
            let client = ServiceClient::new(endpoint, ClientActor::Cli);
            match client.send(ServiceOp::InspectLegacyV1 { db_path }, None) {
                Ok(resp) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
                    } else {
                        println!("{resp:?}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ошибка инспекции 1.x: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        CliCommand::MigrateImport {
            db_path,
            json,
            socket,
        } => {
            let endpoint = socket
                .as_deref()
                .map(ServiceEndpoint::from_platform_path)
                .unwrap_or_else(ServiceEndpoint::default_platform);
            let client = ServiceClient::new(endpoint, ClientActor::Cli);
            let rev = match client.send(ServiceOp::GetSnapshot, None) {
                Ok(ServiceResponseEnvelope::Snapshot { snapshot, .. }) => snapshot.revision,
                _ => umiray_core::domain::Revision(1),
            };
            match client.send(
                ServiceOp::ImportLegacyV1 {
                    expected_revision: rev,
                    db_path,
                    options: Default::default(),
                },
                None,
            ) {
                Ok(resp) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
                    } else {
                        println!("{resp:?}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ошибка переноса 1.x: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        CliCommand::Mcp {
            socket,
            mcp_guard,
        } => {
            if let Some(guard_path) = mcp_guard.as_deref() {
                if let Err(refusal) = guard_mcp_file(guard_path) {
                    eprintln!("{}", serde_json::to_string(&refusal).unwrap_or_default());
                    return ExitCode::from(2);
                }
            }
            let snapshot = fetch_service_snapshot(socket.as_deref())
                .unwrap_or_else(|_| ServiceSnapshot::default());
            if let Err(refusal) = guard_mcp_launch(&snapshot) {
                eprintln!("{}", serde_json::to_string(&refusal).unwrap_or_default());
                return ExitCode::from(2);
            }

            let endpoint = socket
                .as_deref()
                .map(ServiceEndpoint::from_platform_path)
                .unwrap_or_else(ServiceEndpoint::default_platform);
            let client = ServiceClient::new(endpoint, ClientActor::Mcp);
            let stdin = io::stdin();
            let stdout = io::stdout();
            if let Err(e) = serve_mcp_stdio(stdin.lock(), stdout.lock(), &client) {
                eprintln!("ошибка MCP stdio: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        CliCommand::Help => {
            println!(
                "Использование: umiray [status [--json] [--socket PATH] | connect [--no-tun] [--verify] | disconnect | nodes [--json] | preview [--engine mihomo|sing-box] | engines [list|install <engine>|analyze <engine>] | settings [--json] | migrate [inspect|import] [--db PATH] | diagnostics [--domain D] [--limit N] | helper-status [--json] | mcp [--mcp-guard PATH] [--stdio] | --killswitch-off [--helper-socket PATH]]"
            );
            ExitCode::SUCCESS
        }
    }
}
