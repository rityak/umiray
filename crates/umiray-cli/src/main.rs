use std::process::ExitCode;
use umiray_cli::{
    execute_emergency_killswitch_off, fetch_service_snapshot, guard_mcp_file, guard_mcp_launch,
    parse_args, CliCommand,
};
use umiray_helper::HelperRequest;
use umiray_service::ipc::{ServiceClient, ServiceEndpoint, ServiceOp};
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
                .map(ServiceEndpoint::unix)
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
                .map(ServiceEndpoint::unix)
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
        CliCommand::Mcp { socket, mcp_guard } => {
            if let Some(guard_path) = mcp_guard.as_deref() {
                if let Err(refusal) = guard_mcp_file(guard_path) {
                    eprintln!("{}", serde_json::to_string(&refusal).unwrap_or_default());
                    return ExitCode::from(2);
                }
            } else {
                let snapshot = fetch_service_snapshot(socket.as_deref())
                    .unwrap_or_else(|_| ServiceSnapshot::default());
                if let Err(refusal) = guard_mcp_launch(&snapshot) {
                    eprintln!("{}", serde_json::to_string(&refusal).unwrap_or_default());
                    return ExitCode::from(2);
                }
            }
            ExitCode::SUCCESS
        }
        CliCommand::Help => {
            println!(
                "Использование: umiray [status [--json] [--socket PATH] | nodes [--json] | helper-status [--json] | mcp [--mcp-guard PATH] | --killswitch-off [--helper-socket PATH]]"
            );
            ExitCode::SUCCESS
        }
    }
}
