use std::process::ExitCode;
use umiray_cli::{guard_mcp_launch, parse_args, CliCommand};
use umiray_helper::HelperRequest;
use umiray_service::ServiceSnapshot;

fn main() -> ExitCode {
    let cmd = parse_args(std::env::args().skip(1));
    match cmd {
        CliCommand::Status { json } => {
            let snapshot = ServiceSnapshot::default();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&snapshot).unwrap_or_default()
                );
            } else {
                println!(
                    "umiray {} · engine={:?} · revision={} · mcp={}",
                    env!("CARGO_PKG_VERSION"),
                    snapshot.active_engine,
                    snapshot.revision.0,
                    snapshot.mcp_enabled
                );
            }
            ExitCode::SUCCESS
        }
        CliCommand::KillSwitchOff => {
            let req = HelperRequest::EmergencyKillSwitchOff;
            println!(
                "{}",
                serde_json::to_string(&req).unwrap_or_default()
            );
            ExitCode::SUCCESS
        }
        CliCommand::Mcp => {
            let snapshot = ServiceSnapshot::default();
            if let Err(refusal) = guard_mcp_launch(&snapshot) {
                eprintln!(
                    "{}",
                    serde_json::to_string(&refusal).unwrap_or_default()
                );
                return ExitCode::from(2);
            }
            ExitCode::SUCCESS
        }
        CliCommand::Help => {
            println!("Использование: umiray [status [--json] | mcp | --killswitch-off]");
            ExitCode::SUCCESS
        }
    }
}
